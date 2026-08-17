"""Authorized BitLocker detection and read-only mapper management.

This module intentionally supports only user-supplied BitLocker passwords and
48-digit recovery passphrases through cryptsetup's native ``bitlk`` backend.
It does not implement key recovery, brute force, TPM, or any bypass method.
"""

from __future__ import annotations

import logging
import os
import re
import secrets
import subprocess
import threading
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

from utils.common import command_exists, run_cmd

logger = logging.getLogger(__name__)

_MAPPING_PREFIX = "forensic_bitlk_"
_RECOVERY_KEY_PATTERN = re.compile(r"^\d{6}(?:-\d{6}){7}$")


@dataclass
class UnlockedBitLockerSource:
    """A read-only BitLocker mapper created by this service."""

    source_device: str
    mapper_name: str
    mapper_path: str
    source_label: str = ""
    size_bytes: int = 0
    unlocked_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class BitLockerManager:
    """Detect and manage authorized, read-only BitLocker mappings."""

    def __init__(self):
        self._lock = threading.RLock()
        self._sources: Dict[str, UnlockedBitLockerSource] = {}

    @staticmethod
    def is_bitlocker_filesystem(filesystem: str) -> bool:
        """Return true for the filesystem identifier emitted by lsblk/blkid."""
        normalized = str(filesystem or "").strip().lower().replace("-", "")
        return normalized in {"bitlocker", "bitlk", "fvefs"}

    @staticmethod
    def recovery_key_is_valid(value: str) -> bool:
        """Validate the standard eight-group BitLocker recovery-key format."""
        return bool(_RECOVERY_KEY_PATTERN.fullmatch(str(value or "").strip()))

    @staticmethod
    def cryptsetup_available() -> bool:
        return command_exists("cryptsetup")

    def detect(self, device_path: str) -> bool:
        """Perform the non-mutating cryptsetup BitLocker metadata check."""
        if not self.cryptsetup_available() or not self._is_block_device(device_path):
            return False
        result = run_cmd(["cryptsetup", "bitlkDump", device_path], timeout=12)
        return bool(result and result.returncode == 0)

    def unlock(
        self,
        device_path: str,
        secret: str,
        secret_kind: str = "password",
        source_label: str = "",
    ) -> Tuple[bool, str, UnlockedBitLockerSource | None]:
        """Open an authorized BitLocker volume as a read-only mapper.

        The supplied secret is deliberately sent through stdin, never a command
        argument, log message, exception, response payload, or persistent file.
        """
        device_path = str(device_path or "").strip()
        secret = str(secret or "")
        if not self.cryptsetup_available():
            return False, "cryptsetup with BitLocker support is required. Install cryptsetup.", None
        if not self._is_block_device(device_path):
            return False, "The selected BitLocker source is not an accessible block device.", None
        if not secret:
            return False, "Enter a BitLocker password or recovery key.", None
        if secret_kind == "recovery_key" and not self.recovery_key_is_valid(secret):
            return False, "Recovery keys require eight groups of six digits (for example 123456-…-123456).", None

        with self._lock:
            existing = self._sources.get(device_path)
            if existing and os.path.exists(existing.mapper_path):
                return True, "BitLocker source is already unlocked.", existing

            mapper_name = self._new_mapper_name(device_path)
            mapper_path = f"/dev/mapper/{mapper_name}"
            command = [
                "cryptsetup", "open", "--type", "bitlk", "--readonly",
                "--key-file=-", device_path, mapper_name,
            ]
            try:
                result = subprocess.run(
                    command,
                    input=f"{secret}\n",
                    capture_output=True,
                    text=True,
                    timeout=90,
                )
            except subprocess.TimeoutExpired:
                return False, "BitLocker unlock timed out.", None
            except OSError:
                logger.exception("Could not start cryptsetup for authorized BitLocker unlock")
                return False, "Could not start cryptsetup.", None

            if result.returncode != 0 or not os.path.exists(mapper_path):
                # Do not expose cryptsetup stderr because some implementations
                # may echo parts of invalid interactive input.
                logger.warning("BitLocker unlock failed for %s (exit status %s)", device_path, result.returncode)
                self._close_mapper_name(mapper_name)
                return False, "BitLocker could not be unlocked. Verify the password or recovery key.", None

            source = UnlockedBitLockerSource(
                source_device=device_path,
                mapper_name=mapper_name,
                mapper_path=mapper_path,
                source_label=source_label,
                size_bytes=self._block_device_size(mapper_path),
                unlocked_at=datetime.now(timezone.utc).isoformat(),
            )
            self._sources[device_path] = source
            logger.info("Created read-only BitLocker mapper %s for %s", mapper_name, device_path)
            return True, "BitLocker source unlocked read-only.", source

    def list_sources(self) -> List[dict]:
        """Return live mapper metadata and discard mappings closed externally."""
        with self._lock:
            stale = [device for device, source in self._sources.items() if not os.path.exists(source.mapper_path)]
            for device in stale:
                self._sources.pop(device, None)
            return [source.to_dict() for source in self._sources.values()]

    def is_managed_mapper(self, mapper_path: str) -> bool:
        """Return whether a live mapper belongs to this service instance."""
        with self._lock:
            return any(
                source.mapper_path == mapper_path and os.path.exists(source.mapper_path)
                for source in self._sources.values()
            )

    def close(self, mapper_path: str) -> Tuple[bool, str]:
        """Close a mapper previously created by this application."""
        with self._lock:
            source = next((item for item in self._sources.values() if item.mapper_path == mapper_path), None)
            if not source:
                return False, "Unknown BitLocker mapper source."
            if not self._close_mapper_name(source.mapper_name):
                return False, "BitLocker mapper could not be closed. It may still be in use."
            self._sources.pop(source.source_device, None)
            logger.info("Closed BitLocker mapper %s", source.mapper_name)
            return True, "BitLocker source locked and removed."

    def close_all(self) -> None:
        """Best-effort cleanup of the read-only mappings created by this app."""
        with self._lock:
            sources = list(self._sources.values())
        for source in sources:
            self.close(source.mapper_path)

    @staticmethod
    def _is_block_device(device_path: str) -> bool:
        try:
            return Path(device_path).is_block_device()
        except OSError:
            return False

    @staticmethod
    def _new_mapper_name(device_path: str) -> str:
        safe_name = re.sub(r"[^a-zA-Z0-9]+", "_", Path(device_path).name).strip("_") or "source"
        return f"{_MAPPING_PREFIX}{safe_name}_{secrets.token_hex(4)}"

    @staticmethod
    def _block_device_size(device_path: str) -> int:
        result = run_cmd(["blockdev", "--getsize64", device_path], timeout=10)
        try:
            return int(result.stdout.strip()) if result and result.returncode == 0 else 0
        except (ValueError, AttributeError):
            return 0

    @staticmethod
    def _close_mapper_name(mapper_name: str) -> bool:
        result = run_cmd(["cryptsetup", "close", mapper_name], timeout=30)
        return bool(result and result.returncode == 0)
