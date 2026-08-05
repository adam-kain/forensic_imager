"""
Destination Validation Module
=============================
Validates destination directories for writability and sufficient free space.
Supports local paths and network shares.
"""

import os
import stat
import shutil
import subprocess
import logging
from pathlib import Path
from typing import Tuple, Optional

logger = logging.getLogger(__name__)


class DestinationValidator:
    """Validates destination paths for forensic imaging operations."""

    @staticmethod
    def validate_destination(path: str, required_bytes: int) -> Tuple[bool, str, dict]:
        """
        Validate a destination path.

        Args:
            path: Destination directory path
            required_bytes: Minimum free space required in bytes

        Returns:
            Tuple of (is_valid, message, info_dict)
        """
        info = {
            "path": path,
            "exists": False,
            "is_writable": False,
            "free_space": 0,
            "free_space_human": "0 B",
            "required_space": required_bytes,
            "required_space_human": _bytes_to_human(required_bytes),
            "is_network_share": False,
            "filesystem_type": "unknown"
        }

        try:
            path_obj = Path(path)

            # Check if path exists
            if not path_obj.exists():
                # Try to create it
                try:
                    path_obj.mkdir(parents=True, exist_ok=True)
                    info["exists"] = True
                except PermissionError:
                    return False, f"Permission denied: Cannot create directory '{path}'", info
                except OSError as e:
                    return False, f"Cannot create directory '{path}': {e}", info
            else:
                info["exists"] = True

            # Check if it's a directory
            if not path_obj.is_dir():
                return False, f"Path is not a directory: '{path}'", info

            # Check writability
            is_writable = DestinationValidator._is_writable(path_obj)
            info["is_writable"] = is_writable

            if not is_writable:
                return False, f"Directory is not writable: '{path}'", info

            # Check free space
            free_space = DestinationValidator._get_free_space(path_obj)
            info["free_space"] = free_space
            info["free_space_human"] = _bytes_to_human(free_space)

            if free_space < required_bytes:
                return False, (
                    f"Insufficient free space. "
                    f"Required: {info['required_space_human']}, "
                    f"Available: {info['free_space_human']}"
                ), info

            # Detect filesystem type
            info["filesystem_type"] = DestinationValidator._get_filesystem_type(path_obj)

            # Check if it's a network share
            info["is_network_share"] = DestinationValidator._is_network_share(path_obj)

            # Write a test file to ensure actual writability
            test_file = path_obj / ".forensic_imager_test"
            try:
                test_file.write_text("test")
                test_file.unlink()
            except (PermissionError, OSError) as e:
                info["is_writable"] = False
                return False, f"Write test failed: {e}", info

            return True, "Destination is valid", info

        except Exception as e:
            logger.error(f"Destination validation error: {e}")
            return False, f"Validation error: {str(e)}", info

    @staticmethod
    def _is_writable(path: Path) -> bool:
        """Check if a directory is writable."""
        try:
            return os.access(str(path), os.W_OK)
        except Exception:
            return False

    @staticmethod
    def _get_free_space(path: Path) -> int:
        """Get free space in bytes for a path."""
        try:
            statvfs = os.statvfs(str(path))
            return statvfs.f_frsize * statvfs.f_bavail
        except Exception:
            return 0

    @staticmethod
    def _get_filesystem_type(path: Path) -> str:
        """Detect the filesystem type of a path."""
        try:
            result = subprocess.run(
                ["df", "-T", str(path)],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                lines = result.stdout.strip().split("\n")
                if len(lines) >= 2:
                    parts = lines[1].split()
                    if len(parts) >= 2:
                        return parts[1]
        except Exception:
            pass
        return "unknown"

    @staticmethod
    def _is_network_share(path: Path) -> bool:
        """Check if path is on a network filesystem."""
        try:
            result = subprocess.run(
                ["df", "-T", str(path)],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                lines = result.stdout.strip().split("\n")
                if len(lines) >= 2:
                    parts = lines[1].split()
                    if len(parts) >= 1:
                        fs_type = parts[1] if len(parts) >= 2 else ""
                        network_types = {"cifs", "smbfs", "nfs", "nfs4", "sshfs", "fuse.sshfs"}
                        return fs_type.lower() in network_types
        except Exception:
            pass
        return False


def _bytes_to_human(size_bytes: int) -> str:
    """Convert bytes to human-readable format."""
    if size_bytes == 0:
        return "0 B"

    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    unit_index = 0
    size = float(size_bytes)

    while size >= 1024.0 and unit_index < len(units) - 1:
        size /= 1024.0
        unit_index += 1

    return f"{size:.2f} {units[unit_index]}"
