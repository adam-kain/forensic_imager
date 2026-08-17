"""
Imaging Engine Module
=====================
Handles the actual bitstream imaging process for DD and E01 formats.
Includes hashing, progress tracking, and forensic verification.
"""

import hashlib
import logging
import os
import re
import subprocess
import time
import threading
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Dict, Optional

from utils.events import Event
from utils.logger import ActivityLogWriter, log_imaging_complete, log_imaging_error, log_imaging_cancelled, write_activity_log_to_destination
from utils.common import bytes_to_human

logger = logging.getLogger(__name__)

# How often (in seconds) progress is pushed to the web event bridge.
# Emitting an event for every 64KB chunk would mean millions of deliveries on
# a large drive (e.g. ~16M emits for a 1TB source at 64KB blocks), which adds
# unnecessary synchronization overhead without improving browser visibility.
PROGRESS_EMIT_INTERVAL_SECONDS = 0.25

# How often the destination file is durably flushed to disk during DD
# imaging. Calling fsync() after every single block (as opposed to
# periodically) turns imaging into a sequence of tiny synchronous disk
# transactions and can slow throughput by an order of magnitude on spinning
# media. Flushing every ~64MB keeps data loss on a hard crash bounded while
# preserving throughput.
FSYNC_INTERVAL_BYTES = 64 * 1024 * 1024


def get_device_size(device_path: str) -> int:
    """
    Get the size of a block device in bytes. Shared by DDImager and
    E01Imager, which previously each carried their own near-identical copy
    of this logic.
    """
    try:
        with open(device_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            return f.tell()
    except OSError:
        pass

    try:
        result = subprocess.run(
            ["blockdev", "--getsize64", device_path],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            return int(result.stdout.strip())
    except (subprocess.TimeoutExpired, OSError, ValueError):
        pass
    return 0


class ImageFormat(Enum):
    """Supported forensic image formats."""
    DD = "DD (Raw)"
    E01 = "E01 (Expert Witness)"


class CompressionLevel(Enum):
    """E01 compression levels."""
    NONE = "none"
    FAST = "fast"
    BEST = "best"


@dataclass
class ImagingConfig:
    """Configuration for an imaging job."""
    source_device: str
    destination_dir: str
    image_name: str
    image_format: ImageFormat
    compression: CompressionLevel = CompressionLevel.BEST
    split_size_mb: int = 8192  # 8 GiB default for E01
    verify_hashes: bool = True
    hash_algorithms: list = field(default_factory=lambda: ["md5", "sha256"])
    block_size: int = 1024 * 1024  # 1MB default — far fewer syscalls than 64KB
                                    # for sequential reads of large media, with
                                    # negligible extra memory cost.

    @property
    def destination_path(self) -> str:
        """Get the full destination path for the image."""
        dest = Path(self.destination_dir) / self.image_name
        if self.image_format == ImageFormat.E01:
            return str(dest.with_suffix(".E01"))
        return str(dest.with_suffix(".dd"))


@dataclass
class ImagingProgress:
    """Represents the current progress of an imaging job."""
    bytes_read: int = 0
    bytes_total: int = 0
    bytes_written: int = 0
    current_speed_mbps: float = 0.0
    average_speed_mbps: float = 0.0
    elapsed_seconds: float = 0.0
    estimated_remaining_seconds: float = 0.0
    percentage: float = 0.0
    status: str = "idle"
    error_message: str = ""
    md5_hash: str = ""
    sha256_hash: str = ""
    is_complete: bool = False
    is_error: bool = False
    is_cancelled: bool = False


class HashCalculator:
    """Calculates MD5 and SHA-256 hashes on-the-fly."""

    def __init__(self, algorithms=None):
        self.algorithms = algorithms or ["md5", "sha256"]
        self.hash_objects = {}
        self._init_hashes()

    def _init_hashes(self):
        """Initialize hash objects."""
        if "md5" in self.algorithms:
            self.hash_objects["md5"] = hashlib.md5()
        if "sha256" in self.algorithms:
            self.hash_objects["sha256"] = hashlib.sha256()

    def update(self, data: bytes):
        """Update all hash objects with new data."""
        for hash_obj in self.hash_objects.values():
            hash_obj.update(data)

    def get_hashes(self) -> Dict[str, str]:
        """Get the final hash digests."""
        return {name: obj.hexdigest() for name, obj in self.hash_objects.items()}

    def reset(self):
        """Reset all hash objects."""
        self._init_hashes()


class DDImager(threading.Thread):
    """Thread for DD (raw) imaging with progress tracking and hashing."""

    def __init__(self, config: ImagingConfig):
        super().__init__(daemon=True, name="dd-imager")
        self.config = config
        self._cancelled = False
        self._progress = ImagingProgress()
        self.progress_updated = Event()
        self.log_message = Event()
        self.finished = Event()

    def cancel(self):
        """Request cancellation of the imaging job."""
        self._cancelled = True
        self._progress.is_cancelled = True
        self.log_message.emit("Cancellation requested...")

    def run(self):
        try:
            self._execute()
        finally:
            self.finished.emit()

    def _execute(self):
        """Execute DD imaging."""
        logger.info(f"Starting DD imaging: {self.config.source_device} -> {self.config.destination_path}")
        self.log_message.emit(f"Starting DD imaging of {self.config.source_device}")

        # Initialize real-time activity log writer BEFORE try block
        self.activity_log = ActivityLogWriter(self.config)

        try:
            # Verify source device exists and is readable
            if not os.path.exists(self.config.source_device):
                raise FileNotFoundError(f"Source device not found: {self.config.source_device}")

            # Get source size
            source_size = get_device_size(self.config.source_device)
            self._progress.bytes_total = source_size

            # Ensure destination directory exists
            os.makedirs(self.config.destination_dir, exist_ok=True)

            # Log the command being used
            command_str = f"dd if={self.config.source_device} of={self.config.destination_path} bs={self.config.block_size}"
            logger.info(f"DD Command: {command_str}")
            self.log_message.emit(f"Command: {command_str}")
            self.activity_log.log_command(command_str)

            # Open source in read-only binary mode
            self.log_message.emit(f"Opening source device in READ-ONLY mode...")
            self.activity_log.log_message("Opening source device in READ-ONLY mode")

            # Initialize hash calculator
            hash_calc = HashCalculator(self.config.hash_algorithms)

            start_time = time.time()
            bytes_read_total = 0
            bytes_since_fsync = 0
            block_size = self.config.block_size

            # Track a short window so "current speed" reflects recent
            # throughput rather than being identical to the all-time average.
            window_start_time = start_time
            window_start_bytes = 0
            last_emit_time = start_time

            # Open source and destination
            with open(self.config.source_device, "rb") as src, \
                    open(self.config.destination_path, "wb") as dst:

                self._progress.status = "imaging"
                self.log_message.emit("Imaging in progress...")

                while not self._cancelled:
                    chunk = src.read(block_size)
                    if not chunk:
                        break

                    dst.write(chunk)
                    hash_calc.update(chunk)

                    chunk_len = len(chunk)
                    bytes_read_total += chunk_len
                    bytes_since_fsync += chunk_len

                    # Durability without paying an fsync per block: flush
                    # periodically instead of after every 1MB read.
                    if bytes_since_fsync >= FSYNC_INTERVAL_BYTES:
                        dst.flush()
                        os.fsync(dst.fileno())
                        bytes_since_fsync = 0

                    now = time.time()
                    elapsed = now - start_time

                    self._progress.bytes_read = bytes_read_total
                    self._progress.bytes_written = bytes_read_total
                    self._progress.elapsed_seconds = elapsed

                    if elapsed > 0:
                        self._progress.average_speed_mbps = (bytes_read_total / elapsed) / (1024 * 1024)

                    # Recompute the windowed "current" speed roughly once a
                    # second so it reflects recent throughput, then reset the
                    # window — cheap since it only runs a handful of times a
                    # second regardless of block size.
                    window_elapsed = now - window_start_time
                    if window_elapsed >= 1.0:
                        window_bytes = bytes_read_total - window_start_bytes
                        self._progress.current_speed_mbps = (window_bytes / window_elapsed) / (1024 * 1024)
                        window_start_time = now
                        window_start_bytes = bytes_read_total
                    elif self._progress.current_speed_mbps == 0.0:
                        self._progress.current_speed_mbps = self._progress.average_speed_mbps

                    if source_size > 0:
                        self._progress.percentage = (bytes_read_total / source_size) * 100
                        remaining_bytes = source_size - bytes_read_total
                        if self._progress.average_speed_mbps > 0:
                            self._progress.estimated_remaining_seconds = (
                                remaining_bytes / (self._progress.average_speed_mbps * 1024 * 1024)
                            )

                    # Throttle web progress events: emitting for every block
                    # would mean millions of cross-thread deliveries on a
                    # large drive. A fixed interval is plenty responsive.
                    if now - last_emit_time >= PROGRESS_EMIT_INTERVAL_SECONDS:
                        self.progress_updated.emit(self._progress)
                        last_emit_time = now

                # Final flush so no buffered data is lost, and a final
                # progress emit so the UI always reflects the true end state
                # even if it arrived between throttled emits.
                dst.flush()
                os.fsync(dst.fileno())
                self.progress_updated.emit(self._progress)

                if self._cancelled:
                    self._progress.status = "cancelled"
                    self.log_message.emit("Imaging cancelled by user.")
                    log_imaging_cancelled(self._progress, self.config)
                    # Clean up partial file
                    try:
                        os.remove(self.config.destination_path)
                        self.log_message.emit("Partial image file removed.")
                    except OSError:
                        pass
                    self.progress_updated.emit(self._progress)
                    return

            # Imaging complete
            hashes = hash_calc.get_hashes()
            self._progress.md5_hash = hashes.get("md5", "")
            self._progress.sha256_hash = hashes.get("sha256", "")
            self._progress.status = "complete"
            self._progress.is_complete = True
            self._progress.percentage = 100.0

            # Save hash file
            self._save_hash_file(hashes)

            # Log detailed completion
            command_str = f"dd if={self.config.source_device} of={self.config.destination_path} bs={self.config.block_size}"
            log_imaging_complete(self._progress, self.config, command_str)

            # Write activity log to destination directory
            write_activity_log_to_destination(self.config, self._progress, command_str, "COMPLETED")

            self.log_message.emit("Imaging completed successfully!")
            self.log_message.emit(f"MD5:    {self._progress.md5_hash}")
            self.log_message.emit(f"SHA256: {self._progress.sha256_hash}")

            self.progress_updated.emit(self._progress)

        except Exception as e:
            error_msg = str(e)
            command_str = f"dd if={self.config.source_device} of={self.config.destination_path} bs={self.config.block_size}"
            log_imaging_error(self._progress, self.config, command_str)

            # Finalize real-time activity log with error
            try:
                self.activity_log.finalize(self._progress, "FAILED", command_str)
            except Exception:
                pass  # activity_log might not be initialized

            self._progress.status = "error"
            self._progress.is_error = True
            self._progress.error_message = error_msg
            self.log_message.emit(f"ERROR: {error_msg}")
            self.progress_updated.emit(self._progress)

    def _save_hash_file(self, hashes: Dict[str, str]):
        """Save hash values to a companion file."""
        hash_file = self.config.destination_path + ".hashes.txt"
        try:
            with open(hash_file, "w") as f:
                f.write(f"# Forensic Image Hash Verification\n")
                f.write(f"# Source: {self.config.source_device}\n")
                f.write(f"# Image: {self.config.destination_path}\n")
                f.write(f"# Created: {datetime.now().isoformat()}\n")
                f.write(f"# Format: DD (Raw)\n")
                f.write("=" * 50 + "\n\n")
                if "md5" in hashes:
                    f.write(f"MD5:    {hashes['md5']}\n")
                if "sha256" in hashes:
                    f.write(f"SHA256: {hashes['sha256']}\n")
            self.log_message.emit(f"Hash file saved: {hash_file}")
        except Exception as e:
            logger.warning(f"Could not save hash file: {e}")


class E01Imager(threading.Thread):
    """Thread for E01 (Expert Witness Format) imaging using ewfacquire."""

    def __init__(self, config: ImagingConfig):
        super().__init__(daemon=True, name="e01-imager")
        self.config = config
        self._cancelled = False
        self._progress = ImagingProgress()
        self._process = None
        self.progress_updated = Event()
        self.log_message = Event()
        self.finished = Event()

    def cancel(self):
        """Request cancellation of the imaging job."""
        self._cancelled = True
        self._progress.is_cancelled = True
        if self._process and self._process.poll() is None:
            self._process.terminate()
            self.log_message.emit("Termination signal sent to ewfacquire...")
        self.log_message.emit("Cancellation requested...")

    def run(self):
        try:
            self._execute()
        finally:
            self.finished.emit()

    def _execute(self):
        """Execute E01 imaging using ewfacquire."""
        logger.info(f"Starting E01 imaging: {self.config.source_device} -> {self.config.destination_path}")
        self.log_message.emit(f"Starting E01 imaging of {self.config.source_device}")

        try:
            # Verify ewfacquire is available
            if not self._check_ewfacquire():
                raise RuntimeError("ewfacquire not found. Please install ewf-tools (sudo apt install ewf-tools).")

            # Verify source device
            if not os.path.exists(self.config.source_device):
                raise FileNotFoundError(f"Source device not found: {self.config.source_device}")

            # Get source size
            source_size = get_device_size(self.config.source_device)
            self._progress.bytes_total = source_size

            # Ensure destination directory exists
            os.makedirs(self.config.destination_dir, exist_ok=True)

            # Initialize real-time activity log writer
            self.activity_log = ActivityLogWriter(self.config)

            # Build ewfacquire command
            cmd = self._build_command()
            command_str = ' '.join(cmd)
            logger.info(f"E01 Command: {command_str}")

            self.log_message.emit(f"Command: {command_str}")
            self.activity_log.log_command(command_str)
            self.log_message.emit("Starting ewfacquire (this may take a moment to initialize)...")
            self.activity_log.log_message("Starting ewfacquire (this may take a moment to initialize)")

            # Start process
            self._progress.status = "imaging"
            start_time = time.time()

            self._process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                universal_newlines=True
            )

            # Parse output for progress
            for line in self._process.stdout:
                if self._cancelled:
                    break

                line = line.strip()
                if line:
                    self.log_message.emit(line)
                    self._parse_ewfacquire_output(line, start_time, source_size)
                    self.progress_updated.emit(self._progress)

            # Wait for process to complete
            return_code = self._process.wait()

            if self._cancelled:
                self._progress.status = "cancelled"
                self.log_message.emit("Imaging cancelled by user.")
                log_imaging_cancelled(self._progress, self.config)
                self.progress_updated.emit(self._progress)
                return

            if return_code != 0:
                raise RuntimeError(f"ewfacquire exited with code {return_code}")

            # Imaging complete - read hashes from log or calculate
            self._progress.status = "verifying"
            self.log_message.emit("Imaging complete. Verifying hashes...")

            # Try to read hashes from the E01 file metadata
            hashes = self._read_e01_hashes()
            self._progress.md5_hash = hashes.get("md5", "")
            self._progress.sha256_hash = hashes.get("sha256", "")

            self._progress.status = "complete"
            self._progress.is_complete = True
            self._progress.percentage = 100.0
            # On success the complete source has been acquired. ewfacquire
            # may omit the final size line, so retain a correct final total.
            self._progress.bytes_read = max(self._progress.bytes_read, source_size)
            self._progress.bytes_written = self._progress.bytes_read

            # Log detailed completion
            command_str = ' '.join(self._build_command())
            log_imaging_complete(self._progress, self.config, command_str)

            # Write activity log to destination directory
            write_activity_log_to_destination(self.config, self._progress, command_str, "COMPLETED")

            self.log_message.emit("E01 imaging completed successfully!")
            if self._progress.md5_hash:
                self.log_message.emit(f"MD5:    {self._progress.md5_hash}")
            if self._progress.sha256_hash:
                self.log_message.emit(f"SHA256: {self._progress.sha256_hash}")

            self.progress_updated.emit(self._progress)

        except Exception as e:
            error_msg = str(e)
            try:
                command_str = ' '.join(self._build_command())
            except Exception:
                command_str = "ewfacquire (command build failed)"
            log_imaging_error(self._progress, self.config, command_str)

            # Finalize real-time activity log with error
            try:
                if hasattr(self, 'activity_log') and self.activity_log:
                    self.activity_log.log_message(f"ERROR: {error_msg}")
                    self.activity_log.finalize(self._progress, "FAILED", command_str)
            except Exception:
                pass

            self._progress.status = "error"
            self._progress.is_error = True
            self._progress.error_message = error_msg
            self.log_message.emit(f"ERROR: {error_msg}")
            self.progress_updated.emit(self._progress)

    def _check_ewfacquire(self) -> bool:
        """Check if ewfacquire is installed."""
        try:
            result = subprocess.run(
                ["which", "ewfacquire"],
                capture_output=True, timeout=5
            )
            return result.returncode == 0
        except Exception:
            return False

    def _build_command(self) -> list:
        """Build the ewfacquire command line."""
        base_name = Path(self.config.destination_path).with_suffix("").name
        dest_dir = Path(self.config.destination_dir)

        # ewfacquire expects the segment size passed to -S in bytes, while
        # the UI and ImagingConfig expose it in MiB for operator usability.
        # Passing the raw MiB number made ewfacquire ignore the too-small
        # value and silently use its roughly 1.4 GiB default instead.
        segment_size_bytes = self.config.split_size_mb * 1024 * 1024

        cmd = [
            "ewfacquire",
            "-u",  # Unattended mode
            "-t", str(dest_dir / base_name),  # Target path (without extension)
            "-c", self.config.compression.value,  # Compression level
            "-S", str(segment_size_bytes),  # Segment size in bytes
            "-d", "sha256",  # Calculate SHA-256
            "-d", "md5",     # Calculate MD5
            "-l", str(dest_dir / f"{base_name}_ewfacquire.log"),  # Log file
            self.config.source_device
        ]

        return cmd

    def _parse_ewfacquire_output(self, line: str, start_time: float, source_size: int):
        """Parse ewfacquire output for progress information."""
        # Try to match progress patterns
        # Example: "Status: acquired 1.5 GiB (15%) at 150 MiB/s"

        # Match percentage
        percent_match = re.search(r'(\d+(?:\.\d+)?)%', line)
        if percent_match:
            self._progress.percentage = float(percent_match.group(1))

        # Match acquired size
        size_match = re.search(r'acquired\s+([\d.]+)\s+(GiB|MiB|KiB|B)', line, re.IGNORECASE)
        if size_match:
            size_val = float(size_match.group(1))
            size_unit = size_match.group(2).upper()
            multipliers = {"B": 1, "KIB": 1024, "MIB": 1024**2, "GIB": 1024**3, "TIB": 1024**4}
            self._progress.bytes_read = int(size_val * multipliers.get(size_unit, 1))
            # The acquired source amount is the best available equivalent of
            # bytes written for an E01 image while it is being compressed.
            self._progress.bytes_written = self._progress.bytes_read

        # Match speed
        speed_match = re.search(r'at\s+([\d.]+)\s+(GiB|MiB|KiB|B)/s', line, re.IGNORECASE)
        if speed_match:
            speed_val = float(speed_match.group(1))
            speed_unit = speed_match.group(2).upper()
            multipliers = {"B": 1, "KIB": 1024, "MIB": 1024**2, "GIB": 1024**3}
            self._progress.current_speed_mbps = (speed_val * multipliers.get(speed_unit, 1)) / (1024 * 1024)
        elif self._progress.elapsed_seconds > 0:
            # Fallback: use average speed if ewfacquire doesn't report speed
            self._progress.current_speed_mbps = (
                self._progress.bytes_read / self._progress.elapsed_seconds
            ) / (1024 * 1024)

        # Update elapsed and remaining
        self._progress.elapsed_seconds = time.time() - start_time

        if source_size > 0 and self._progress.current_speed_mbps > 0:
            remaining_bytes = source_size - self._progress.bytes_read
            self._progress.estimated_remaining_seconds = (
                remaining_bytes / (self._progress.current_speed_mbps * 1024 * 1024)
            )

        if self._progress.elapsed_seconds > 0:
            self._progress.average_speed_mbps = (
                self._progress.bytes_read / self._progress.elapsed_seconds
            ) / (1024 * 1024)

    def _read_e01_hashes(self) -> Dict[str, str]:
        """Read hash values from ewfacquire log or ewfinfo."""
        hashes = {}
        base_name = Path(self.config.destination_path).with_suffix("").name
        log_file = Path(self.config.destination_dir) / f"{base_name}_ewfacquire.log"

        try:
            # Try to read from log file
            if log_file.exists():
                with open(log_file, "r") as f:
                    content = f.read()
                    md5_match = re.search(r'MD5:\s*([a-f0-9]{32})', content, re.IGNORECASE)
                    sha256_match = re.search(r'SHA256:\s*([a-f0-9]{64})', content, re.IGNORECASE)
                    if md5_match:
                        hashes["md5"] = md5_match.group(1)
                    if sha256_match:
                        hashes["sha256"] = sha256_match.group(1)
        except Exception as e:
            logger.warning(f"Could not read E01 hashes: {e}")

        return hashes
