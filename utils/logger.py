"""
Logging utility for the Forensic Imager.
Logs to both file and console/GUI with immediate flushing.
"""

import logging
import os
import sys
from pathlib import Path
from datetime import datetime

# Global file handler reference for explicit flushing
_file_handler = None


def setup_logging():
    """Configure logging to file and console with immediate flush."""
    global _file_handler

    log_dir = Path("/var/log")
    log_file = log_dir / "forensic-imager.log"

    # Ensure log directory exists and is writable
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
    except PermissionError:
        # Fallback to /tmp if /var/log is not writable
        log_file = Path("/tmp/forensic-imager.log")

    # Create formatter
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    # File handler - flush immediately
    _file_handler = logging.FileHandler(log_file, mode='a')
    _file_handler.setFormatter(formatter)
    _file_handler.setLevel(logging.DEBUG)

    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    console_handler.setLevel(logging.INFO)

    # Root logger configuration
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.DEBUG)

    # Remove existing handlers to avoid duplicates on re-import
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)

    root_logger.addHandler(_file_handler)
    root_logger.addHandler(console_handler)

    logging.info("=" * 80)
    logging.info("Forensic Imager logging initialized")
    logging.info(f"Log file: {log_file}")
    logging.info("=" * 80)

    # Explicit flush
    flush_log()


def flush_log():
    """Explicitly flush the log file to disk."""
    global _file_handler
    if _file_handler:
        _file_handler.flush()
        # Also flush at OS level
        if hasattr(_file_handler, 'stream') and _file_handler.stream:
            _file_handler.stream.flush()


class GUILogHandler(logging.Handler):
    """Custom logging handler that emits signals for GUI updates."""

    def __init__(self, signal):
        super().__init__()
        self.signal = signal
        self.setFormatter(logging.Formatter(
            "%(asctime)s | %(levelname)-8s | %(message)s",
            datefmt="%H:%M:%S"
        ))

    def emit(self, record):
        msg = self.format(record)
        self.signal.emit(msg)


class ActivityLogWriter:
    """Real-time activity log writer that streams to file during imaging."""

    def __init__(self, config):
        self.config = config
        self.log_path = self._get_log_path()
        self._file = None
        self._start_time = None
        self._open_log()

    def _get_log_path(self):
        from pathlib import Path
        base_name = Path(self.config.destination_path).stem
        return Path(self.config.destination_dir) / f"{base_name}_activity.log"

    def _open_log(self):
        """Open the log file and write the header."""
        from datetime import datetime
        self._start_time = datetime.now()
        # Open in binary unbuffered mode for true real-time disk writes
        self._file = open(self.log_path, "wb", buffering=0)

        self._write_header()
        self._flush()

    def _write_header(self):
        """Write the initial log header."""
        from datetime import datetime
        header = f"""================================================================================
FORENSIC IMAGER - REAL-TIME ACTIVITY LOG
================================================================================
Generated:          {datetime.now().isoformat()}
Status:             RUNNING

SOURCE DEVICE
--------------------------------------------------------------------------------
Device Path:        {self.config.source_device}

DESTINATION
--------------------------------------------------------------------------------
Image Path:         {self.config.destination_path}
Image Format:       {self.config.image_format.value}

CONFIGURATION
--------------------------------------------------------------------------------
"""
        if self.config.image_format.name == "E01":
            header += f"Compression:        {self.config.compression.value}\n"
            header += f"Split Size:         {self.config.split_size_mb} MB\n"
        header += f"Block Size:         {self.config.block_size} bytes\n"
        header += f"Hash Algorithms:    {', '.join(self.config.hash_algorithms)}\n"
        header += "\n"

        self._write_bytes(header)

    def log_progress(self, progress):
        """Log current progress in real-time."""
        from datetime import datetime
        from core.drive_detector import DriveDetector

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        elapsed = progress.elapsed_seconds
        hours = int(elapsed // 3600)
        minutes = int((elapsed % 3600) // 60)
        secs = int(elapsed % 60)
        elapsed_str = f"{hours:02d}:{minutes:02d}:{secs:02d}"

        read_human = DriveDetector._bytes_to_human(progress.bytes_read)
        total_human = DriveDetector._bytes_to_human(progress.bytes_total)

        line = f"[{timestamp}] PROGRESS: {progress.percentage:6.2f}% | "
        line += f"{read_human} / {total_human} | "
        line += f"Speed: {progress.current_speed_mbps:7.2f} MB/s (avg: {progress.average_speed_mbps:7.2f}) | "
        line += f"Elapsed: {elapsed_str}\n"

        self._write_bytes(line)

    def log_message(self, message):
        """Log a message in real-time."""
        from datetime import datetime
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._write_bytes(f"[{timestamp}] {message}\n")

    def log_command(self, command):
        """Log the command used."""
        self._write_bytes("COMMAND USED\n")
        self._write_bytes("--------------------------------------------------------------------------------\n")
        self._write_bytes(f"{command}\n\n")

    def finalize(self, progress, status, command_used=""):
        """Finalize the log with completion/failure/cancellation info."""
        from datetime import datetime
        from core.drive_detector import DriveDetector

        end_time = datetime.now()
        elapsed = progress.elapsed_seconds
        hours = int(elapsed // 3600)
        minutes = int((elapsed % 3600) // 60)
        secs = int(elapsed % 60)
        elapsed_str = f"{hours:02d}:{minutes:02d}:{secs:02d}"

        self._write_bytes("\n")
        self._write_bytes("=" * 80 + "\n")
        self._write_bytes(f"FINAL STATUS: {status}\n")
        self._write_bytes("=" * 80 + "\n")
        self._write_bytes(f"End Time:           {end_time.isoformat()}\n")
        self._write_bytes(f"Elapsed Time:       {elapsed_str}\n")
        self._write_bytes(f"Total Bytes Read:   {progress.bytes_read:,}\n")
        self._write_bytes(f"Total Bytes Written: {progress.bytes_written:,}\n")
        self._write_bytes(f"Final Percentage:   {progress.percentage:.2f}%\n")
        self._write_bytes(f"Average Speed:      {progress.average_speed_mbps:.2f} MB/s\n")

        if command_used:
            self._write_bytes(f"\nCommand Used:       {command_used}\n")

        self._write_bytes("\nHASH VERIFICATION\n")
        self._write_bytes("--------------------------------------------------------------------------------\n")
        if progress.md5_hash:
            self._write_bytes(f"MD5:                {progress.md5_hash}\n")
        else:
            self._write_bytes(f"MD5:                N/A\n")
        if progress.sha256_hash:
            self._write_bytes(f"SHA-256:            {progress.sha256_hash}\n")
        else:
            self._write_bytes(f"SHA-256:            N/A\n")

        if status == "FAILED" and progress.error_message:
            self._write_bytes(f"\nERROR DETAILS\n")
            self._write_bytes("--------------------------------------------------------------------------------\n")
            self._write_bytes(f"{progress.error_message}\n")

        self._write_bytes("\n" + "=" * 80 + "\n")
        self._write_bytes("END OF LOG\n")
        self._write_bytes("=" * 80 + "\n")
        self._close()

    def _write_bytes(self, text):
        """Write text as bytes with immediate sync to disk."""
        if self._file:
            data = text.encode('utf-8')
            self._file.write(data)
            os.fsync(self._file.fileno())

    def _flush(self):
        """Flush the file to disk immediately."""
        if self._file:
            os.fsync(self._file.fileno())

    def _close(self):
        """Close the log file."""
        if self._file:
            self._file.close()
            self._file = None

    def __del__(self):
        """Ensure file is closed on deletion."""
        self._close()


def log_device_inventory(drives):
    """Log a complete inventory of all detected storage devices."""
    logger = logging.getLogger()
    logger.info("-" * 80)
    logger.info("DEVICE INVENTORY SCAN")
    logger.info("-" * 80)
    logger.info(f"Total devices detected: {len(drives)}")
    logger.info("")

    if not drives:
        logger.info("No physical storage devices detected.")
    else:
        for i, drive in enumerate(drives, 1):
            logger.info(f"  [{i}] Device:        {drive.device_path}")
            logger.info(f"      Name:          {drive.name}")
            logger.info(f"      Model:         {drive.model}")
            logger.info(f"      Vendor:        {drive.vendor}")
            logger.info(f"      Serial:        {drive.serial}")
            logger.info(f"      Size:          {drive.size_human} ({drive.size_bytes:,} bytes)")
            logger.info(f"      Type:          {drive.connection_type}")
            logger.info(f"      Removable:     {'Yes' if drive.is_removable else 'No'}")
            logger.info(f"      Read-Only:     {'Yes' if drive.is_read_only else 'No'}")
            logger.info("")

    logger.info("-" * 80)
    flush_log()


def log_imaging_start(config, drive_info):
    """Log detailed information when an imaging job starts."""
    logger = logging.getLogger()
    logger.info("=" * 80)
    logger.info("IMAGING JOB STARTED")
    logger.info("=" * 80)
    logger.info(f"  Start Time:        {datetime.now().isoformat()}")
    logger.info(f"  Source Device:     {config.source_device}")
    logger.info(f"  Device Model:      {drive_info.get('model', 'Unknown')}")
    logger.info(f"  Device Vendor:     {drive_info.get('vendor', 'Unknown')}")
    logger.info(f"  Device Serial:     {drive_info.get('serial', 'N/A')}")
    logger.info(f"  Device Size:       {drive_info.get('size_human', 'Unknown')}")
    logger.info(f"  Destination:       {config.destination_path}")
    logger.info(f"  Image Format:      {config.image_format.value}")

    if config.image_format.name == "E01":
        logger.info(f"  Compression:       {config.compression.value}")
        logger.info(f"  Split Size:        {config.split_size_mb} MB")

    logger.info(f"  Hash Algorithms:   {', '.join(config.hash_algorithms)}")
    logger.info(f"  Block Size:        {config.block_size} bytes")
    logger.info("=" * 80)
    flush_log()


def log_imaging_complete(progress, config, command_used=""):
    """Log detailed information when an imaging job completes."""
    logger = logging.getLogger()
    logger.info("=" * 80)
    logger.info("IMAGING JOB COMPLETED")
    logger.info("=" * 80)
    logger.info(f"  End Time:          {datetime.now().isoformat()}")
    logger.info(f"  Status:            {progress.status.upper()}")
    logger.info(f"  Source Device:     {config.source_device}")
    logger.info(f"  Destination:       {config.destination_path}")
    logger.info(f"  Image Format:      {config.image_format.value}")
    logger.info(f"  Bytes Read:        {progress.bytes_read:,}")
    logger.info(f"  Bytes Written:     {progress.bytes_written:,}")
    logger.info(f"  Average Speed:     {progress.average_speed_mbps:.2f} MB/s")

    if command_used:
        logger.info(f"  Command Used:      {command_used}")

    if progress.md5_hash:
        logger.info(f"  MD5 Hash:          {progress.md5_hash}")
    if progress.sha256_hash:
        logger.info(f"  SHA-256 Hash:      {progress.sha256_hash}")

    logger.info("=" * 80)
    flush_log()


def log_imaging_error(progress, config, command_used=""):
    """Log detailed information when an imaging job fails."""
    logger = logging.getLogger()
    logger.error("=" * 80)
    logger.error("IMAGING JOB FAILED")
    logger.error("=" * 80)
    logger.error(f"  End Time:          {datetime.now().isoformat()}")
    logger.error(f"  Status:            ERROR")
    logger.error(f"  Source Device:     {config.source_device}")
    logger.error(f"  Destination:       {config.destination_path}")
    logger.error(f"  Image Format:      {config.image_format.value}")
    logger.error(f"  Error Message:     {progress.error_message}")

    if command_used:
        logger.error(f"  Command Used:      {command_used}")

    logger.error("=" * 80)
    flush_log()


def log_imaging_cancelled(progress, config):
    """Log detailed information when an imaging job is cancelled."""
    logger = logging.getLogger()
    logger.warning("=" * 80)
    logger.warning("IMAGING JOB CANCELLED")
    logger.warning("=" * 80)
    logger.warning(f"  Cancel Time:       {datetime.now().isoformat()}")
    logger.warning(f"  Source Device:     {config.source_device}")
    logger.warning(f"  Destination:       {config.destination_path}")
    logger.warning(f"  Bytes Processed:   {progress.bytes_read:,}")
    logger.warning("=" * 80)
    flush_log()

def write_activity_log_to_destination(config, progress, command_used, status):
    """Write a detailed activity log file to the destination directory."""
    try:
        from datetime import datetime
        from pathlib import Path

        # Create log filename based on image name
        base_name = Path(config.destination_path).stem
        log_filename = f"{base_name}_activity.log"
        log_path = Path(config.destination_dir) / log_filename

        with open(log_path, "w") as f:
            f.write("=" * 80 + "\n")
            f.write("FORENSIC IMAGER - ACTIVITY LOG\n")
            f.write("=" * 80 + "\n\n")

            f.write("GENERAL INFORMATION\n")
            f.write("-" * 40 + "\n")
            f.write(f"Status:              {status}\n")
            f.write(f"Start Time:          {datetime.fromtimestamp(datetime.now().timestamp() - progress.elapsed_seconds).isoformat()}\n")
            f.write(f"End Time:            {datetime.now().isoformat()}\n")
            f.write(f"Elapsed Time:        {progress.elapsed_seconds:.2f} seconds\n")
            f.write("\n")

            f.write("SOURCE DEVICE\n")
            f.write("-" * 40 + "\n")
            f.write(f"Device Path:         {config.source_device}\n")
            f.write("\n")

            f.write("DESTINATION\n")
            f.write("-" * 40 + "\n")
            f.write(f"Image Path:          {config.destination_path}\n")
            f.write(f"Image Format:        {config.image_format.value}\n")
            f.write("\n")

            f.write("CONFIGURATION\n")
            f.write("-" * 40 + "\n")
            if config.image_format.name == "E01":
                f.write(f"Compression:         {config.compression.value}\n")
                f.write(f"Split Size:          {config.split_size_mb} MB\n")
            f.write(f"Block Size:          {config.block_size} bytes\n")
            f.write(f"Hash Algorithms:     {', '.join(config.hash_algorithms)}\n")
            f.write("\n")

            f.write("COMMAND USED\n")
            f.write("-" * 40 + "\n")
            f.write(f"{command_used}\n")
            f.write("\n")

            f.write("PROGRESS\n")
            f.write("-" * 40 + "\n")
            f.write(f"Bytes Read:          {progress.bytes_read:,}\n")
            f.write(f"Bytes Written:       {progress.bytes_written:,}\n")
            f.write(f"Percentage:          {progress.percentage:.2f}%\n")
            f.write(f"Average Speed:       {progress.average_speed_mbps:.2f} MB/s\n")
            f.write("\n")

            f.write("HASH VERIFICATION\n")
            f.write("-" * 40 + "\n")
            if progress.md5_hash:
                f.write(f"MD5:                 {progress.md5_hash}\n")
            else:
                f.write(f"MD5:                 N/A\n")
            if progress.sha256_hash:
                f.write(f"SHA-256:             {progress.sha256_hash}\n")
            else:
                f.write(f"SHA-256:             N/A\n")
            f.write("\n")

            if status == "FAILED" and progress.error_message:
                f.write("ERROR DETAILS\n")
                f.write("-" * 40 + "\n")
                f.write(f"{progress.error_message}\n")
                f.write("\n")

            f.write("=" * 80 + "\n")
            f.write("END OF LOG\n")
            f.write("=" * 80 + "\n")

        # Also log to system log that we wrote the activity log
        logger = logging.getLogger()
        logger.info(f"Activity log written to: {log_path}")
        flush_log()

    except Exception as e:
        logger = logging.getLogger()
        logger.warning(f"Could not write activity log to destination: {e}")
