"""
Drive Detection Module
======================
Automatically detects all connected physical storage devices.
Refreshes periodically to handle hot-plugging.
"""

import json
import os
import re
import subprocess
import logging
import threading
from dataclasses import dataclass
from typing import List, Optional, Tuple

from utils.common import bytes_to_human, run_cmd
from utils.events import Event
from core.bitlocker_manager import BitLockerManager

logger = logging.getLogger(__name__)

# Prefixes for pseudo/virtual block devices that should never be offered as
# forensic acquisition targets.
_IGNORED_DEVICE_PREFIXES = ("loop", "ram", "dm-")


@dataclass
class StoragePartition:
    """A directly selectable partition belonging to a storage device."""
    device_path: str
    name: str
    size_bytes: int
    size_human: str
    filesystem: str = ""
    label: str = ""
    partition_type: str = ""
    is_bitlocker: bool = False


@dataclass
class StorageDevice:
    """Represents a physical storage device."""
    device_path: str          # e.g., /dev/sda
    name: str                 # e.g., sda
    size_bytes: int
    size_human: str
    model: str
    vendor: str
    connection_type: str      # HDD, SSD, USB, NVMe, etc.
    is_removable: bool
    is_read_only: bool = False
    serial: str = ""
    iscsi_portal_ip: str = ""  # iSCSI portal IP if connected via iSCSI
    iscsi_iqn: str = ""        # iSCSI IQN if connected via iSCSI
    partitions: List[StoragePartition] = None
    is_bitlocker: bool = False

    def __post_init__(self):
        # Avoid a shared mutable default while keeping callers concise.
        if self.partitions is None:
            self.partitions = []

    def __str__(self):
        return f"{self.device_path} ({self.model}, {self.size_human}, {self.connection_type})"


class DriveDetector:
    """Background device scanner for the web-only service."""

    def __init__(self, refresh_interval_ms=5000):
        self.refresh_interval_ms = refresh_interval_ms
        self.drives_updated = Event()  # List[StorageDevice]
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._previous_drives: List[StorageDevice] = []

    def start(self):
        """Start one daemon scanner thread; repeated starts are ignored."""
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self.run, daemon=True, name="drive-detector"
        )
        self._thread.start()

    def run(self):
        """Main loop - scans for drives every refresh interval."""
        logger.info("Drive detector thread started")
        while not self._stop_event.is_set():
            drives = self._scan_drives()

            # Only emit if drives changed (to reduce browser updates).
            if self._drives_changed(drives, self._previous_drives):
                self._previous_drives = drives
                self.drives_updated.emit(drives)
                logger.debug("Detected %d drives", len(drives))

            self._stop_event.wait(self.refresh_interval_ms / 1000.0)
        logger.info("Drive detector thread stopped")

    def stop(self):
        """Stop the detector thread without blocking shutdown indefinitely."""
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)

    def _drives_changed(self, current: List[StorageDevice], previous: List[StorageDevice]) -> bool:
        """Check if drive list has changed."""
        if len(current) != len(previous):
            return True
        current_paths = {d.device_path for d in current}
        previous_paths = {d.device_path for d in previous}
        return current_paths != previous_paths

    def _scan_drives(self) -> List[StorageDevice]:
        """Scan system for physical storage devices."""
        drives = []

        try:
            # Method 1: Use lsblk for comprehensive info
            drives = self._scan_with_lsblk()

            # Method 2: Fallback to /sys/block scanning
            if not drives:
                drives = self._scan_with_sysblock()

        except Exception as e:
            logger.error(f"Drive scan error: {e}")

        return drives

    def _scan_with_lsblk(self) -> List[StorageDevice]:
        """Use lsblk to detect drives."""
        drives = []

        result = run_cmd(
            ["lsblk", "-b", "-o", "NAME,SIZE,MODEL,VENDOR,TYPE,ROTA,RM,TRAN,SERIAL,FSTYPE,LABEL,PARTTYPE", "-J"],
            timeout=5,
        )
        if not result or result.returncode != 0:
            return drives

        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError as e:
            logger.warning(f"lsblk returned invalid JSON: {e}")
            return drives

        for device in data.get("blockdevices", []):
            name = device.get("name", "")
            if device.get("type") != "disk" or name.startswith(_IGNORED_DEVICE_PREFIXES):
                continue

            size_bytes = int(device.get("size", 0) or 0)
            if not self._is_connected_nbd(name, size_bytes):
                # The nbd kernel module often pre-creates /dev/nbd0 … nbdN.
                # A zero-sized device without a kernel PID is not connected
                # and must never be offered as an imaging source.
                continue

            # Handle None/empty values robustly
            model = (device.get("model") or "").strip()
            vendor = (device.get("vendor") or "").strip()
            serial = (device.get("serial") or "").strip()

            # If model is empty, try to get more info from udev
            if not model or not vendor:
                extra_info = self._get_device_info_from_udev(name)
                model = model or extra_info["model"]
                vendor = vendor or extra_info["vendor"]
                serial = serial or extra_info["serial"]

            model = model or "Unknown Device"
            vendor = vendor or "Unknown"
            serial = serial or "N/A"

            tran = (device.get("tran") or "").lower()
            rota = device.get("rota")
            if rota is None:
                rota = True  # Default to HDD if unknown

            is_removable = device.get("rm", False)
            if isinstance(is_removable, str):
                is_removable = is_removable.lower() in ("1", "true", "yes")

            conn_type = self._classify_connection(name, tran=tran, is_rotational=bool(rota))

            # Single combined lookup instead of two separate directory/iscsiadm scans
            iscsi_portal_ip, iscsi_iqn = self._get_iscsi_info_for_device(name)
            if iscsi_portal_ip or iscsi_iqn:
                conn_type = "iSCSI"
                if model == "Unknown Device":
                    model = "iSCSI LUN"
                if vendor == "Unknown":
                    vendor = "iSCSI"

            drives.append(StorageDevice(
                device_path=f"/dev/{name}",
                name=name,
                size_bytes=size_bytes,
                size_human=bytes_to_human(size_bytes),
                model=f"{vendor} {model}".strip() if vendor != "Unknown" else model,
                vendor=vendor,
                connection_type=conn_type,
                is_removable=is_removable,
                serial=serial,
                iscsi_portal_ip=iscsi_portal_ip,
                iscsi_iqn=iscsi_iqn,
                partitions=self._partitions_from_lsblk(device),
                is_bitlocker=BitLockerManager.is_bitlocker_filesystem(device.get("fstype"))
            ))

        return drives

    @staticmethod
    def _partitions_from_lsblk(device: dict) -> List[StoragePartition]:
        """Extract directly selectable partition children from an lsblk disk."""
        partitions = []
        for child in device.get("children") or []:
            if child.get("type") != "part":
                continue
            name = str(child.get("name") or "")
            if not name:
                continue
            size_bytes = int(child.get("size", 0) or 0)
            partitions.append(StoragePartition(
                device_path=f"/dev/{name}",
                name=name,
                size_bytes=size_bytes,
                size_human=bytes_to_human(size_bytes),
                filesystem=str(child.get("fstype") or ""),
                label=str(child.get("label") or ""),
                partition_type=str(child.get("parttype") or ""),
                is_bitlocker=BitLockerManager.is_bitlocker_filesystem(child.get("fstype")),
            ))
        return partitions

    @staticmethod
    def _is_connected_nbd(name: str, size_bytes: int) -> bool:
        """Return whether an NBD device represents an active connection.

        Linux may expose several pre-created ``/dev/nbdN`` devices merely
        because the nbd module is loaded. Such idle endpoints have neither a
        negotiated size nor a positive owner PID in sysfs and must not be
        selectable as forensic imaging sources.
        """
        if not re.fullmatch(r"nbd\d+", name):
            return True
        if size_bytes > 0:
            return True
        pid = DriveDetector._read_sysfs(f"/sys/block/{name}/pid")
        return bool(pid and pid.strip().isdigit() and int(pid.strip()) > 0)

    @staticmethod
    def _classify_connection(name: str, tran: str = "", is_rotational: bool = True) -> str:
        """Classify a device's connection/media type from its name and lsblk hints."""
        lname = name.lower()
        if "nvme" in lname:
            return "NVMe SSD"
        if "mmc" in lname:
            return "MMC/SD"
        if tran == "usb":
            return "USB"
        if not is_rotational:
            return "SSD"
        return "HDD"

    def _get_device_info_from_udev(self, device_name: str) -> dict:
        """Get additional device info from udevadm for USB devices."""
        info = {"model": "", "vendor": "", "serial": ""}
        try:
            result = subprocess.run(
                ["udevadm", "info", "--query=property", f"/dev/{device_name}"],
                capture_output=True, text=True, timeout=3
            )
            if result.returncode == 0:
                for line in result.stdout.strip().split("\n"):
                    if "=" in line:
                        key, value = line.split("=", 1)
                        if key == "ID_MODEL" and value:
                            info["model"] = value.strip()
                        elif key == "ID_VENDOR" and value:
                            info["vendor"] = value.strip()
                        elif key == "ID_SERIAL_SHORT" and value:
                            info["serial"] = value.strip()
                        elif key == "ID_USB_MODEL" and value and not info["model"]:
                            info["model"] = value.strip()
                        elif key == "ID_USB_VENDOR" and value and not info["vendor"]:
                            info["vendor"] = value.strip()
        except Exception as e:
            logger.debug(f"udevadm query failed for {device_name}: {e}")
        return info

    def _get_iscsi_info_for_device(self, device_name: str) -> Tuple[str, str]:
        """
        Get the (portal_ip, iqn) for a given block device, if it is backed by
        iSCSI. Previously this required two near-identical scans (one for the
        portal, one for the IQN), each re-listing /dev/disk/by-path and
        re-invoking iscsiadm. A single pass now returns both.
        """
        # Method 1: Check /dev/disk/by-path for iSCSI links
        try:
            by_path_dir = "/dev/disk/by-path"
            if os.path.exists(by_path_dir):
                for link_name in os.listdir(by_path_dir):
                    if "iscsi" not in link_name.lower():
                        continue
                    link_path = os.path.join(by_path_dir, link_name)
                    if not os.path.islink(link_path):
                        continue
                    link_target = os.path.realpath(link_path)
                    if device_name not in link_target and link_target != f"/dev/{device_name}":
                        continue

                    portal_ip = ""
                    iqn = ""
                    ip_match = re.search(r'ip-(\d+\.\d+\.\d+\.\d+)', link_name)
                    if ip_match:
                        portal_ip = ip_match.group(1)
                    # Format: ip-<IP>:<port>-iscsi-<IQN>-lun-<LUN>
                    iqn_match = re.search(r'iscsi-((?:iqn\.[^\s-]+|[^\s-]+))', link_name)
                    if iqn_match:
                        iqn = iqn_match.group(1)
                    if portal_ip or iqn:
                        return portal_ip, iqn
        except OSError as e:
            logger.debug(f"by-path check error for {device_name}: {e}")

        # Method 2: Check active iSCSI sessions
        result = run_cmd(["iscsiadm", "-m", "session"], timeout=5)
        if result and result.returncode == 0:
            for line in result.stdout.strip().split("\n"):
                if not line.strip():
                    continue
                iqn_match = re.search(r'(iqn\.[^\s]+)', line)
                portal_match = re.search(r'portal\s+(\d+\.\d+\.\d+\.\d+)', line)
                if iqn_match and portal_match:
                    iqn = iqn_match.group(1)
                    portal_ip = portal_match.group(1)
                    block_dev = self._find_block_device_by_iqn(iqn)
                    if block_dev and device_name in block_dev:
                        return portal_ip, iqn

        return "", ""

    def _find_block_device_by_iqn(self, iqn: str) -> str:
        """Find the block device associated with an iSCSI IQN."""
        try:
            scsi_path = "/sys/bus/scsi/devices"
            if not os.path.exists(scsi_path):
                return ""
            for device_dir in os.listdir(scsi_path):
                vendor_path = os.path.join(scsi_path, device_dir, "vendor")
                if not os.path.exists(vendor_path):
                    continue
                with open(vendor_path, "r") as f:
                    vendor = f.read().strip()
                if not any(tag in vendor for tag in ("iSCSI", "LIO", "IET")):
                    continue
                block_path = os.path.join(scsi_path, device_dir, "block")
                if os.path.exists(block_path):
                    block_devices = os.listdir(block_path)
                    if block_devices:
                        return f"/dev/{block_devices[0]}"
        except OSError:
            pass
        return ""

    def _scan_with_sysblock(self) -> List[StorageDevice]:
        """Fallback: scan /sys/block directory."""
        drives = []
        sys_block = "/sys/block"

        if not os.path.exists(sys_block):
            return drives

        for name in os.listdir(sys_block):
            if name.startswith(_IGNORED_DEVICE_PREFIXES):
                continue

            device_path = f"/dev/{name}"
            if not os.path.exists(device_path):
                continue

            try:
                size_bytes = int(self._read_sysfs(f"{sys_block}/{name}/size") or "0") * 512
                if not self._is_connected_nbd(name, size_bytes):
                    continue
                model = self._read_sysfs(f"{sys_block}/{name}/device/model") or "Unknown"
                vendor = self._read_sysfs(f"{sys_block}/{name}/device/vendor") or "Unknown"
                is_removable = self._read_sysfs(f"{sys_block}/{name}/removable") == "1"
                is_rotational = self._read_sysfs(f"{sys_block}/{name}/queue/rotational") == "1"

                # Same combined iSCSI lookup used by the lsblk path, so the
                # detection logic only exists in one place.
                iscsi_portal, iscsi_iqn = self._get_iscsi_info_for_device(name)

                if iscsi_portal or iscsi_iqn:
                    conn_type = "iSCSI"
                    vendor = "iSCSI"
                    model = iscsi_iqn or "iSCSI LUN"
                else:
                    tran = "usb" if is_removable else ""
                    conn_type = self._classify_connection(name, tran=tran, is_rotational=is_rotational)

                drives.append(StorageDevice(
                    device_path=device_path,
                    name=name,
                    size_bytes=size_bytes,
                    size_human=bytes_to_human(size_bytes),
                    model=f"{vendor} {model}".strip(),
                    vendor=vendor,
                    connection_type=conn_type,
                    is_removable=is_removable,
                    iscsi_portal_ip=iscsi_portal,
                    iscsi_iqn=iscsi_iqn,
                    partitions=self._partitions_from_sysblock(name)
                ))

            except (OSError, ValueError) as e:
                logger.warning(f"Error reading device {name}: {e}")
                continue

        return drives

    def _partitions_from_sysblock(self, parent_name: str) -> List[StoragePartition]:
        """Read direct partition children when lsblk is unavailable."""
        partitions = []
        parent_path = f"/sys/block/{parent_name}"
        try:
            for name in os.listdir(parent_path):
                partition_path = os.path.join(parent_path, name, "partition")
                if not os.path.isfile(partition_path):
                    continue
                size_bytes = int(self._read_sysfs(os.path.join(parent_path, name, "size")) or "0") * 512
                partitions.append(StoragePartition(
                    device_path=f"/dev/{name}",
                    name=name,
                    size_bytes=size_bytes,
                    size_human=bytes_to_human(size_bytes),
                ))
        except (OSError, ValueError) as exc:
            logger.debug("Could not read partitions for %s: %s", parent_name, exc)
        return partitions

    @staticmethod
    def _read_sysfs(path: str) -> Optional[str]:
        """Read a single-value sysfs file, returning None if it doesn't exist."""
        try:
            with open(path, "r") as f:
                return f.read().strip()
        except OSError:
            return None

    @staticmethod
    def _bytes_to_human(size_bytes: int) -> str:
        """Convert bytes to human-readable format. Kept for backward
        compatibility (e.g. utils.logger); delegates to utils.common."""
        return bytes_to_human(size_bytes)
