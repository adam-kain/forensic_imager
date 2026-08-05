"""
Drive Detection Module
======================
Automatically detects all connected physical storage devices.
Refreshes periodically to handle hot-plugging.
"""

import os
import re
import subprocess
import logging
from dataclasses import dataclass
from typing import List, Optional
from PySide6.QtCore import QThread, Signal

logger = logging.getLogger(__name__)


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

    def __str__(self):
        return f"{self.device_path} ({self.model}, {self.size_human}, {self.connection_type})"


class DriveDetector(QThread):
    """Background thread that periodically scans for storage devices."""

    drives_updated = Signal(list)  # List[StorageDevice]

    def __init__(self, refresh_interval_ms=5000, parent=None):
        super().__init__(parent)
        self.refresh_interval_ms = refresh_interval_ms
        self._running = True
        self._previous_drives = []

    def run(self):
        """Main loop - scans for drives every refresh_interval_ms."""
        logger.info("Drive detector thread started")
        while self._running:
            drives = self._scan_drives()

            # Only emit if drives changed (to reduce GUI updates)
            if self._drives_changed(drives, self._previous_drives):
                self._previous_drives = drives
                self.drives_updated.emit(drives)
                logger.debug(f"Detected {len(drives)} drives")

            self.msleep(self.refresh_interval_ms)

    def stop(self):
        """Stop the detector thread."""
        self._running = False
        self.wait(1000)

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

        try:
            result = subprocess.run(
                ["lsblk", "-d", "-b", "-o", "NAME,SIZE,MODEL,VENDOR,TYPE,ROTA,RM,TRAN,SERIAL", "-J"],
                capture_output=True, text=True, timeout=5
            )

            if result.returncode != 0:
                return drives

            import json
            data = json.loads(result.stdout)

            for device in data.get("blockdevices", []):
                name = device.get("name", "")

                # Skip loop devices and RAM disks
                if name.startswith("loop") or name.startswith("ram") or name.startswith("dm-"):
                    continue

                size_bytes = int(device.get("size", 0) or 0)
                size_human = self._bytes_to_human(size_bytes)

                # Handle None/empty values robustly
                model = (device.get("model") or "").strip()
                vendor = (device.get("vendor") or "").strip()
                serial = (device.get("serial") or "").strip()

                # If model is empty, try to get more info from udev
                if not model or not vendor:
                    extra_info = self._get_device_info_from_udev(name)
                    if extra_info["model"]:
                        model = extra_info["model"]
                    if extra_info["vendor"]:
                        vendor = extra_info["vendor"]
                    if extra_info["serial"]:
                        serial = extra_info["serial"]

                model = model or "Unknown Device"
                vendor = vendor or "Unknown"
                serial = serial or "N/A"

                # Determine connection type
                tran = (device.get("tran") or "").lower()
                rota = device.get("rota")
                if rota is None:
                    rota = True  # Default to HDD if unknown

                if "nvme" in name.lower():
                    conn_type = "NVMe SSD"
                elif "mmc" in name.lower():
                    conn_type = "MMC/SD"
                elif tran == "usb":
                    conn_type = "USB"
                elif not rota:
                    conn_type = "SSD"
                else:
                    conn_type = "HDD"

                is_removable = device.get("rm", False)
                if isinstance(is_removable, str):
                    is_removable = is_removable.lower() in ("1", "true", "yes")

                drives.append(StorageDevice(
                    device_path=f"/dev/{name}",
                    name=name,
                    size_bytes=size_bytes,
                    size_human=size_human,
                    model=f"{vendor} {model}".strip() if vendor != "Unknown" else model,
                    vendor=vendor,
                    connection_type=conn_type,
                    is_removable=is_removable,
                    serial=serial
                ))

        except (subprocess.TimeoutExpired, json.JSONDecodeError, Exception) as e:
            logger.warning(f"lsblk scan failed: {e}")

        return drives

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

    def _scan_with_sysblock(self) -> List[StorageDevice]:
        """Fallback: scan /sys/block directory."""
        drives = []
        sys_block = "/sys/block"

        if not os.path.exists(sys_block):
            return drives

        for name in os.listdir(sys_block):
            # Skip non-physical devices
            if name.startswith("loop") or name.startswith("ram") or name.startswith("dm-"):
                continue

            device_path = f"/dev/{name}"
            if not os.path.exists(device_path):
                continue

            try:
                # Read size
                with open(f"{sys_block}/{name}/size", "r") as f:
                    size_bytes = int(f.read().strip()) * 512

                # Read model
                model_file = f"{sys_block}/{name}/device/model"
                model = "Unknown"
                if os.path.exists(model_file):
                    with open(model_file, "r") as f:
                        model = f.read().strip()

                # Read vendor
                vendor_file = f"{sys_block}/{name}/device/vendor"
                vendor = "Unknown"
                if os.path.exists(vendor_file):
                    with open(vendor_file, "r") as f:
                        vendor = f.read().strip()

                # Check if removable
                removable_file = f"{sys_block}/{name}/removable"
                is_removable = False
                if os.path.exists(removable_file):
                    with open(removable_file, "r") as f:
                        is_removable = f.read().strip() == "1"

                # Check rotation (SSD vs HDD)
                rota_file = f"{sys_block}/{name}/queue/rotational"
                is_hdd = True
                if os.path.exists(rota_file):
                    with open(rota_file, "r") as f:
                        is_hdd = f.read().strip() == "1"

                # Check if this is an iSCSI device
                is_iscsi = False
                iscsi_iqn = ""
                iscsi_portal = ""

                # Method 1: Check /sys/block/<name>/device symlink for iSCSI markers
                try:
                    scsi_device_link = os.path.join(sys_block, name, "device")
                    if os.path.exists(scsi_device_link) and os.path.islink(scsi_device_link):
                        real_path = os.path.realpath(scsi_device_link)
                        logger.info(f"Device {name} device path: {real_path}")
                        if "iscsi" in real_path.lower() or "ip-" in real_path:
                            is_iscsi = True
                            path_parts = real_path.split("/")
                            for part in path_parts:
                                if part.startswith("iqn."):
                                    iscsi_iqn = part
                                elif part.startswith("ip-"):
                                    ip_match = re.search(r'ip-(\d+\.\d+\.\d+\.\d+)', part)
                                    if ip_match:
                                        iscsi_portal = ip_match.group(1)
                except Exception as e:
                    logger.debug(f"Method 1 error for {name}: {e}")

                # Method 2: Check /dev/disk/by-path for iSCSI links
                if not is_iscsi:
                    try:
                        by_path_dir = "/dev/disk/by-path"
                        if os.path.exists(by_path_dir):
                            logger.info(f"Checking by-path for {name}")
                            for link_name in os.listdir(by_path_dir):
                                if "iscsi" in link_name.lower():
                                    link_path = os.path.join(by_path_dir, link_name)
                                    if os.path.islink(link_path):
                                        link_target = os.path.realpath(link_path)
                                        logger.info(f"by-path: {link_name} -> {link_target}")
                                        if link_target == device_path or name in link_target:
                                            is_iscsi = True
                                            ip_match = re.search(r'ip-(\d+\.\d+\.\d+\.\d+)', link_name)
                                            if ip_match:
                                                iscsi_portal = ip_match.group(1)
                                            iqn_match = re.search(r'(iqn\.[^-]+)', link_name)
                                            if iqn_match and not iscsi_iqn:
                                                iscsi_iqn = iqn_match.group(1)
                                            break
                    except Exception as e:
                        logger.debug(f"Method 2 error for {name}: {e}")

                # Method 3: Check /sys/class/iscsi_session for portal info
                if not is_iscsi:
                    try:
                        iscsi_session_dir = "/sys/class/iscsi_session"
                        if os.path.exists(iscsi_session_dir):
                            logger.info(f"Checking iscsi_session for {name}")
                            for session in os.listdir(iscsi_session_dir):
                                session_path = os.path.join(iscsi_session_dir, session)
                                targetname_file = os.path.join(session_path, "targetname")
                                if os.path.exists(targetname_file):
                                    with open(targetname_file, "r") as f:
                                        session_iqn = f.read().strip()
                                    device_dir = os.path.join(session_path, "device")
                                    if os.path.exists(device_dir):
                                        for subdir in os.listdir(device_dir):
                                            subdir_path = os.path.join(device_dir, subdir)
                                            if os.path.islink(subdir_path):
                                                subdir_target = os.path.realpath(subdir_path)
                                                if name in subdir_target:
                                                    is_iscsi = True
                                                    if not iscsi_iqn:
                                                        iscsi_iqn = session_iqn
                                                    conn_dir = os.path.join(session_path, "..", "..", "iscsi_connection")
                                                    if os.path.exists(conn_dir):
                                                        for conn in os.listdir(conn_dir):
                                                            addr_file = os.path.join(conn_dir, conn, "address")
                                                            if os.path.exists(addr_file):
                                                                with open(addr_file, "r") as f:
                                                                    iscsi_portal = f.read().strip()
                                                                    break
                    except Exception as e:
                        logger.debug(f"Method 3 error for {name}: {e}")

                if is_iscsi:
                    logger.info(f"iSCSI detected for {name}: IQN={iscsi_iqn}, Portal={iscsi_portal}")

                # Determine connection type
                if is_iscsi:
                    conn_type = "iSCSI"
                    vendor = "iSCSI"
                    model = iscsi_iqn if iscsi_iqn else "iSCSI LUN"
                elif "nvme" in name.lower():
                    conn_type = "NVMe SSD"
                elif "mmc" in name.lower():
                    conn_type = "MMC/SD"
                elif is_removable:
                    conn_type = "USB"
                elif not is_hdd:
                    conn_type = "SSD"
                else:
                    conn_type = "HDD"

                drives.append(StorageDevice(
                    device_path=device_path,
                    name=name,
                    size_bytes=size_bytes,
                    size_human=self._bytes_to_human(size_bytes),
                    model=f"{vendor} {model}".strip(),
                    vendor=vendor,
                    connection_type=conn_type,
                    is_removable=is_removable,
                    iscsi_portal_ip=iscsi_portal
                ))

            except Exception as e:
                logger.warning(f"Error reading device {name}: {e}")
                continue

        return drives

    @staticmethod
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
