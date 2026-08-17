"""
iSCSI Manager Module
====================
Handles iSCSI discovery, login, logout, and device enumeration.
Requires: open-iscsi (iscsiadm)
"""

import os
import re
import shutil
import socket
import struct
import subprocess
import logging
import time
import threading
import concurrent.futures
from dataclasses import dataclass
from typing import List, Optional, Tuple

from utils.common import run_cmd
from utils.events import Event

logger = logging.getLogger(__name__)

# Fixed initiator IQN used for all iSCSI sessions (vendor-specific requirement).
INITIATOR_IQN = "iqn.2013-06.com.logicube.falcon:initiator"


def caesar_encode(string: str, shift: int = 4) -> str:
    """Generate the Logicube password from an IQN.

    Logicube removes every non-alphabetic IQN character first, then shifts
    each remaining lowercase letter by four positions.  IQN values are
    normally lowercase; handling uppercase explicitly keeps the helper
    deterministic for all input.
    """
    cipher = []
    for char in string:
        if 'a' <= char <= 'z':
            cipher.append(chr((ord(char) - ord('a') + shift) % 26 + ord('a')))
        elif 'A' <= char <= 'Z':
            cipher.append(chr((ord(char) - ord('A') + shift) % 26 + ord('A')))
    return ''.join(cipher)


@dataclass
class ISCSITarget:
    """Represents a discovered iSCSI target."""
    iqn: str                    # e.g., iqn.2024-01.com.vendor:disk1
    portal: str                 # e.g., 192.168.1.100:3260
    portal_ip: str              # e.g., 192.168.1.100
    is_logged_in: bool = False
    block_device: str = ""      # e.g., /dev/sdc (after login)
    device_name: str = ""       # e.g., sdc
    size_human: str = "Unknown"
    model: str = "iSCSI LUN"
    vendor: str = "iSCSI"
    chap_username: str = ""     # CHAP authentication username
    chap_password: str = ""     # CHAP authentication password

    @property
    def display_name(self) -> str:
        return f"{self.iqn} @ {self.portal_ip}"


class ISCSIManager:
    """Manages iSCSI operations using standard-library background threads."""

    def __init__(self):
        self.discovery_complete = Event()  # List[ISCSITarget]
        self.login_complete = Event()      # success, message
        self.logout_complete = Event()     # success, message
        self.cleanup_complete = Event()    # success, message
        self._thread: Optional[threading.Thread] = None
        self._operation_lock = threading.Lock()

    def _start_operation(self, operation: str, target=None) -> bool:
        """Start one asynchronous operation without sharing Qt thread state."""
        with self._operation_lock:
            if self._thread and self._thread.is_alive():
                logger.warning("iSCSI operation already in progress")
                return False
            self._thread = threading.Thread(
                target=self._run_operation,
                args=(operation, target),
                daemon=True,
                name=f"iscsi-{operation}",
            )
            self._thread.start()
            return True

    def discover(self, portal_ip: str = ""):
        """Start discovery on a specific portal or all available."""
        return self._start_operation("discover", portal_ip)

    def cleanup(self):
        """Start iSCSI cleanup in a background thread."""
        return self._start_operation("cleanup")

    def login(self, target: ISCSITarget):
        """Login to a specific target."""
        return self._start_operation("login", target)

    def logout(self, target: ISCSITarget):
        """Logout from a specific target."""
        return self._start_operation("logout", target)

    def _run_operation(self, operation: str, target=None):
        """Execute one queued operation and emit the matching event."""
        if operation == "discover":
            self.discovery_complete.emit(self._do_discovery(target))
        elif operation == "login":
            success, msg = self._do_login(target)
            self.login_complete.emit(success, msg)
        elif operation == "logout":
            success, msg = self._do_logout(target)
            self.logout_complete.emit(success, msg)
        elif operation == "cleanup":
            success, msg = self.cleanup_iscsi()
            self.cleanup_complete.emit(success, msg)

    def _check_iscsiadm(self) -> bool:
        """Check if iscsiadm is installed."""
        result = run_cmd(["which", "iscsiadm"], timeout=5)
        return bool(result and result.returncode == 0)

    def _iscsiadm_sessions(self) -> Optional[str]:
        """Run `iscsiadm -m session` and return stdout, or None on failure.
        This exact call is used by several methods (discovery dedup, login
        verification, logout, connected-device listing); centralizing it
        means the invocation pattern only needs to be right in one place.
        """
        result = run_cmd(["iscsiadm", "-m", "session"], timeout=10)
        if result and result.returncode == 0:
            return result.stdout
        return None

    @staticmethod
    def _systemctl(action: str, unit: str, timeout: float = 10) -> None:
        """Best-effort systemctl call; failures are logged but never raised,
        matching the previous fire-and-forget behavior."""
        run_cmd(["systemctl", action, unit], timeout=timeout)

    @staticmethod
    def _purge_dir_contents(directory: str) -> None:
        """Remove all subdirectories inside `directory`, if it exists.
        Used to clear the iscsiadm node/send_targets databases during reset.
        """
        if not os.path.exists(directory):
            return
        for item in os.listdir(directory):
            item_path = os.path.join(directory, item)
            if os.path.isdir(item_path):
                shutil.rmtree(item_path, ignore_errors=True)

    def _do_discovery(self, portal_ip: str = "") -> List[ISCSITarget]:
        """Discover iSCSI targets."""
        targets = []

        if not self._check_iscsiadm():
            logger.error("iscsiadm not found. Please install open-iscsi.")
            return targets

        try:
            # Ensure iscsid is running
            self._ensure_iscsid()

            if portal_ip:
                # Discovery on specific portal
                targets = self._discover_portal(portal_ip)
            else:
                # Try common multicast discovery or scan known portals
                # First, try to get existing portals from previous discovery
                targets = self._discover_all_portals()

        except Exception as e:
            logger.error(f"iSCSI discovery error: {e}")

        return targets

    def _ensure_iscsid(self):
        """Ensure iscsid daemon is running and initiator IQN is set."""
        try:
            # Set fixed initiator IQN
            self._set_initiator_iqn()

            result = run_cmd(["pgrep", "iscsid"], timeout=2, text=False)
            if not result or result.returncode != 0:
                self._systemctl("start", "iscsid")
                time.sleep(1)
        except Exception as e:
            logger.warning(f"Could not ensure iscsid: {e}")

    def _set_initiator_iqn(self):
        """Set the fixed initiator IQN for all iSCSI operations."""
        initiator_file = "/etc/iscsi/initiatorname.iscsi"
        try:
            # Check current initiator name
            current = ""
            if os.path.exists(initiator_file):
                with open(initiator_file, "r") as f:
                    for line in f:
                        if line.startswith("InitiatorName="):
                            current = line.strip().split("=", 1)[1]
                            break

            # Update if different
            if current != INITIATOR_IQN:
                # Backup original if exists
                if os.path.exists(initiator_file) and not os.path.exists(f"{initiator_file}.backup"):
                    shutil.copy2(initiator_file, f"{initiator_file}.backup")

                with open(initiator_file, "w") as f:
                    f.write("## DO NOT EDIT OR REMOVE THIS FILE!\n")
                    f.write("## If you remove this file, the iSCSI daemon will not start.\n")
                    f.write(f"InitiatorName={INITIATOR_IQN}\n")

                logger.info(f"Set iSCSI initiator IQN to: {INITIATOR_IQN}")

                # Restart iscsid to apply new initiator name
                self._systemctl("restart", "iscsid")
                time.sleep(1)
        except Exception as e:
            logger.warning(f"Could not set initiator IQN: {e}")

    def _discover_portal(self, portal_ip: str) -> List[ISCSITarget]:
        """Discover targets on a specific portal."""
        targets = []
        portal = f"{portal_ip}:3260"

        try:
            result = subprocess.run(
                ["iscsiadm", "-m", "discovery", "-t", "sendtargets", "-p", portal],
                capture_output=True, text=True, timeout=30
            )

            if result.returncode == 0:
                for line in result.stdout.strip().split("\n"):
                    if line.strip():
                        # Parse: 192.168.1.100:3260,1 iqn.2024-01.com.vendor:disk1
                        match = re.match(r'(\S+)\s+(\S+)', line.strip())
                        if match:
                            portal_full = match.group(1)
                            iqn = match.group(2)
                            portal_ip_only = portal_full.split(":")[0]

                            # Check if already logged in (match by IQN + portal)
                            is_logged_in = self._is_logged_in(iqn, portal_full)
                            block_dev = ""
                            if is_logged_in:
                                block_dev = self._find_block_device(iqn)

                            # Avoid duplicate entries for same IQN+portal combo
                            already_exists = any(
                                t.iqn == iqn and t.portal == portal_full for t in targets
                            )
                            if not already_exists:
                                targets.append(ISCSITarget(
                                    iqn=iqn,
                                    portal=portal_full,
                                    portal_ip=portal_ip_only,
                                    is_logged_in=is_logged_in,
                                    block_device=block_dev
                                ))
            else:
                logger.warning(f"Discovery failed: {result.stderr}")

        except subprocess.TimeoutExpired:
            logger.warning(f"Discovery timeout for portal {portal}")
        except Exception as e:
            logger.error(f"Discovery error for portal {portal}: {e}")

        return targets

    def _discover_all_portals(self) -> List[ISCSITarget]:
        """Scan all local network subnets for iSCSI targets using parallel threads."""
        all_targets = []
        scanned = set()

        # First, try to read existing known portals from iscsi database
        try:
            result = subprocess.run(
                ["iscsiadm", "-m", "node"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                known_portals = set()
                for line in result.stdout.strip().split("\n"):
                    parts = line.strip().split()
                    if len(parts) >= 2:
                        portal = parts[1] if parts[1].startswith("[") else parts[0]
                        ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', portal)
                        if ip_match:
                            known_portals.add(ip_match.group(1))

                for portal_ip in known_portals:
                    targets = self._discover_portal(portal_ip)
                    all_targets.extend(targets)
                    scanned.add(portal_ip)
        except Exception as e:
            logger.debug(f"Could not read known portals: {e}")

        # Scan all local network interfaces in parallel
        subnets = self._get_local_subnets()
        if subnets:
            logger.info(f"Scanning {len(subnets)} subnet(s) for iSCSI targets: {subnets}")
            all_targets.extend(self._scan_subnets_parallel(subnets, scanned))

        return all_targets

    def _get_local_subnets(self) -> List[str]:
        """Get all local IPv4 subnets from network interfaces (excluding loopback)."""
        subnets = []
        try:
            # Parse local network interfaces via "ip" command
            result = subprocess.run(
                ["ip", "-4", "-o", "addr", "show"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                for line in result.stdout.strip().split("\n"):
                    # Parse: 2: eth0    inet 192.168.1.50/24 brd 192.168.1.255 scope global dynamic eth0
                    match = re.search(r'inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)', line)
                    if match:
                        ip = match.group(1)
                        prefix = int(match.group(2))
                        # Skip loopback
                        if ip.startswith("127."):
                            continue
                        # Calculate subnet
                        ip_int = struct.unpack("!I", socket.inet_aton(ip))[0]
                        mask_int = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
                        subnet_int = ip_int & mask_int
                        subnet_ip = socket.inet_ntoa(struct.pack("!I", subnet_int))
                        subnet = f"{subnet_ip}/{prefix}"
                        if subnet not in subnets:
                            subnets.append(subnet)
            else:
                # Fallback: try ifconfig
                result = subprocess.run(
                    ["ifconfig"],
                    capture_output=True, text=True, timeout=5
                )
                if result.returncode == 0:
                    for line in result.stdout.strip().split("\n"):
                        match = re.search(r'inet\s+(\d+\.\d+\.\d+\.\d+)\s+.*mask\s+(\d+\.\d+\.\d+\.\d+)', line, re.IGNORECASE)
                        if match:
                            ip = match.group(1)
                            mask = match.group(2)
                            if ip.startswith("127."):
                                continue
                            mask_int = struct.unpack("!I", socket.inet_aton(mask))[0]
                            ip_int = struct.unpack("!I", socket.inet_aton(ip))[0]
                            prefix = bin(mask_int).count('1')
                            subnet_int = ip_int & mask_int
                            subnet_ip = socket.inet_ntoa(struct.pack("!I", subnet_int))
                            subnet = f"{subnet_ip}/{prefix}"
                            if subnet not in subnets:
                                subnets.append(subnet)
        except Exception as e:
            logger.warning(f"Could not determine local subnets: {e}")

        if not subnets:
            logger.warning("No local subnets found for iSCSI discovery")

        return subnets

    def _scan_subnets_parallel(self, subnets: List[str], already_scanned: set) -> List[ISCSITarget]:
        """Scan local subnets for iSCSI targets using optimized parallel port checks."""
        all_targets = []

        def scan_subnet(subnet: str) -> List[ISCSITarget]:
            """Scan a single subnet: gateway first, then common server IPs in parallel."""
            targets = []
            try:
                ip, prefix = subnet.split('/')
                prefix = int(prefix)
                ip_int = struct.unpack("!I", socket.inet_aton(ip))[0]

                # Build prioritized IP list: gateway (.1) first, then common server IPs
                prioritized_offsets = [1]  # Gateway first
                # Common server IPs (.10-.20, .100-.110, .200-.210)
                prioritized_offsets.extend(range(10, 21))
                prioritized_offsets.extend(range(100, 111))
                prioritized_offsets.extend(range(200, 211))

                host_count = min(2 ** (32 - prefix), 256)
                candidate_ips = []
                for offset in prioritized_offsets:
                    if offset < host_count:
                        host_int = ip_int + offset
                        host_ip = socket.inet_ntoa(struct.pack("!I", host_int))
                        if host_ip not in already_scanned:
                            candidate_ips.append(host_ip)

                # Parallel port check with short timeout
                def check_and_discover(host_ip: str) -> List[ISCSITarget]:
                    if self._check_port(host_ip, 3260, timeout=0.3):
                        return self._discover_portal(host_ip)
                    return []

                with concurrent.futures.ThreadPoolExecutor(max_workers=16) as executor:
                    future_to_ip = {executor.submit(check_and_discover, ip_addr): ip_addr for ip_addr in candidate_ips}
                    for future in concurrent.futures.as_completed(future_to_ip):
                        if not self._running:
                            break
                        try:
                            discovered = future.result()
                            targets.extend(discovered)
                            if len(targets) >= 5:
                                break
                        except Exception:
                            pass

            except Exception as e:
                logger.debug(f"Subnet scan error for {subnet}: {e}")
            return targets

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(subnets), 4)) as executor:
            future_to_subnet = {executor.submit(scan_subnet, s): s for s in subnets}
            for future in concurrent.futures.as_completed(future_to_subnet):
                subnet = future_to_subnet[future]
                try:
                    targets = future.result()
                    all_targets.extend(targets)
                    logger.info(f"Subnet {subnet}: found {len(targets)} target(s)")
                except Exception as e:
                    logger.debug(f"Subnet {subnet} scan failed: {e}")

        return all_targets

    def _check_port(self, ip: str, port: int, timeout: float = 1.0) -> bool:
        """Quickly check if a port is open."""
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except OSError:
            return False

    def _is_logged_in(self, iqn: str, portal: str) -> bool:
        """Check if a session exists for this target (IQN + portal)."""
        sessions = self._iscsiadm_sessions()
        if sessions is None:
            return False
        return any(iqn in line and portal in line for line in sessions.strip().split("\n"))

    def _find_block_device(self, iqn: str) -> str:
        """Find the block device associated with a logged-in iSCSI target."""
        try:
            # Walk /sys/bus/scsi/devices to find iSCSI devices
            scsi_path = "/sys/bus/scsi/devices"
            if os.path.exists(scsi_path):
                for device_dir in os.listdir(scsi_path):
                    vendor_path = os.path.join(scsi_path, device_dir, "vendor")
                    model_path = os.path.join(scsi_path, device_dir, "model")
                    if os.path.exists(vendor_path):
                        with open(vendor_path, "r") as f:
                            vendor = f.read().strip()
                        if "iSCSI" in vendor or "LIO" in vendor or "IET" in vendor:
                            # Find the block device
                            block_path = os.path.join(scsi_path, device_dir, "block")
                            if os.path.exists(block_path):
                                blocks = os.listdir(block_path)
                                if blocks:
                                    return f"/dev/{blocks[0]}"

            # Fallback: check /dev/disk/by-path for iscsi paths
            by_path = "/dev/disk/by-path"
            if os.path.exists(by_path):
                for link in os.listdir(by_path):
                    if "iscsi" in link and iqn.split(":")[-1] in link:
                        real_path = os.path.realpath(os.path.join(by_path, link))
                        if real_path.startswith("/dev/sd"):
                            return real_path

        except Exception as e:
            logger.debug(f"Could not find block device for {iqn}: {e}")

        return ""

    def _do_login(self, target: ISCSITarget) -> Tuple[bool, str]:
        """Login to an iSCSI target with optional CHAP authentication.

        Performs a full reset of the iSCSI subsystem before connecting
        to ensure a clean state, matching the manual workflow exactly.
        """
        if not self._check_iscsiadm():
            return False, "iscsiadm not found. Install open-iscsi."

        try:
            # === FULL RESET: stop daemon, purge DB, restart ===
            # (Matches manual workflow: no logoutall, just stop/purge/start)

            # 1. Stop iscsid service and socket
            self._systemctl("stop", "iscsid")
            self._systemctl("stop", "iscsid.socket")

            # 2. Purge ALL node and send_targets databases
            self._purge_dir_contents("/var/lib/iscsi/nodes")
            self._purge_dir_contents("/var/lib/iscsi/send_targets")

            # 3. Restart iscsid
            self._systemctl("start", "iscsid")

            # === FRESH CONNECT ===
            # 4. Discover on the specific portal
            disc_result = subprocess.run(
                ["iscsiadm", "-m", "discovery", "-t", "sendtargets", "-p", target.portal],
                capture_output=True, text=True, timeout=30
            )
            if disc_result.returncode != 0:
                return False, f"Discovery failed: {disc_result.stderr}"

            # 5. Configure CHAP authentication if username provided (password may be blank)
            if target.chap_username:
                auth_result = self._configure_chap(target)
                if not auth_result[0]:
                    return auth_result
            else:
                # Disable CHAP to ensure clean state
                self._clear_chap(target)

            # 6. Login
            result = subprocess.run(
                ["iscsiadm", "-m", "node", "-T", target.iqn, "-p", target.portal, "--login"],
                capture_output=True, text=True, timeout=60
            )

            if result.returncode == 0:
                # Wait a moment for device to appear
                time.sleep(2)
                block_dev = self._find_block_device(target.iqn)
                if block_dev:
                    return True, f"Logged in. Device: {block_dev}"
                else:
                    return True, "Logged in. Scanning for device..."
            else:
                return False, f"Login failed: {result.stderr}"

        except subprocess.TimeoutExpired:
            return False, "Login timeout"
        except Exception as e:
            return False, f"Login error: {e}"

    def _configure_chap(self, target: ISCSITarget) -> Tuple[bool, str]:
        """Configure CHAP authentication for a target."""
        # Credentials are never written to the log (previously the plaintext
        # password was logged twice here) — only the fact that CHAP is being
        # configured, and for whom.
        logger.info(f"Configuring CHAP for {target.iqn} (username: {target.chap_username or '<none>'})")
        try:
            # Set CHAP username (node.session.auth.username)
            result = subprocess.run(
                ["iscsiadm", "-m", "node", "-T", target.iqn, "-p", target.portal,
                 "--op=update", "--name=node.session.auth.authmethod", "--value=CHAP"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode != 0:
                return False, f"Failed to set authmethod: {result.stderr}"

            # Set CHAP username
            result = subprocess.run(
                ["iscsiadm", "-m", "node", "-T", target.iqn, "-p", target.portal,
                 "--op=update", "--name=node.session.auth.username", f"--value={target.chap_username}"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode != 0:
                return False, f"Failed to set CHAP username: {result.stderr}"

            # Set CHAP password
            result = subprocess.run(
                ["iscsiadm", "-m", "node", "-T", target.iqn, "-p", target.portal,
                 "--op=update", "--name=node.session.auth.password", f"--value={target.chap_password}"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode != 0:
                return False, "Failed to set CHAP password"

            logger.info(f"CHAP configured for {target.iqn} with username: {target.chap_username}")
            return True, "CHAP configured"

        except Exception as e:
            return False, f"CHAP configuration error: {e}"

    def _clear_chap(self, target: ISCSITarget):
        """Clear CHAP authentication settings for a target."""
        try:
            subprocess.run(
                ["iscsiadm", "-m", "node", "-T", target.iqn, "-p", target.portal,
                 "--op=update", "--name=node.session.auth.authmethod", "--value=None"],
                capture_output=True, timeout=5
            )
        except Exception:
            pass

    def _do_logout(self, target: ISCSITarget) -> Tuple[bool, str]:
        """Logout from an iSCSI target."""
        if not self._check_iscsiadm():
            return False, "iscsiadm not found."

        try:
            # First, try to find the active session for this target
            sessions = self._iscsiadm_sessions()
            if not sessions or not sessions.strip():
                return False, "No active iSCSI sessions found."

            session_id = None
            for line in sessions.strip().split("\n"):
                if target.iqn in line:
                    # Parse session ID from line: "tcp: [1] <iqn> ..."
                    sid_match = re.search(r'\[(\d+)\]', line)
                    if sid_match:
                        session_id = sid_match.group(1)
                        break
            
            if session_id:
                # Logout using session ID (more reliable)
                result = subprocess.run(
                    ["iscsiadm", "-m", "session", "-r", session_id, "--logout"],
                    capture_output=True, text=True, timeout=30
                )
            else:
                # Fallback: try portal-based logout
                portal = target.portal if target.portal else f"{target.portal_ip}:3260" if target.portal_ip else ""
                if not portal:
                    return False, "Cannot determine portal for logout."
                
                result = subprocess.run(
                    ["iscsiadm", "-m", "node", "-T", target.iqn, "-p", portal, "--logout"],
                    capture_output=True, text=True, timeout=30
                )

            if result.returncode == 0:
                return True, "Logged out successfully"
            else:
                return False, f"Logout failed: {result.stderr or result.stdout}"

        except subprocess.TimeoutExpired:
            return False, "Logout timeout"
        except Exception as e:
            return False, f"Logout error: {e}"

    def cleanup_iscsi(self) -> Tuple[bool, str]:
        """Perform full iSCSI cleanup: logout all sessions, stop iscsid,
        purge node/send_targets databases, and restart iscsid.
        """
        try:
            # Step 1: Logout from all active sessions
            sessions = self._iscsiadm_sessions()
            if sessions and sessions.strip():
                subprocess.run(
                    ["iscsiadm", "-m", "node", "--logoutall=all"],
                    capture_output=True, timeout=30
                )

            # Step 2: Stop iscsid service and socket
            self._systemctl("stop", "iscsid")
            self._systemctl("stop", "iscsid.socket")

            # Step 3: Purge node and send_targets databases
            self._purge_dir_contents("/var/lib/iscsi/nodes")
            self._purge_dir_contents("/var/lib/iscsi/send_targets")

            # Step 4: Restart iscsid
            self._systemctl("start", "iscsid")

            logger.info("iSCSI cleanup completed successfully")
            return True, "iSCSI cleanup completed. All old connections cleared."

        except Exception as e:
            logger.error(f"iSCSI cleanup failed: {e}")
            return False, f"iSCSI cleanup failed: {e}"

    def get_connected_iscsi_devices(self) -> List[dict]:
        """Return every active iSCSI session with its current device details.

        The session remains visible even while Linux is still enumerating the
        block device after login, which keeps the web overview truthful during
        that short transition.
        """
        devices = []
        sessions = self._iscsiadm_sessions()
        if not sessions:
            return devices

        for line in sessions.strip().split("\n"):
            if not line.strip():
                continue
            # Common iscsiadm formats include either:
            #   tcp: [1] 192.168.1.100:3260,1 iqn.2024-01.example:disk
            # or a descriptive "portal 192.168.1.100:3260" suffix.
            iqn_match = re.search(r'(iqn\.[^\s]+)', line)
            portal_match = re.search(
                r'(?:portal\s+)?(\d{1,3}(?:\.\d{1,3}){3}:\d+)(?:,\d+)?', line
            )
            if not iqn_match:
                continue

            iqn = iqn_match.group(1)
            portal = portal_match.group(1) if portal_match else ""
            portal_ip = portal.split(':', 1)[0] if portal else ""
            block_dev = self._find_block_device(iqn)
            devices.append({
                "iqn": iqn,
                "portal": portal,
                "portal_ip": portal_ip,
                "block_device": block_dev,
                "device_name": os.path.basename(block_dev) if block_dev else "",
                "type": "iSCSI",
            })

        return devices
