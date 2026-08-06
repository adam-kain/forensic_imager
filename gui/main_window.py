"""
Main GUI Window - Multi-Job Support
===================================
Supports multiple concurrent imaging jobs with individual progress tracking.
"""

import os
import logging
from datetime import datetime
from pathlib import Path

from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QComboBox, QLineEdit, QSpinBox,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QProgressBar, QGroupBox, QRadioButton, QButtonGroup,
    QCheckBox, QFileDialog, QMessageBox, QTextEdit,
    QSplitter, QTabWidget, QFrame, QSizePolicy, QDoubleSpinBox,
    QDialog, QDialogButtonBox, QFormLayout, QStackedWidget,
    QMenu
)
from PySide6.QtCore import Qt, QTimer, Signal, Slot
from PySide6.QtGui import QFont, QIcon, QAction

from core.drive_detector import DriveDetector, StorageDevice
from core.imaging_engine import (
    DDImager, E01Imager, ImagingConfig, 
    ImageFormat, CompressionLevel, ImagingProgress
)
from core.job_manager import JobManager, ImagingJob, JobStatus
from core.iscsi_manager import ISCSIManager, ISCSITarget, caesar_encode
from utils.destination_validator import DestinationValidator
from utils.logger import (
    GUILogHandler, log_device_inventory, log_imaging_start,
    log_imaging_complete, log_imaging_error, log_imaging_cancelled,
    write_activity_log_to_destination, flush_log
)

logger = logging.getLogger(__name__)


class JobDetailsDialog(QDialog):
    """Dialog showing detailed information for a specific job."""

    def __init__(self, job: ImagingJob, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"Job Details: {job.job_id}")
        self.setMinimumSize(700, 500)

        layout = QVBoxLayout(self)

        # Job info
        info_text = f"""
<b>Job ID:</b> {job.job_id}<br>
<b>Status:</b> {job.status.value}<br>
<b>Source:</b> {job.config.source_device}<br>
<b>Destination:</b> {job.config.destination_path}<br>
<b>Format:</b> {job.config.image_format.value}<br>
<b>Started:</b> {job.start_time.strftime("%Y-%m-%d %H:%M:%S") if job.start_time else "N/A"}<br>
<b>Ended:</b> {job.end_time.strftime("%Y-%m-%d %H:%M:%S") if job.end_time else "N/A"}<br>
<b>Duration:</b> {self._format_duration(job.duration_seconds)}
        """
        info_label = QLabel(info_text)
        info_label.setTextFormat(Qt.RichText)
        layout.addWidget(info_label)

        # Log output
        log_label = QLabel("Activity Log:")
        log_label.setStyleSheet("font-weight: bold; color: #0d7377;")
        layout.addWidget(log_label)

        log_output = QTextEdit()
        log_output.setReadOnly(True)
        log_output.setStyleSheet("""
            QTextEdit {
                background-color: #1e1e1e;
                color: #e0e0e0;
                border: 1px solid #444444;
                font-family: monospace;
                font-size: 9pt;
            }
        """)
        log_output.setText("\n".join(job.log_messages))
        layout.addWidget(log_output)

        # Buttons
        buttons = QDialogButtonBox(QDialogButtonBox.Ok)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)

    @staticmethod
    def _format_duration(seconds: float) -> str:
        if seconds < 60:
            return f"{seconds:.1f}s"
        elif seconds < 3600:
            return f"{seconds/60:.1f}m"
        else:
            return f"{seconds/3600:.1f}h"


class MainWindow(QMainWindow):
    """Main application window with multi-job support."""

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Forensic Storage Imager v2.0 - Multi-Job")
        self.setMinimumSize(1200, 900)

        # State
        self.current_drives = []
        self.selected_drive = None
        self.job_manager = JobManager()
        self.iscsi_manager = ISCSIManager()
        self.iscsi_targets = []

        # Setup UI
        self._setup_ui()

        # Connect job manager signals (UI updates via timer to avoid race conditions)
        self.job_manager.job_started.connect(self._on_job_started)
        self.job_manager.job_progress.connect(self._on_job_progress)
        self.job_manager.job_log.connect(self._on_job_log)
        self.job_manager.job_finished.connect(self._on_job_finished)
        self.job_manager.job_list_changed.connect(self._on_job_list_changed)

        # Connect iSCSI signals
        self.iscsi_manager.discovery_complete.connect(self._on_iscsi_discovery)
        self.iscsi_manager.login_complete.connect(self._on_iscsi_login)
        self.iscsi_manager.logout_complete.connect(self._on_iscsi_logout)
        self.iscsi_manager.cleanup_complete.connect(self._on_iscsi_cleanup)

        # Auto-scan timer for iSCSI discovery
        self._iscsi_scan_timer = QTimer(self)
        self._iscsi_scan_timer.timeout.connect(self._auto_discover_iscsi)
        self._iscsi_scan_timer.start(30000)  # 30 seconds default

        # Timer for smooth UI updates from main thread only
        self._ui_update_timer = QTimer(self)
        self._ui_update_timer.timeout.connect(self._update_jobs_table)
        self._ui_update_timer.start(500)  # Update every 500ms
        self._pending_ui_update = False

        # Start drive detector
        self.drive_detector = DriveDetector(refresh_interval_ms=5000)
        self.drive_detector.drives_updated.connect(self._update_drive_table)
        self.drive_detector.start()

        # Initial drive scan
        self._update_drive_table([])

        logger.info("MainWindow initialized")

    def _setup_ui(self):
        """Build the user interface."""
        central_widget = QWidget()
        self.setCentralWidget(central_widget)

        main_layout = QVBoxLayout(central_widget)
        main_layout.setSpacing(12)
        main_layout.setContentsMargins(16, 16, 16, 16)

        # === HEADER ===
        header = QLabel("FORENSIC STORAGE IMAGER - Multi-Job Edition")
        header.setObjectName("header")
        header.setAlignment(Qt.AlignCenter)
        header.setStyleSheet("font-size: 18pt; font-weight: 700; color: #0d7377; padding: 8px;")
        main_layout.addWidget(header)

        # === TAB WIDGET ===
        self.tab_widget = QTabWidget()

        # Tab 1: New Job
        self.tab_widget.addTab(self._create_new_job_tab(), "New Job")

        # Tab 2: Active Jobs
        self.tab_widget.addTab(self._create_jobs_tab(), "Jobs")

        # Tab 3: iSCSI
        self.tab_widget.addTab(self._create_iscsi_tab(), "iSCSI")

        main_layout.addWidget(self.tab_widget, stretch=1)

        # Status bar
        self.statusBar().showMessage("Ready | Running as root")
        self.statusBar().setStyleSheet("background-color: #2d2d2d; color: #e0e0e0;")

    def _create_iscsi_tab(self) -> QWidget:
        """Create the iSCSI management tab."""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(12)

        # === iSCSI DISCOVERY ===
        discovery_group = QGroupBox("iSCSI Discovery")
        discovery_layout = QVBoxLayout(discovery_group)

        # Portal input
        portal_layout = QHBoxLayout()
        portal_layout.addWidget(QLabel("Portal IP:"))
        self.iscsi_portal_input = QLineEdit()
        self.iscsi_portal_input.setPlaceholderText("192.168.1.100 (leave empty to scan network)")
        portal_layout.addWidget(self.iscsi_portal_input)

        self.iscsi_discover_btn = QPushButton("Discover Targets")
        self.iscsi_discover_btn.clicked.connect(self._discover_iscsi)
        portal_layout.addWidget(self.iscsi_discover_btn)

        discovery_layout.addLayout(portal_layout)

        # CHAP Authentication
        chap_group = QGroupBox("CHAP Authentication (if required by target)")
        chap_layout = QHBoxLayout(chap_group)

        chap_layout.addWidget(QLabel("Username:"))
        self.iscsi_chap_user = QLineEdit()
        self.iscsi_chap_user.setPlaceholderText("CHAP username")
        self.iscsi_chap_user.setText("logicube")
        chap_layout.addWidget(self.iscsi_chap_user)

        chap_layout.addWidget(QLabel("Password:"))
        self.iscsi_chap_pass = QLineEdit()
        self.iscsi_chap_pass.setPlaceholderText("Auto-generated from target IQN")
        chap_layout.addWidget(self.iscsi_chap_pass)

        discovery_layout.addWidget(chap_group)

        # iSCSI status
        self.iscsi_status_label = QLabel("Status: Ready")
        self.iscsi_status_label.setObjectName("status_ok")
        discovery_layout.addWidget(self.iscsi_status_label)

        layout.addWidget(discovery_group)

        # === iSCSI TARGETS TABLE ===
        targets_group = QGroupBox("Discovered iSCSI Targets")
        targets_layout = QVBoxLayout(targets_group)

        self.iscsi_table = QTableWidget()
        self.iscsi_table.setColumnCount(5)
        self.iscsi_table.setHorizontalHeaderLabels([
            "IQN", "Portal", "Status", "Device", "Actions"
        ])
        self.iscsi_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.iscsi_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.iscsi_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.iscsi_table.setAlternatingRowColors(True)
        self.iscsi_table.setStyleSheet("""
            QTableWidget::item { padding: 6px; }
            QTableWidget::item:selected { background-color: #0d7377; }
        """)
        # Update password field when user clicks/selects a different target row
        self.iscsi_table.cellClicked.connect(self._on_iscsi_target_selected)
        targets_layout.addWidget(self.iscsi_table)

        layout.addWidget(targets_group)

        # === CONNECTED iSCSI DEVICES ===
        connected_group = QGroupBox("Connected iSCSI Devices")
        connected_layout = QVBoxLayout(connected_group)

        self.iscsi_connected_label = QLabel("No iSCSI devices connected")
        self.iscsi_connected_label.setStyleSheet("font-family: monospace; font-size: 9pt;")
        connected_layout.addWidget(self.iscsi_connected_label)

        self.iscsi_refresh_btn = QPushButton("Refresh Connected Devices")
        self.iscsi_refresh_btn.clicked.connect(self._refresh_iscsi_connected)
        connected_layout.addWidget(self.iscsi_refresh_btn)

        layout.addWidget(connected_group)

        layout.addStretch()
        return tab

    def _toggle_auto_scan(self, state):
        """Enable or disable automatic network scanning."""
        if state == Qt.Checked:
            try:
                interval = int(self.iscsi_scan_interval.text().strip()) * 1000
                if interval < 5000:
                    interval = 5000
            except ValueError:
                interval = 30000
            self._iscsi_scan_timer.start(interval)
            self.iscsi_status_label.setText("Status: Auto-scan enabled")
        else:
            self._iscsi_scan_timer.stop()
            self.iscsi_status_label.setText("Status: Auto-scan disabled")

    def _auto_discover_iscsi(self):
        """Automatically scan the local network for iSCSI targets."""
        # Only auto-scan if no manual portal is specified and not currently discovering
        if self.iscsi_discover_btn.isEnabled() and not self.iscsi_portal_input.text().strip():
            self.iscsi_status_label.setText("Status: Auto-scanning network...")
            self.iscsi_discover_btn.setEnabled(False)
            self.iscsi_manager.discover("")  # Empty string triggers network scan

    def _discover_iscsi(self):
        """Start iSCSI discovery."""
        portal = self.iscsi_portal_input.text().strip()
        self.iscsi_status_label.setText("Status: Discovering...")
        self.iscsi_discover_btn.setEnabled(False)
        self.iscsi_manager.discover(portal)

    def _cleanup_iscsi(self):
        """Trigger full iSCSI cleanup."""
        reply = QMessageBox.question(
            self, "Cleanup iSCSI",
            "This will logout all iSCSI sessions, purge the node database, and restart iscsid.\n\n"
            "Are you sure?",
            QMessageBox.Yes | QMessageBox.No
        )
        if reply == QMessageBox.Yes:
            self.iscsi_status_label.setText("Status: Cleaning up iSCSI...")
            self.iscsi_cleanup_btn.setEnabled(False)
            self.iscsi_discover_btn.setEnabled(False)
            self.iscsi_manager.cleanup()

    def _on_iscsi_cleanup(self, success: bool, message: str):
        """Handle iSCSI cleanup result."""
        self.iscsi_cleanup_btn.setEnabled(True)
        self.iscsi_discover_btn.setEnabled(True)
        if success:
            self.iscsi_status_label.setText(f"Status: {message}")
            self.iscsi_status_label.setObjectName("status_ok")
            QMessageBox.information(self, "iSCSI Cleanup", message)
            # Clear the targets table
            self.iscsi_table.setRowCount(0)
            self.iscsi_targets = []
            self._refresh_iscsi_connected()
        else:
            self.iscsi_status_label.setText("Status: Cleanup failed")
            self.iscsi_status_label.setObjectName("status_error")
            QMessageBox.critical(self, "iSCSI Cleanup Failed", message)

    def _on_iscsi_discovery(self, targets):
        """Handle iSCSI discovery results."""
        # Pre-calculate CHAP password for each target based on its IQN
        for target in targets:
            target.chap_username = "logicube"
            target.chap_password = caesar_encode(target.iqn, 4)

        self.iscsi_targets = targets
        self.iscsi_discover_btn.setEnabled(True)

        if not targets:
            self.iscsi_status_label.setText("Status: No targets found")
            self.iscsi_table.setRowCount(0)
            return

        self.iscsi_status_label.setText(f"Status: Found {len(targets)} target(s)")

        # Update table
        self.iscsi_table.setRowCount(len(targets))
        for i, target in enumerate(targets):
            item_iqn = QTableWidgetItem(target.iqn)
            item_iqn.setFlags(item_iqn.flags() & ~Qt.ItemIsEditable)

            item_portal = QTableWidgetItem(target.portal_ip)
            item_portal.setFlags(item_portal.flags() & ~Qt.ItemIsEditable)

            status_text = "Logged In" if target.is_logged_in else "Available"
            item_status = QTableWidgetItem(status_text)
            item_status.setFlags(item_status.flags() & ~Qt.ItemIsEditable)
            if target.is_logged_in:
                item_status.setForeground(Qt.green)

            item_device = QTableWidgetItem(target.block_device if target.block_device else "—")
            item_device.setFlags(item_device.flags() & ~Qt.ItemIsEditable)

            self.iscsi_table.setItem(i, 0, item_iqn)
            self.iscsi_table.setItem(i, 1, item_portal)
            self.iscsi_table.setItem(i, 2, item_status)
            self.iscsi_table.setItem(i, 3, item_device)

            # Actions
            actions_widget = QWidget()
            actions_layout = QHBoxLayout(actions_widget)
            actions_layout.setContentsMargins(4, 2, 4, 2)
            actions_layout.setSpacing(4)

            if not target.is_logged_in:
                login_btn = QPushButton("Login")
                login_btn.setStyleSheet("padding: 2px 8px; font-size: 8pt; background-color: #0d7377;")
                login_btn.clicked.connect(lambda checked, t=target: self._login_iscsi(t))
                actions_layout.addWidget(login_btn)
            else:
                logout_btn = QPushButton("Logout")
                logout_btn.setStyleSheet("padding: 2px 8px; font-size: 8pt; background-color: #c0392b;")
                logout_btn.clicked.connect(lambda checked, t=target: self._logout_iscsi(t))
                actions_layout.addWidget(logout_btn)

            actions_layout.addStretch()
            self.iscsi_table.setCellWidget(i, 4, actions_widget)

    def _on_iscsi_target_selected(self, row, column):
        """Update CHAP password field when user selects a target row."""
        if 0 <= row < len(self.iscsi_targets):
            target = self.iscsi_targets[row]
            # Always recalculate password from the selected target's IQN
            password = caesar_encode(target.iqn, 4)
            self.iscsi_chap_pass.setText(password)
            # Also update the target object's password attribute
            target.chap_password = password

    def _login_iscsi(self, target: ISCSITarget):
        """Login to an iSCSI target with CHAP credentials.

        Password is always freshly calculated from the target IQN.
        GUI fields allow manual override before login.
        """
        # Get CHAP username from GUI field
        username = self.iscsi_chap_user.text().strip()
        # Get password from GUI field (for manual override)
        password_override = self.iscsi_chap_pass.text().strip()

        if username:
            target.chap_username = username
            # Always recalculate password from target IQN
            password = caesar_encode(target.iqn, 4)
            # Use GUI field only if user explicitly entered a custom password
            if password_override and password_override != password:
                password = password_override
            target.chap_password = password
            # Update GUI to show the actual password being used
            self.iscsi_chap_pass.setText(password)
            self.iscsi_status_label.setText(f"Status: Logging in to {target.iqn} with CHAP...")
        else:
            self.iscsi_status_label.setText(f"Status: Logging in to {target.iqn} (no CHAP)...")

        self.iscsi_manager.login(target)

    def _logout_iscsi(self, target: ISCSITarget):
        """Logout from an iSCSI target."""
        reply = QMessageBox.question(
            self, "Logout iSCSI",
            f"Logout from {target.iqn}?",
            QMessageBox.Yes | QMessageBox.No
        )
        if reply == QMessageBox.Yes:
            self.iscsi_status_label.setText(f"Status: Logging out {target.iqn}...")
            self.iscsi_manager.logout(target)

    def _on_iscsi_login(self, success: bool, message: str):
        """Handle iSCSI login result."""
        if success:
            self.iscsi_status_label.setText(f"Status: {message}")
            self.iscsi_status_label.setObjectName("status_ok")
            QMessageBox.information(self, "iSCSI Login Successful", message)
            # Refresh drive list to show new iSCSI device
            self._manual_refresh()
            self._refresh_iscsi_connected()
        else:
            self.iscsi_status_label.setText("Status: Login failed")
            self.iscsi_status_label.setObjectName("status_error")
            logger.error(f"iSCSI login failed: {message}")
            QMessageBox.critical(
                self, "iSCSI Login Failed",
                f"The iSCSI login failed with the following error:\n\n{message}\n\n"
                f"Initiator IQN used: iqn.2013-06.com.logicube.falcon:initiator"
            )

        # Rediscover to update status
        self.iscsi_manager.discover("")

    def _on_iscsi_logout(self, success: bool, message: str):
        """Handle iSCSI logout result."""
        if success:
            self.iscsi_status_label.setText(f"Status: {message}")
            self.iscsi_status_label.setObjectName("status_ok")
            self._manual_refresh()
            self._refresh_iscsi_connected()
        else:
            self.iscsi_status_label.setText("Status: Logout failed")
            self.iscsi_status_label.setObjectName("status_error")
            logger.error(f"iSCSI logout failed: {message}")
            QMessageBox.warning(
                self, "iSCSI Logout Failed",
                f"The iSCSI logout failed with the following error:\n\n{message}"
            )

        self.iscsi_manager.discover("")

    def _refresh_iscsi_connected(self):
        """Refresh the list of connected iSCSI devices."""
        devices = self.iscsi_manager.get_connected_iscsi_devices()
        if devices:
            text = "<b>Connected iSCSI Devices:</b><br>"
            for dev in devices:
                # Portal IP is now directly available from the device dict
                portal_ip = dev.get('portal_ip', '')
                portal_str = f" @ {portal_ip}" if portal_ip else ""
                text += f"  {dev['block_device']} — {dev['iqn']}{portal_str}<br>"
            self.iscsi_connected_label.setText(text)
        else:
            self.iscsi_connected_label.setText("No iSCSI devices connected")

    def _create_new_job_tab(self) -> QWidget:
        """Create the 'New Job' tab."""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(12)

        # === DRIVE SELECTION ===
        drive_group = QGroupBox("Source Drive Selection")
        drive_layout = QVBoxLayout(drive_group)

        self.drive_table = QTableWidget()
        self.drive_table.setColumnCount(7)
        self.drive_table.setHorizontalHeaderLabels([
            "Device", "Model", "Size", "Type", "Removable", "Serial", "Portal/IP"
        ])
        self.drive_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.drive_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.drive_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.drive_table.setSelectionMode(QTableWidget.SingleSelection)
        self.drive_table.setAlternatingRowColors(True)
        self.drive_table.setStyleSheet("""
            QTableWidget::item { padding: 6px; }
            QTableWidget::item:selected { background-color: #0d7377; }
        """)
        self.drive_table.itemSelectionChanged.connect(self._on_drive_selected)
        # Enable context menu for iSCSI logout
        self.drive_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.drive_table.customContextMenuRequested.connect(self._show_drive_context_menu)
        drive_layout.addWidget(self.drive_table)

        refresh_layout = QHBoxLayout()
        self.refresh_label = QLabel("Auto-refresh: Active (every 5s)")
        self.refresh_label.setObjectName("status_ok")
        refresh_layout.addWidget(self.refresh_label)
        refresh_layout.addStretch()

        self.manual_refresh_btn = QPushButton("Refresh Now")
        self.manual_refresh_btn.setMaximumWidth(120)
        self.manual_refresh_btn.clicked.connect(self._manual_refresh)
        refresh_layout.addWidget(self.manual_refresh_btn)

        drive_layout.addLayout(refresh_layout)
        layout.addWidget(drive_group)

        # === CONFIGURATION ===
        config_group = QGroupBox("Imaging Configuration")
        config_layout = QVBoxLayout(config_group)

        # Format selection
        format_layout = QHBoxLayout()
        format_layout.addWidget(QLabel("Image Format:"))

        self.format_combo = QComboBox()
        self.format_combo.addItem("DD (Raw Image)", ImageFormat.DD)
        self.format_combo.addItem("E01 (Expert Witness)", ImageFormat.E01)
        format_layout.addWidget(self.format_combo)
        format_layout.addStretch()
        config_layout.addLayout(format_layout)

        # E01 Options
        self.e01_options_widget = QWidget()
        e01_layout = QHBoxLayout(self.e01_options_widget)
        e01_layout.setContentsMargins(0, 0, 0, 0)

        e01_layout.addWidget(QLabel("Compression:"))
        self.compression_combo = QComboBox()
        self.compression_combo.addItem("None", CompressionLevel.NONE)
        self.compression_combo.addItem("Fast", CompressionLevel.FAST)
        self.compression_combo.addItem("Best", CompressionLevel.BEST)
        self.compression_combo.setCurrentIndex(2)
        e01_layout.addWidget(self.compression_combo)

        e01_layout.addSpacing(20)
        e01_layout.addWidget(QLabel("Split Size:"))
        self.split_size_combo = QComboBox()
        self.split_size_combo.addItem("650 MB", 650)
        self.split_size_combo.addItem("1.5 GB", 1536)
        self.split_size_combo.addItem("2 GB", 2048)
        self.split_size_combo.addItem("4 GB", 4096)
        self.split_size_combo.addItem("7.8 GB (DVD)", 7987)
        self.split_size_combo.addItem("8 GB", 8192)
        self.split_size_combo.setCurrentIndex(5)
        e01_layout.addWidget(self.split_size_combo)

        e01_layout.addStretch()
        config_layout.addWidget(self.e01_options_widget)
        self.e01_options_widget.setVisible(False)

        # Destination
        dest_layout = QHBoxLayout()
        dest_layout.addWidget(QLabel("Destination:"))

        self.dest_path = QLineEdit()
        self.dest_path.setPlaceholderText("/path/to/output/directory or /mnt/network/share")
        dest_layout.addWidget(self.dest_path)

        self.browse_btn = QPushButton("Browse...")
        self.browse_btn.setMaximumWidth(100)
        self.browse_btn.clicked.connect(self._browse_destination)
        dest_layout.addWidget(self.browse_btn)

        config_layout.addLayout(dest_layout)

        # Image name
        name_layout = QHBoxLayout()
        name_layout.addWidget(QLabel("Image Name:"))

        self.image_name = QLineEdit()
        self.image_name.setPlaceholderText("case-evidence-001 (auto-generated if empty)")
        name_layout.addWidget(self.image_name)

        name_layout.addWidget(QLabel(".dd / .E01"))
        config_layout.addLayout(name_layout)

        # Hash options
        hash_layout = QHBoxLayout()
        self.hash_md5 = QCheckBox("MD5")
        self.hash_md5.setChecked(True)
        hash_layout.addWidget(self.hash_md5)

        self.hash_sha256 = QCheckBox("SHA-256")
        self.hash_sha256.setChecked(True)
        hash_layout.addWidget(self.hash_sha256)

        hash_layout.addStretch()
        config_layout.addLayout(hash_layout)

        layout.addWidget(config_group)

        # === ACTION BUTTONS ===
        button_layout = QHBoxLayout()

        self.validate_btn = QPushButton("Validate Destination")
        self.validate_btn.clicked.connect(self._validate_destination)
        button_layout.addWidget(self.validate_btn)

        button_layout.addStretch()

        self.queue_btn = QPushButton("QUEUE JOB")
        self.queue_btn.setObjectName("danger")
        self.queue_btn.setMinimumWidth(180)
        self.queue_btn.setMinimumHeight(40)
        self.queue_btn.setStyleSheet("""
            QPushButton {
                background-color: #0d7377;
                color: white;
                font-weight: 700;
                font-size: 11pt;
                border-radius: 4px;
            }
            QPushButton:hover { background-color: #14919b; }
            QPushButton:pressed { background-color: #0a5c5f; }
            QPushButton:disabled { background-color: #555555; color: #888888; }
        """)
        self.queue_btn.clicked.connect(self._queue_job)
        button_layout.addWidget(self.queue_btn)

        layout.addLayout(button_layout)

        # Connect format combo (AFTER e01_options_widget is created)
        self.format_combo.currentIndexChanged.connect(self._on_format_changed)
        self.format_combo.setCurrentIndex(1)  # E01 as default
        self._on_format_changed(1)

        return tab

    def _create_jobs_tab(self) -> QWidget:
        """Create the 'Jobs' tab showing all jobs."""
        tab = QWidget()
        layout = QVBoxLayout(tab)

        # Jobs table
        self.jobs_table = QTableWidget()
        self.jobs_table.setColumnCount(8)
        self.jobs_table.setHorizontalHeaderLabels([
            "Job ID", "Source", "Destination", "Format", "Status", 
            "Progress", "Speed", "Actions"
        ])
        self.jobs_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.jobs_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.jobs_table.horizontalHeader().setSectionResizeMode(7, QHeaderView.ResizeToContents)
        self.jobs_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.jobs_table.setAlternatingRowColors(True)
        self.jobs_table.setStyleSheet("""
            QTableWidget::item { padding: 6px; }
            QTableWidget::item:selected { background-color: #0d7377; }
        """)
        layout.addWidget(self.jobs_table)

        # Global actions
        actions_layout = QHBoxLayout()

        self.start_all_btn = QPushButton("Start All Pending")
        self.start_all_btn.clicked.connect(self._start_all_pending)
        actions_layout.addWidget(self.start_all_btn)

        self.cancel_all_btn = QPushButton("Cancel All Running")
        self.cancel_all_btn.setObjectName("danger")
        self.cancel_all_btn.setStyleSheet("""
            QPushButton {
                background-color: #c0392b;
                color: white;
                font-weight: 600;
            }
            QPushButton:hover { background-color: #e74c3c; }
        """)
        self.cancel_all_btn.clicked.connect(self._cancel_all_running)
        actions_layout.addWidget(self.cancel_all_btn)

        actions_layout.addStretch()

        self.clear_completed_btn = QPushButton("Clear Completed")
        self.clear_completed_btn.clicked.connect(self._clear_completed)
        actions_layout.addWidget(self.clear_completed_btn)

        layout.addLayout(actions_layout)

        # Selected job details
        details_group = QGroupBox("Selected Job Details")
        details_layout = QVBoxLayout(details_group)

        self.job_detail_label = QLabel("Select a job to view details")
        self.job_detail_label.setStyleSheet("font-family: monospace; font-size: 9pt;")
        details_layout.addWidget(self.job_detail_label)

        self.job_log_preview = QTextEdit()
        self.job_log_preview.setReadOnly(True)
        self.job_log_preview.setMaximumHeight(150)
        self.job_log_preview.setStyleSheet("""
            QTextEdit {
                background-color: #1e1e1e;
                color: #e0e0e0;
                border: 1px solid #444444;
                font-family: monospace;
                font-size: 8pt;
            }
        """)
        details_layout.addWidget(self.job_log_preview)

        layout.addWidget(details_group)

        # Connect table selection
        self.jobs_table.itemSelectionChanged.connect(self._on_job_selected)

        return tab

    def _update_drive_table(self, drives):
        """Update the drive table with detected devices."""
        self.current_drives = drives
        log_device_inventory(drives)

        self.drive_table.setRowCount(len(drives))

        for i, drive in enumerate(drives):
            item_device = QTableWidgetItem(drive.device_path)
            item_device.setFlags(item_device.flags() & ~Qt.ItemIsEditable)

            item_model = QTableWidgetItem(drive.model)
            item_model.setFlags(item_model.flags() & ~Qt.ItemIsEditable)

            item_size = QTableWidgetItem(drive.size_human)
            item_size.setFlags(item_size.flags() & ~Qt.ItemIsEditable)

            item_type = QTableWidgetItem(drive.connection_type)
            item_type.setFlags(item_type.flags() & ~Qt.ItemIsEditable)

            item_removable = QTableWidgetItem("Yes" if drive.is_removable else "No")
            item_removable.setFlags(item_removable.flags() & ~Qt.ItemIsEditable)

            item_serial = QTableWidgetItem(drive.serial)
            item_serial.setFlags(item_serial.flags() & ~Qt.ItemIsEditable)

            # Portal/IP column: show iSCSI portal IP for iSCSI devices
            portal_ip = drive.iscsi_portal_ip if drive.iscsi_portal_ip else "—"
            item_portal = QTableWidgetItem(portal_ip)
            item_portal.setFlags(item_portal.flags() & ~Qt.ItemIsEditable)

            self.drive_table.setItem(i, 0, item_device)
            self.drive_table.setItem(i, 1, item_model)
            self.drive_table.setItem(i, 2, item_size)
            self.drive_table.setItem(i, 3, item_type)
            self.drive_table.setItem(i, 4, item_removable)
            self.drive_table.setItem(i, 5, item_serial)
            self.drive_table.setItem(i, 6, item_portal)

            if "USB" in drive.connection_type:
                item_type.setForeground(Qt.yellow)
            elif "NVMe" in drive.connection_type:
                item_type.setForeground(Qt.cyan)
            elif "SSD" in drive.connection_type:
                item_type.setForeground(Qt.green)

        if not drives:
            self.drive_table.setRowCount(1)
            item = QTableWidgetItem("No physical drives detected")
            item.setFlags(Qt.ItemIsEnabled | Qt.ItemIsSelectable)
            self.drive_table.setItem(0, 0, item)
            self.drive_table.setSpan(0, 0, 1, 6)

    def _on_drive_selected(self):
        """Handle drive selection change."""
        selected = self.drive_table.selectedItems()
        if not selected or not self.current_drives:
            self.selected_drive = None
            return

        row = selected[0].row()
        if row < len(self.current_drives):
            self.selected_drive = self.current_drives[row]
            self.statusBar().showMessage(
                f"Selected: {self.selected_drive.device_path} | "
                f"{self.selected_drive.model} | {self.selected_drive.size_human}"
            )

    def _show_drive_context_menu(self, pos):
        """Show context menu for drive table with iSCSI logout option."""
        row = self.drive_table.rowAt(pos.y())
        if row < 0 or row >= len(self.current_drives):
            return

        drive = self.current_drives[row]
        
        # Only show context menu for iSCSI devices
        if drive.connection_type != "iSCSI" or not drive.iscsi_iqn:
            return

        context_menu = QMenu(self)
        
        # Add logout action
        logout_action = QAction("Logout iSCSI Session", self)
        logout_action.triggered.connect(lambda checked: self._logout_iscsi_from_drive(drive))
        context_menu.addAction(logout_action)
        
        # Show menu at cursor position
        context_menu.exec_(self.drive_table.viewport().mapToGlobal(pos))

    def _logout_iscsi_from_drive(self, drive):
        """Logout an iSCSI session from a drive in the New Job tab."""
        if not drive.iscsi_iqn:
            QMessageBox.warning(
                self, "Logout Failed",
                "Cannot logout: IQN information not available."
            )
            return

        reply = QMessageBox.question(
            self, "Confirm Logout",
            f"Are you sure you want to logout from iSCSI target:\n\n"
            f"IQN: {drive.iscsi_iqn}\n"
            f"Device: {drive.device_path}\n"
            f"Portal: {drive.iscsi_portal_ip or 'Unknown'}\n\n"
            "This will disconnect the iSCSI session.",
            QMessageBox.Yes | QMessageBox.No
        )
        
        if reply == QMessageBox.Yes:
            # Find the corresponding target in iscsi_manager and logout
            # We need to construct a temporary ISCSITarget for logout
            from core.iscsi_manager import ISCSITarget
            portal_ip = drive.iscsi_portal_ip or ""
            
            # Try to find the actual portal from active sessions if portal_ip is missing
            if not portal_ip:
                import subprocess
                try:
                    result = subprocess.run(
                        ["iscsiadm", "-m", "session"],
                        capture_output=True, text=True, timeout=5
                    )
                    if result.returncode == 0:
                        for line in result.stdout.strip().split("\n"):
                            if drive.iscsi_iqn in line:
                                # Parse portal from session line: tcp: [192.168.1.100:3260] ...
                                import re
                                portal_match = re.search(r'\[([\d\.]+):(\d+)\]', line)
                                if portal_match:
                                    portal_ip = portal_match.group(1)
                                    break
                except Exception:
                    pass
            
            # If still no portal, try to get it from the device path symlink
            if not portal_ip and drive.device_path:
                device_name = drive.device_path.replace("/dev/", "")
                portal_ip = self.drive_detector._get_iscsi_portal_for_device(device_name)
            
            temp_target = ISCSITarget(
                iqn=drive.iscsi_iqn,
                portal=f"{portal_ip}:3260" if portal_ip else "",
                portal_ip=portal_ip,
                portal_port=3260,
                block_device=drive.device_path
            )
            self.iscsi_manager.logout(temp_target)
            self.statusBar().showMessage(f"Logging out iSCSI session: {drive.iscsi_iqn}")

    def _on_format_changed(self, index):
        """Show/hide E01-specific options."""
        is_e01 = (self.format_combo.itemData(index) == ImageFormat.E01)
        self.e01_options_widget.setVisible(is_e01)

    def _browse_destination(self):
        """Open directory browser for destination."""
        path = QFileDialog.getExistingDirectory(
            self, "Select Destination Directory", "/mnt",
            QFileDialog.ShowDirsOnly
        )
        if path:
            self.dest_path.setText(path)

    def _validate_destination(self):
        """Validate the destination directory."""
        dest = self.dest_path.text().strip()
        if not dest:
            QMessageBox.warning(self, "Validation", "Please enter a destination path.")
            return

        required = 0
        if self.selected_drive:
            required = self.selected_drive.size_bytes

        is_valid, message, info = DestinationValidator.validate_destination(dest, required)

        if is_valid:
            QMessageBox.information(self, "Validation OK", 
                f"{message}\n\nFree: {info['free_space_human']}\nFS: {info['filesystem_type']}")
        else:
            QMessageBox.warning(self, "Validation Failed", message)

    def _generate_image_name(self) -> str:
        """Generate image name from user input or auto-generate."""
        name = self.image_name.text().strip()
        if name:
            return name

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        if self.selected_drive:
            drive_name = self.selected_drive.name.replace("/", "_")
            return f"{timestamp}_{drive_name}"
        return f"{timestamp}_image"

    def _queue_job(self):
        """Queue a new imaging job."""
        if not self.selected_drive:
            QMessageBox.warning(self, "Error", "Please select a source drive.")
            return

        dest = self.dest_path.text().strip()
        if not dest:
            QMessageBox.warning(self, "Error", "Please specify a destination directory.")
            return

        # Validate destination
        is_valid, message, info = DestinationValidator.validate_destination(
            dest, self.selected_drive.size_bytes
        )
        if not is_valid:
            QMessageBox.warning(self, "Destination Error", message)
            return

        # Build configuration
        image_format = self.format_combo.currentData()

        hash_algorithms = []
        if self.hash_md5.isChecked():
            hash_algorithms.append("md5")
        if self.hash_sha256.isChecked():
            hash_algorithms.append("sha256")

        config = ImagingConfig(
            source_device=self.selected_drive.device_path,
            destination_dir=dest,
            image_name=self._generate_image_name(),
            image_format=image_format,
            hash_algorithms=hash_algorithms
        )

        if image_format == ImageFormat.E01:
            config.compression = self.compression_combo.currentData()
            config.split_size_mb = self.split_size_combo.currentData()

        # Build command string for logging
        if image_format == ImageFormat.DD:
            command_str = f"dd if={config.source_device} of={config.destination_path} bs={config.block_size}"
        else:
            base_name = Path(config.destination_path).with_suffix("").name
            cmd = [
                "ewfacquire", "-u", "-t", str(Path(dest) / base_name),
                "-c", config.compression.value, "-S", str(config.split_size_mb),
                "-d", "sha256", "-d", "md5",
                "-l", str(Path(dest) / f"{base_name}_ewfacquire.log"),
                config.source_device
            ]
            command_str = " ".join(cmd)

        # Log imaging start
        drive_info = {
            "model": self.selected_drive.model,
            "vendor": self.selected_drive.vendor,
            "serial": self.selected_drive.serial,
            "size_human": self.selected_drive.size_human,
        }
        log_imaging_start(config, drive_info)
        flush_log()

        # Create job
        job_id = self.job_manager.create_job(config, command_str)

        QMessageBox.information(self, "Job Queued", 
            f"Job {job_id} has been queued.\n\n"
            f"Source: {config.source_device}\n"
            f"Destination: {config.destination_path}\n\n"
            f"Go to the 'Jobs' tab to start the job.")

        # Switch to jobs tab
        self.tab_widget.setCurrentIndex(1)

    def _start_all_pending(self):
        """Start all pending jobs."""
        jobs = self.job_manager.get_all_jobs()
        started = 0
        for job in jobs:
            if job.status == JobStatus.PENDING:
                if self.job_manager.start_job(job.job_id):
                    started += 1

        if started > 0:
            self.statusBar().showMessage(f"Started {started} job(s)")
        else:
            QMessageBox.information(self, "No Jobs", "No pending jobs to start.")

    def _cancel_all_running(self):
        """Cancel all running jobs."""
        jobs = self.job_manager.get_all_jobs()
        cancelled = 0
        for job in jobs:
            if job.status == JobStatus.RUNNING:
                if self.job_manager.cancel_job(job.job_id):
                    cancelled += 1

        if cancelled > 0:
            self.statusBar().showMessage(f"Cancelled {cancelled} job(s)")

    def _clear_completed(self):
        """Remove all completed/failed/cancelled jobs."""
        jobs = self.job_manager.get_all_jobs()
        removed = 0
        for job in jobs:
            if not job.is_active:
                if self.job_manager.remove_job(job.job_id):
                    removed += 1

        if removed > 0:
            self.statusBar().showMessage(f"Removed {removed} job(s)")

    def _on_job_list_changed(self):
        """Update the jobs table when job list changes."""
        self._pending_ui_update = True

    def _update_jobs_table(self):
        """Update the jobs table display (called from main thread via timer)."""
        if not self._pending_ui_update:
            return
        self._pending_ui_update = False

        # Preserve current selection
        selected_rows = [item.row() for item in self.jobs_table.selectedItems()]

        jobs = self.job_manager.get_all_jobs()
        self.jobs_table.setRowCount(len(jobs))

        for i, job in enumerate(jobs):
            # Job ID
            item = QTableWidgetItem(job.job_id)
            item.setFlags(item.flags() & ~Qt.ItemIsEditable)
            self.jobs_table.setItem(i, 0, item)

            # Source
            item = QTableWidgetItem(job.config.source_device)
            item.setFlags(item.flags() & ~Qt.ItemIsEditable)
            self.jobs_table.setItem(i, 1, item)

            # Destination (filename only)
            dest_name = Path(job.config.destination_path).name
            item = QTableWidgetItem(dest_name)
            item.setFlags(item.flags() & ~Qt.ItemIsEditable)
            self.jobs_table.setItem(i, 2, item)

            # Format
            item = QTableWidgetItem(job.config.image_format.value)
            item.setFlags(item.flags() & ~Qt.ItemIsEditable)
            self.jobs_table.setItem(i, 3, item)

            # Status with color
            item = QTableWidgetItem(job.status.value)
            item.setFlags(item.flags() & ~Qt.ItemIsEditable)
            if job.status == JobStatus.RUNNING:
                item.setForeground(Qt.cyan)
            elif job.status == JobStatus.COMPLETED:
                item.setForeground(Qt.green)
            elif job.status == JobStatus.FAILED:
                item.setForeground(Qt.red)
            elif job.status == JobStatus.CANCELLED:
                item.setForeground(Qt.yellow)
            self.jobs_table.setItem(i, 4, item)

            # Progress with visual progress bar
            progress_widget = QWidget()
            progress_layout = QHBoxLayout(progress_widget)
            progress_layout.setContentsMargins(4, 2, 4, 2)
            progress_layout.setSpacing(6)

            progress_bar = QProgressBar()
            progress_bar.setRange(0, 100)
            progress_bar.setValue(int(job.progress.percentage))
            progress_bar.setTextVisible(True)
            progress_bar.setFormat(f"%p%")
            progress_bar.setMinimumHeight(18)
            progress_bar.setMaximumHeight(22)

            # Style based on status
            if job.status == JobStatus.COMPLETED:
                progress_bar.setStyleSheet("""
                    QProgressBar {
                        border: 1px solid #2ecc71;
                        border-radius: 3px;
                        text-align: center;
                        color: white;
                        background-color: #3d3d3d;
                        font-size: 8pt;
                    }
                    QProgressBar::chunk {
                        background-color: #2ecc71;
                        border-radius: 2px;
                    }
                """)
            elif job.status == JobStatus.FAILED:
                progress_bar.setStyleSheet("""
                    QProgressBar {
                        border: 1px solid #e74c3c;
                        border-radius: 3px;
                        text-align: center;
                        color: white;
                        background-color: #3d3d3d;
                        font-size: 8pt;
                    }
                    QProgressBar::chunk {
                        background-color: #e74c3c;
                        border-radius: 2px;
                    }
                """)
            elif job.status == JobStatus.CANCELLED:
                progress_bar.setStyleSheet("""
                    QProgressBar {
                        border: 1px solid #f39c12;
                        border-radius: 3px;
                        text-align: center;
                        color: white;
                        background-color: #3d3d3d;
                        font-size: 8pt;
                    }
                    QProgressBar::chunk {
                        background-color: #f39c12;
                        border-radius: 2px;
                    }
                """)
            else:
                progress_bar.setStyleSheet("""
                    QProgressBar {
                        border: 1px solid #0d7377;
                        border-radius: 3px;
                        text-align: center;
                        color: white;
                        background-color: #3d3d3d;
                        font-size: 8pt;
                    }
                    QProgressBar::chunk {
                        background-color: #0d7377;
                        border-radius: 2px;
                    }
                """)

            progress_layout.addWidget(progress_bar, stretch=1)

            self.jobs_table.setCellWidget(i, 5, progress_widget)

            # Speed (average)
            speed_text = f"{job.progress.average_speed_mbps:.1f} MB/s"
            item = QTableWidgetItem(speed_text)
            item.setFlags(item.flags() & ~Qt.ItemIsEditable)
            self.jobs_table.setItem(i, 6, item)

            # Actions button
            actions_widget = QWidget()
            actions_layout = QHBoxLayout(actions_widget)
            actions_layout.setContentsMargins(4, 2, 4, 2)
            actions_layout.setSpacing(4)

            if job.status == JobStatus.PENDING:
                start_btn = QPushButton("Start")
                start_btn.setStyleSheet("padding: 2px 8px; font-size: 8pt;")
                start_btn.clicked.connect(lambda checked, jid=job.job_id: self._start_job(jid))
                actions_layout.addWidget(start_btn)

            if job.status == JobStatus.RUNNING:
                cancel_btn = QPushButton("Cancel")
                cancel_btn.setStyleSheet("padding: 2px 8px; font-size: 8pt; background-color: #c0392b;")
                cancel_btn.clicked.connect(lambda checked, jid=job.job_id: self._cancel_job(jid))
                actions_layout.addWidget(cancel_btn)

            if not job.is_active:
                remove_btn = QPushButton("Remove")
                remove_btn.setStyleSheet("padding: 2px 8px; font-size: 8pt;")
                remove_btn.clicked.connect(lambda checked, jid=job.job_id: self._remove_job(jid))
                actions_layout.addWidget(remove_btn)

            details_btn = QPushButton("Details")
            details_btn.setStyleSheet("padding: 2px 8px; font-size: 8pt;")
            details_btn.clicked.connect(lambda checked, j=job: self._show_job_details(j))
            actions_layout.addWidget(details_btn)

            actions_layout.addStretch()
            self.jobs_table.setCellWidget(i, 7, actions_widget)

    def _start_job(self, job_id: str):
        """Start a specific pending job."""
        self.job_manager.start_job(job_id)

    def _cancel_job(self, job_id: str):
        """Cancel a specific running job."""
        reply = QMessageBox.question(
            self, "Cancel Job",
            f"Cancel job {job_id}?\nPartial files will be removed.",
            QMessageBox.Yes | QMessageBox.No
        )
        if reply == QMessageBox.Yes:
            self.job_manager.cancel_job(job_id)

    def _remove_job(self, job_id: str):
        """Remove a completed job from the list."""
        self.job_manager.remove_job(job_id)

    def _show_job_details(self, job: ImagingJob):
        """Show detailed information for a job."""
        dialog = JobDetailsDialog(job, self)
        dialog.exec()

    def _on_job_selected(self):
        """Handle job selection change."""
        selected = self.jobs_table.selectedItems()
        if not selected:
            self.job_detail_label.setText("Select a job to view details")
            self.job_log_preview.clear()
            return

        row = selected[0].row()
        jobs = self.job_manager.get_all_jobs()
        if row < len(jobs):
            job = jobs[row]

            # Update detail label
            detail_text = f"""
<b>Job ID:</b> {job.job_id} | <b>Status:</b> {job.status.value} | <b>Progress:</b> {job.progress.percentage:.1f}%<br>
<b>Source:</b> {job.config.source_device} | <b>Destination:</b> {job.config.destination_path}<br>
<b>Duration:</b> {self._format_duration(job.duration_seconds)} | <b>Avg Speed:</b> {job.progress.average_speed_mbps:.2f} MB/s
            """
            self.job_detail_label.setText(detail_text)

            # Update log preview (last 20 lines) and scroll to bottom
            log_text = "\n".join(job.log_messages[-20:])
            self.job_log_preview.setText(log_text)
            # Auto-scroll to bottom to show newest entries
            scrollbar = self.job_log_preview.verticalScrollBar()
            scrollbar.setValue(scrollbar.maximum())

    def _on_job_started(self, job_id: str):
        """Handle job started signal."""
        self.statusBar().showMessage(f"Job {job_id} started")
        self._pending_ui_update = True

    def _on_job_progress(self, job_id: str, progress: ImagingProgress):
        """Handle job progress signal."""
        self._pending_ui_update = True

        # Update detail view if this job is selected (safe, only reads)
        selected = self.jobs_table.selectedItems()
        if selected:
            row = selected[0].row()
            jobs = self.job_manager.get_all_jobs()
            if row < len(jobs) and jobs[row].job_id == job_id:
                self._on_job_selected()

    def _on_job_log(self, job_id: str, message: str):
        """Handle job log signal."""
        # Update detail view if this job is selected (safe, only reads)
        selected = self.jobs_table.selectedItems()
        if selected:
            row = selected[0].row()
            jobs = self.job_manager.get_all_jobs()
            if row < len(jobs) and jobs[row].job_id == job_id:
                self._on_job_selected()
                # Ensure scroll stays at bottom for newest entries
                scrollbar = self.job_log_preview.verticalScrollBar()
                scrollbar.setValue(scrollbar.maximum())

    def _on_job_finished(self, job_id: str):
        """Handle job finished signal."""
        job = self.job_manager.get_job(job_id)
        if job:
            if job.status == JobStatus.COMPLETED:
                self.statusBar().showMessage(f"Job {job_id} completed")

                # Write activity log to destination
                from core.imaging_engine import DDImager, E01Imager
                if job.config.image_format.name == "DD":
                    command_str = f"dd if={job.config.source_device} of={job.config.destination_path} bs={job.config.block_size}"
                else:
                    base_name = Path(job.config.destination_path).with_suffix("").name
                    cmd = [
                        "ewfacquire", "-u", "-t", str(Path(job.config.destination_dir) / base_name),
                        "-c", job.config.compression.value, "-S", str(job.config.split_size_mb),
                        "-d", "sha256", "-d", "md5",
                        "-l", str(Path(job.config.destination_dir) / f"{base_name}_ewfacquire.log"),
                        job.config.source_device
                    ]
                    command_str = " ".join(cmd)

                log_imaging_complete(job.progress, job.config, command_str)
                write_activity_log_to_destination(job.config, job.progress, command_str, "COMPLETED")
                flush_log()

            elif job.status == JobStatus.FAILED:
                self.statusBar().showMessage(f"Job {job_id} failed")
            elif job.status == JobStatus.CANCELLED:
                self.statusBar().showMessage(f"Job {job_id} cancelled")

        self._pending_ui_update = True

    def _manual_refresh(self):
        """Manually trigger a drive refresh."""
        self.refresh_label.setText("Refreshing...")
        QTimer.singleShot(500, lambda: self.refresh_label.setText("Auto-refresh: Active (every 5s)"))

    @staticmethod
    def _format_duration(seconds: float) -> str:
        """Format seconds as HH:MM:SS."""
        hours = int(seconds // 3600)
        minutes = int((seconds % 3600) // 60)
        secs = int(seconds % 60)
        return f"{hours:02d}:{minutes:02d}:{secs:02d}"

    def closeEvent(self, event):
        """Handle window close event."""
        if hasattr(self, '_ui_update_timer'):
            self._ui_update_timer.stop()

        active_jobs = self.job_manager.get_active_jobs()
        if active_jobs:
            reply = QMessageBox.question(
                self, "Confirm Exit",
                f"{len(active_jobs)} job(s) are currently running.\n"
                "Are you sure you want to exit?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No
            )

            if reply == QMessageBox.Yes:
                for job in active_jobs:
                    self.job_manager.cancel_job(job.job_id)
                # Wait a moment for cancellations to process
                import time
                time.sleep(1)
                self.drive_detector.stop()
                event.accept()
            else:
                event.ignore()
        else:
            self.drive_detector.stop()
            event.accept()
