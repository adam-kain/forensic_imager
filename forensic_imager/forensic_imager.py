#!/usr/bin/env python3
"""
Forensic Storage Media Imager
==============================
A professional tool for physical acquisition (bitstream imaging) of storage media.
Supports DD (raw) and E01 (Expert Witness Format) with forensic-grade verification.

Requirements:
    - Python 3.8+
    - PySide6
    - psutil
    - root privileges (sudo)
    - ewfacquire (for E01 format)
    - dd (for DD format, usually pre-installed)

Usage:
    sudo python3 forensic_imager.py

Author: Forensic Tools Suite
License: MIT
"""

import sys
import os
import logging
from pathlib import Path

# Ensure core modules are in path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from PySide6.QtWidgets import QApplication
from PySide6.QtCore import Qt
from gui.main_window import MainWindow
from utils.logger import setup_logging


def main():
    # Check root privileges
    if os.geteuid() != 0:
        print("ERROR: This tool must be run with root privileges (sudo).")
        print("Usage: sudo python3 forensic_imager.py")
        sys.exit(1)

    # Setup logging
    setup_logging()
    logging.info("Forensic Imager started")

    # Create application
    app = QApplication(sys.argv)
    app.setApplicationName("Forensic Storage Imager")
    app.setApplicationVersion("1.0.0")
    app.setOrganizationName("ForensicTools")

    # Set application-wide stylesheet for modern dark forensic look
    app.setStyleSheet("""
        QMainWindow {
            background-color: #1e1e1e;
        }
        QWidget {
            background-color: #2d2d2d;
            color: #e0e0e0;
            font-family: 'Segoe UI', 'Helvetica Neue', sans-serif;
            font-size: 10pt;
        }
        QPushButton {
            background-color: #0d7377;
            color: white;
            border: none;
            padding: 8px 16px;
            border-radius: 4px;
            font-weight: 600;
        }
        QPushButton:hover {
            background-color: #14919b;
        }
        QPushButton:pressed {
            background-color: #0a5c5f;
        }
        QPushButton:disabled {
            background-color: #555555;
            color: #888888;
        }
        QPushButton#danger {
            background-color: #c0392b;
        }
        QPushButton#danger:hover {
            background-color: #e74c3c;
        }
        QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox {
            background-color: #3d3d3d;
            border: 1px solid #555555;
            padding: 6px;
            border-radius: 3px;
            color: #e0e0e0;
        }
        QLineEdit:focus, QComboBox:focus, QSpinBox:focus {
            border: 1px solid #0d7377;
        }
        QComboBox::drop-down {
            border: none;
            padding-right: 10px;
        }
        QComboBox QAbstractItemView {
            background-color: #3d3d3d;
            color: #e0e0e0;
            selection-background-color: #0d7377;
        }
        QProgressBar {
            border: 1px solid #555555;
            border-radius: 3px;
            text-align: center;
            color: white;
            background-color: #3d3d3d;
        }
        QProgressBar::chunk {
            background-color: #0d7377;
            border-radius: 2px;
        }
        QTableWidget {
            background-color: #2d2d2d;
            border: 1px solid #444444;
            gridline-color: #444444;
            alternate-background-color: #353535;
        }
        QTableWidget::item:selected {
            background-color: #0d7377;
            color: white;
        }
        QHeaderView::section {
            background-color: #3d3d3d;
            color: #e0e0e0;
            padding: 6px;
            border: 1px solid #444444;
            font-weight: 600;
        }
        QGroupBox {
            border: 1px solid #555555;
            border-radius: 4px;
            margin-top: 12px;
            padding-top: 10px;
            font-weight: 600;
            color: #0d7377;
        }
        QGroupBox::title {
            subcontrol-origin: margin;
            left: 10px;
            padding: 0 5px;
        }
        QLabel {
            color: #e0e0e0;
        }
        QLabel#header {
            font-size: 14pt;
            font-weight: 700;
            color: #0d7377;
        }
        QLabel#status_ok {
            color: #2ecc71;
            font-weight: 600;
        }
        QLabel#status_warn {
            color: #f39c12;
            font-weight: 600;
        }
        QLabel#status_error {
            color: #e74c3c;
            font-weight: 600;
        }
        QTabWidget::pane {
            border: 1px solid #555555;
            background-color: #2d2d2d;
        }
        QTabBar::tab {
            background-color: #3d3d3d;
            color: #e0e0e0;
            padding: 8px 16px;
            border-top-left-radius: 4px;
            border-top-right-radius: 4px;
        }
        QTabBar::tab:selected {
            background-color: #0d7377;
            color: white;
        }
        QTabBar::tab:hover:!selected {
            background-color: #4d4d4d;
        }
        QTextEdit {
            background-color: #1e1e1e;
            color: #e0e0e0;
            border: 1px solid #444444;
            font-family: 'Consolas', 'Monaco', monospace;
            font-size: 9pt;
        }
        QScrollBar:vertical {
            background-color: #2d2d2d;
            width: 12px;
            border-radius: 6px;
        }
        QScrollBar::handle:vertical {
            background-color: #555555;
            border-radius: 6px;
            min-height: 20px;
        }
        QScrollBar::handle:vertical:hover {
            background-color: #666666;
        }
        QCheckBox {
            spacing: 8px;
        }
        QCheckBox::indicator {
            width: 18px;
            height: 18px;
            border-radius: 3px;
            border: 1px solid #555555;
            background-color: #3d3d3d;
        }
        QCheckBox::indicator:checked {
            background-color: #0d7377;
            border: 1px solid #0d7377;
        }
        QRadioButton {
            spacing: 8px;
        }
        QRadioButton::indicator {
            width: 18px;
            height: 18px;
            border-radius: 9px;
            border: 1px solid #555555;
            background-color: #3d3d3d;
        }
        QRadioButton::indicator:checked {
            background-color: #0d7377;
            border: 1px solid #0d7377;
        }
    """)

    # Create and show main window
    window = MainWindow()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
