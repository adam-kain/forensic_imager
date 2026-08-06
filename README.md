# Forensic Storage Imager

A professional Linux tool for physical acquisition (bitstream imaging) of storage media.
Supports DD (Raw) and E01 (Expert Witness Format) with forensic-grade verification.
Features iSCSI connectivity for remote device imaging and concurrent multi-device acquisition.

## Features

- **Automatic Drive Detection**: Scans for physical storage devices every 5 seconds
- **iSCSI Support**: Connect to remote iSCSI targets with CHAP authentication
- **Multiple Image Formats**: DD (Raw) and E01 (Expert Witness)
- **Concurrent Imaging**: Run multiple imaging jobs simultaneously
- **Forensic Standards**: Read-only source access, MD5 + SHA-256 hashing
- **Live Progress Tracking**: Speed, ETA, percentage completion per job
- **Network Share Support**: Validates SMB/CIFS/NFS destinations
- **Modern GUI**: Dark-themed PySide6 interface with real-time logging
- **Comprehensive Logging**: All activities logged to file and GUI console

## Requirements

- Python 3.8+
- PySide6
- psutil
- `ewfacquire` (for E01 format)
- `open-iscsi` (for iSCSI support: `apt install open-iscsi`)
- Root privileges (`sudo`)

## Installation

### Option 1: Using a Virtual Environment (Recommended)

```bash
# 1. Navigate to the project directory
cd forensic_imager

# 2. Create a virtual environment
python3 -m venv venv

# 3. Activate the virtual environment
source venv/bin/activate

# 4. Install Python dependencies
pip install -r requirements.txt

# 5. Install ewfacquire (system package, for E01 support)
sudo apt update
sudo apt install ewf-tools open-iscsi

# 6. Run the tool (must use sudo for root privileges)
sudo ./venv/bin/python forensic_imager.py
```

### Option 2: Using pipx

```bash
# Install pipx if not already installed
sudo apt install pipx

# Install dependencies via pipx (creates isolated environment)
pipx install PySide6
pipx install psutil

# Or use the setup script
chmod +x install.sh
./install.sh
```

### Option 3: System-wide (Not Recommended)

```bash
# Install system packages
sudo apt install python3-pyside6 python3-psutil libewf-tools

# Run directly
sudo python3 forensic_imager.py
```

## Quick Start

```bash
cd forensic_imager
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
sudo ./venv/bin/python forensic_imager.py
```

## Usage

### Local Drive Imaging

1. Launch the application with root privileges
2. Select a local drive from the "New Job" tab
3. Choose output format (DD or E01)
4. Specify destination path
5. Click "Start Imaging"

### iSCSI Device Imaging

1. Go to the "iSCSI" tab
2. Enter target portal IP and IQN
3. Configure CHAP authentication if required (username/password)
4. Click "Discover Targets" to list available targets
5. Select a target and click "Login"
6. Once connected, the iSCSI device appears in the "New Job" tab
7. Proceed with imaging as with local drives

### Concurrent Imaging

- Add multiple imaging jobs from the "New Job" tab
- Each job runs independently with its own progress tracking
- Monitor all active jobs in the "Active Jobs" tab
- Jobs can be started/stopped individually

## Architecture

```
forensic_imager/
├── forensic_imager.py          # Main entry point
├── requirements.txt            # Python dependencies
├── install.sh                  # Automated installation script
├── README.md                   # Documentation
├── core/
│   ├── drive_detector.py       # Physical/iSCSI drive detection with portal IP tracking
│   ├── imaging_engine.py       # DD and E01 imaging with hashing and progress
│   ├── iscsi_manager.py        # iSCSI discovery, login, CHAP authentication
│   └── job_manager.py          # Concurrent job management and tracking
├── gui/
│   └── main_window.py          # PySide6 main interface with multi-tab design
└── utils/
    ├── destination_validator.py # Destination path validation
    └── logger.py               # File and GUI logging
```

## Security Notes

- The tool requires root privileges to access block devices
- Source drives are opened in read-only binary mode (`rb`)
- All operations are logged to `/var/log/forensic-imager.log`
- Hash verification files (.md5, .sha256) are generated alongside images
- CHAP passwords are handled securely and never logged in plain text
- iSCSI sessions are properly tracked and can be cleanly disconnected

## Bug Fixes (Recent)

- **Portal/IP Column**: Fixed display of iSCSI portal IP addresses in the New Job tab
- **CHAP Password Update**: Fixed password synchronization when switching between multiple iSCSI targets

## License

MIT License
