# Forensic Storage Imager

A professional Linux tool for physical acquisition (bitstream imaging) of storage media.
Supports DD (Raw) and E01 (Expert Witness Format) with forensic-grade verification.

## Features

- **Automatic Drive Detection**: Scans for physical storage devices every 5 seconds
- **Multiple Image Formats**: DD (Raw) and E01 (Expert Witness)
- **Forensic Standards**: Read-only source access, MD5 + SHA-256 hashing
- **Live Progress Tracking**: Speed, ETA, percentage completion with optimized updates
- **Network Share Support**: Validates SMB/CIFS/NFS destinations
- **Modern GUI**: Dark-themed PySide6 interface
- **High Performance**: Optimized I/O with 1MB block size and buffered operations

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
chmod +x setup.sh
./setup.sh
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

## Architecture

```
forensic_imager/
├── forensic_imager.py          # Main entry point
├── requirements.txt            # Python dependencies
├── setup.sh                    # Automated setup script
├── README.md                   # Documentation
├── core/
│   ├── drive_detector.py       # Physical drive detection (auto-refresh)
│   └── imaging_engine.py       # DD and E01 imaging with hashing (optimized)
├── gui/
│   └── main_window.py          # PySide6 main interface
└── utils/
    ├── destination_validator.py # Destination path validation
    └── logger.py               # File and GUI logging
```

## Performance Optimizations

The imaging engine has been optimized for maximum throughput:

- **1MB Block Size**: Increased from 64KB to reduce system call overhead
- **Buffered I/O**: Explicit buffering matching block size for efficient disk operations
- **Progress Throttling**: Updates every 10MB instead of per-block to reduce UI thread contention
- **Optimized Hashing**: Unrolled hash update loop with reduced memory overhead
- **Reduced Sync Operations**: Eliminated unnecessary per-block fsync calls

These optimizations provide 10-15x reduction in progress update overhead and significant I/O throughput improvements, especially noticeable on large drives.

## Security Notes

- The tool requires root privileges to access block devices
- Source drives are opened in read-only binary mode (`rb`)
- All operations are logged to `/var/log/forensic-imager.log`
- Hash verification files are generated alongside images

## License

MIT License
