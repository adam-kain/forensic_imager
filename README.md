# Forensic Storage Imager

Forensic Storage Imager is a Linux-based, browser-operated tool for physical bitstream acquisition of local and iSCSI storage devices. It creates **DD (raw)** and **E01 (Expert Witness)** images, calculates hashes, validates target paths, and provides a shared web interface for concurrent operators.

> The project runs exclusively through its browser-based web interface.

## Features

| Area | Capability |
|---|---|
| Acquisition | DD and E01 imaging with configurable compression and segment size |
| Integrity | MD5 and SHA-256 hashing, image activity logs, and destination validation |
| Device access | Automatic local-device discovery and iSCSI discovery, login, logout, and cleanup |
| Collaboration | Shared job and iSCSI state with live browser updates for connected users |
| Destinations | Network-capable directory browser with safe folder creation, rename, and empty-folder deletion |
| Operations | Live job progress, logs, cancellation, automatic image naming, and automatic job refresh |
| BitLocker | Detection, authorized password/recovery-key unlock, read-only decrypted mapper, and automatic mapper closure |
| Boot service | Optional headless systemd service with install, status, log, restart, and removal commands |

## Requirements

The web runtime needs Python 3.8 or later and the package listed in `requirements.txt`.

| Component | Purpose | Installation example on Debian/Ubuntu |
|---|---|---|
| `python3`, `python3-venv` | Web runtime and isolated environment | `sudo apt install python3 python3-venv` |
| `ewfacquire` | E01 acquisition | `sudo apt install ewf-tools` or `libewf-tools` |
| `iscsiadm` | iSCSI discovery and sessions | `sudo apt install open-iscsi` |
| `cryptsetup` | Authorized BitLocker unlock with the `bitlk` backend | `sudo apt install cryptsetup` |

Root privileges are required for direct block-device access and iSCSI management.

## Installation

Run the installer from the project directory:

```bash
chmod +x install.sh
./install.sh
```

The installer creates a `.venv` environment, installs the web requirements, generates `launch.sh` and `manage_service.sh`, and creates a desktop entry. The generated launcher and service manager are intentionally **not tracked as separate project source files** because `install.sh` recreates them on each installation.

## Start the Web Interface

```bash
./launch.sh
```

The launcher requests root privileges when required and opens the local browser interface. Other common start modes are:

```bash
./launch.sh --port 9090
./launch.sh --no-browser
./launch.sh --host 127.0.0.1
```

When using `--no-browser`, open the displayed URL from an authorized browser. A network client can select destinations mounted on the imager system below `/mnt`, `/media`, or `/home`.

## Headless Startup Service

For an imager that should start automatically after every system boot, first run `./install.sh` and then install the optional local service. It runs the same web application as root, without opening a browser, because block-device access and iSCSI management require those privileges.

```bash
sudo ./manage_service.sh install
```

By default, the interface listens on all network interfaces at port `8080`. On a shared or untrusted network, bind it only to the local machine or to a protected management address instead.

```bash
sudo ./manage_service.sh install --host 127.0.0.1 --port 8080
sudo ./manage_service.sh install --host 192.0.2.10 --port 9090
```

The service starts immediately, restarts after an unexpected failure, and is enabled for future boots. Use the following commands to operate it without opening a desktop session.

```bash
sudo ./manage_service.sh status
sudo ./manage_service.sh restart
sudo ./manage_service.sh logs
```

To stop it permanently and remove its system startup entry, run the following command. This only removes the service registration; it does not delete the imager project, virtual environment, images, or logs.

```bash
sudo ./manage_service.sh uninstall
```

## Usage

### Create an Imaging Job

1. Open **New Job** and choose a local or iSCSI source device.
2. Select a validated destination directory through **Browse** or enter a mounted path.
3. Leave **Image Name** empty to generate `YYYY_MM_DD_<device-name>` automatically, or enter a custom name.
4. Configure the image if needed. New jobs default to **E01**, **Best** compression, and **8192 MiB** segment size.
5. Create or start the job and monitor it under **Active Jobs**.

### Work with iSCSI

1. Open **iSCSI Discovery** and supply the portal address.
2. Run discovery, choose a target, and log in with CHAP credentials where applicable.
3. The connected device appears in **New Job** after device detection refreshes.
4. Log out or use cleanup after imaging is complete.

## Project Layout

```text
forensic_imager/
├── forensic_imager.py          # Web-only entry point
├── install.sh                  # Installer; generates launch.sh and manage_service.sh
├── requirements.txt            # Web runtime dependencies
├── core/
│   ├── drive_detector.py       # Background device and iSCSI drive discovery
│   ├── imaging_engine.py       # DD/E01 acquisition, progress, and hashing
│   ├── iscsi_manager.py        # iSCSI management
│   └── job_manager.py          # Concurrent job lifecycle and events
├── utils/
│   ├── common.py               # Shared utilities
│   ├── destination_validator.py# Destination validation
│   ├── events.py               # Thread-safe web runtime events
│   └── logger.py               # Imaging and activity logging
├── web/
│   ├── app.py                  # Flask API and server-sent events
│   ├── static/                 # Browser interface assets
│   └── templates/              # Web templates
└── tests/                      # Regression tests
```

## Security Notes

- Run the service only on trusted networks or behind appropriate network controls.
- Source devices are opened read-only by the DD acquisition path.
- The directory browser is restricted to configured host paths below `/mnt`, `/media`, and `/home`.
- Folder deletion in the directory browser requires confirmation and works only for empty folders.
- CHAP credentials are not written to activity logs.
- The optional boot service runs with the privileges required for block-device acquisition. Bind it only to a trusted or otherwise protected management network.
- `manage_service.sh uninstall` removes only the systemd registration and does not delete evidence images or project data.

## License

MIT License
