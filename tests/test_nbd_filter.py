import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.drive_detector import DriveDetector

# A regular block device is always eligible.
assert DriveDetector._is_connected_nbd('sdb', 0)
# Idle nbd module endpoints must not appear as imaging sources.
with patch.object(DriveDetector, '_read_sysfs', return_value='0'):
    assert not DriveDetector._is_connected_nbd('nbd0', 0)
# A negotiated non-zero size is an active NBD device.
with patch.object(DriveDetector, '_read_sysfs', return_value='0'):
    assert DriveDetector._is_connected_nbd('nbd1', 8 * 1024 * 1024)
# A positive kernel PID also represents an active NBD connection.
with patch.object(DriveDetector, '_read_sysfs', return_value='421'):
    assert DriveDetector._is_connected_nbd('nbd2', 0)

lsblk = {
    'blockdevices': [
        {'name': 'nbd0', 'size': '0', 'model': 'Network Block Device', 'vendor': 'Linux', 'type': 'disk', 'rota': False, 'rm': False, 'tran': '', 'serial': ''},
        {'name': 'nbd1', 'size': str(1024 * 1024), 'model': 'Network Block Device', 'vendor': 'Linux', 'type': 'disk', 'rota': False, 'rm': False, 'tran': '', 'serial': ''},
        {'name': 'sdb', 'size': str(2 * 1024 * 1024), 'model': 'Evidence Drive', 'vendor': 'Test', 'type': 'disk', 'rota': True, 'rm': False, 'tran': 'usb', 'serial': 'ABC'},
    ]
}
detector = DriveDetector()
result = SimpleNamespace(returncode=0, stdout=json.dumps(lsblk))
with patch('core.drive_detector.run_cmd', return_value=result), \
     patch.object(DriveDetector, '_read_sysfs', return_value='0'), \
     patch.object(DriveDetector, '_get_iscsi_info_for_device', return_value=('', '')):
    drives = detector._scan_with_lsblk()

assert [drive.name for drive in drives] == ['nbd1', 'sdb']
print('NBD filter regression test passed')
