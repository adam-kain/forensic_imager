import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.drive_detector import DriveDetector

lsblk = {
    'blockdevices': [
        {
            'name': 'sdb', 'size': str(16 * 1024 * 1024), 'model': 'Evidence Drive',
            'vendor': 'Test', 'type': 'disk', 'rota': True, 'rm': False,
            'tran': 'usb', 'serial': 'SERIAL-1',
            'children': [
                {
                    'name': 'sdb1', 'size': str(4 * 1024 * 1024), 'type': 'part',
                    'fstype': 'ext4', 'label': 'CASE_DATA', 'parttype': '0fc63daf-8483-4772-8e79-3d69d8477de4'
                },
                {
                    'name': 'sdb2', 'size': str(12 * 1024 * 1024), 'type': 'part',
                    'fstype': 'ntfs', 'label': '', 'parttype': ''
                },
                # A nested mapping is not a direct selectable disk partition.
                {'name': 'crypt-case', 'size': str(12 * 1024 * 1024), 'type': 'crypt'}
            ]
        }
    ]
}
result = SimpleNamespace(returncode=0, stdout=json.dumps(lsblk))
detector = DriveDetector()
with patch('core.drive_detector.run_cmd', return_value=result), \
     patch.object(DriveDetector, '_get_iscsi_info_for_device', return_value=('', '')):
    drives = detector._scan_with_lsblk()

assert len(drives) == 1
assert [partition.device_path for partition in drives[0].partitions] == ['/dev/sdb1', '/dev/sdb2']
assert drives[0].partitions[0].filesystem == 'ext4'
assert drives[0].partitions[0].label == 'CASE_DATA'
assert drives[0].partitions[1].filesystem == 'ntfs'

app_source = Path('web/app.py').read_text()
frontend = Path('web/static/app.js').read_text()
assert "'partitions': [" in app_source
assert 'function renderDriveTable(driveList)' in frontend
assert 'Selected partition:' in frontend
assert 'partition-row' in frontend
print('partition source regression test passed')
