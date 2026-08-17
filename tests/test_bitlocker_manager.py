import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.bitlocker_manager import BitLockerManager
from core.drive_detector import DriveDetector

assert BitLockerManager.is_bitlocker_filesystem('BitLocker')
assert BitLockerManager.is_bitlocker_filesystem('bitlk')
assert not BitLockerManager.is_bitlocker_filesystem('ntfs')
assert BitLockerManager.recovery_key_is_valid('123456-123456-123456-123456-123456-123456-123456-123456')
assert not BitLockerManager.recovery_key_is_valid('123456-123456')

manager = BitLockerManager()
secret = 'authorized-secret-only'
result = SimpleNamespace(returncode=0, stdout='', stderr='')
mapper_path = '/dev/mapper/forensic_bitlk_sdb2_1234abcd'
with patch.object(BitLockerManager, 'cryptsetup_available', return_value=True), \
     patch.object(BitLockerManager, '_is_block_device', return_value=True), \
     patch.object(BitLockerManager, '_new_mapper_name', return_value='forensic_bitlk_sdb2_1234abcd'), \
     patch.object(BitLockerManager, '_block_device_size', return_value=4096), \
     patch('core.bitlocker_manager.os.path.exists', return_value=True), \
     patch('core.bitlocker_manager.subprocess.run', return_value=result) as run:
    ok, message, source = manager.unlock('/dev/sdb2', secret, secret_kind='password', source_label='CASE')

assert ok, message
assert source.mapper_path == mapper_path
args, kwargs = run.call_args
assert secret not in args[0]
assert kwargs['input'] == secret + '\n'
assert '--readonly' in args[0]
assert '--type' in args[0] and 'bitlk' in args[0]
assert '--key-file=-' in args[0]

# The standard detection path is read-only and non-mutating.
with patch.object(BitLockerManager, 'cryptsetup_available', return_value=True), \
     patch.object(BitLockerManager, '_is_block_device', return_value=True), \
     patch('core.bitlocker_manager.run_cmd', return_value=SimpleNamespace(returncode=0)) as command:
    assert manager.detect('/dev/sdb2')
    assert command.call_args.args[0] == ['cryptsetup', 'bitlkDump', '/dev/sdb2']

# lsblk markers flow into the source model without any unlock attempt.
assert DriveDetector._partitions_from_lsblk({
    'children': [{'name': 'sdb2', 'type': 'part', 'size': '1024', 'fstype': 'BitLocker'}]
})[0].is_bitlocker

app_source = Path('web/app.py').read_text()
frontend = Path('web/static/app.js').read_text()
assert '/api/bitlocker/unlock' in app_source
assert '/api/bitlocker/lock' in app_source
assert "push_event('bitlocker_sources_changed', {'sources': bitlocker_manager.list_sources()})" in app_source
assert 'Unlock Read-Only' in Path('web/templates/index.html').read_text()
assert 'function unlockSelectedBitLocker()' in frontend
assert 'secretInput.value = \'\';' in frontend
print('BitLocker manager regression test passed')
