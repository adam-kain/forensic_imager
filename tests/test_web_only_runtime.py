import sys
import threading
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from core.drive_detector import DriveDetector
from core.imaging_engine import DDImager, E01Imager, ImageFormat, ImagingConfig
from core.iscsi_manager import ISCSIManager
from core.job_manager import JobManager
from web.app import app

config = ImagingConfig(
    source_device='/dev/null',
    destination_dir='/tmp',
    image_name='runtime-test',
    image_format=ImageFormat.DD,
)
assert isinstance(DDImager(config), threading.Thread)
assert isinstance(E01Imager(config), threading.Thread)
assert isinstance(DriveDetector().drives_updated, object)
assert isinstance(ISCSIManager().discovery_complete, object)
assert isinstance(JobManager().job_progress, object)
assert app.name == 'web.app'

for root in (PROJECT_ROOT / 'core', PROJECT_ROOT / 'utils', PROJECT_ROOT / 'web'):
    for path in root.rglob('*.py'):
        if '__pycache__' not in path.parts:
            assert 'PySide6' not in path.read_text(), f'Qt dependency remains in {path}'
assert 'PySide6' not in (PROJECT_ROOT / 'forensic_imager.py').read_text()

print('web-only runtime regression test passed')
