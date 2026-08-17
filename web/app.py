from flask import Flask, render_template, jsonify, request, Response
import json
import logging
import signal
import sys
import threading
import time
import dataclasses
import os
from pathlib import Path
from datetime import datetime
import queue
import re

# Ensure core modules are in path
sys.path.insert(0, str(Path(__file__).parent.parent))

from core.drive_detector import DriveDetector, StorageDevice
from core.iscsi_manager import ISCSIManager, ISCSITarget, caesar_encode
from core.bitlocker_manager import BitLockerManager
from core.imaging_engine import (
    DDImager, E01Imager, ImagingConfig, ImagingProgress,
    ImageFormat, CompressionLevel
)
from core.job_manager import JobManager, JobStatus, ImagingJob
from utils.destination_validator import DestinationValidator

logger = logging.getLogger(__name__)

app = Flask(__name__,
            template_folder=str(Path(__file__).parent / 'templates'),
            static_folder=str(Path(__file__).parent / 'static'))
app.config['SECRET_KEY'] = os.urandom(24)


@app.after_request
def disable_web_asset_caching(response):
    """Ensure remote browsers receive the current web interface after updates."""
    if request.path == '/' or request.path.startswith('/static/'):
        response.headers['Cache-Control'] = 'no-store, max-age=0, must-revalidate'
        response.headers['Pragma'] = 'no-cache'
        response.headers['Expires'] = '0'
    return response


# ── SSE Pub/Sub Broadcaster ─────────────────────────────────────────────────

class SSEBroadcaster:
    """Thread-safe pub/sub that fans out every event to *all* connected
    SSE clients.  Replaces the old single-queue approach where only one
    browser could receive each event.

    Each subscriber gets its own ``queue.Queue`` with a bounded maxsize so
    slow clients don't cause unbounded memory growth.
    """

    def __init__(self, max_backlog: int = 256):
        self._lock = threading.Lock()
        self._subscribers: dict = {}   # id(str) -> queue.Queue
        self._counter = 0
        self._max_backlog = max_backlog

    def subscribe(self) -> str:
        """Register a new subscriber and return its unique id."""
        with self._lock:
            self._counter += 1
            sid = f"sse-{self._counter}"
            self._subscribers[sid] = queue.Queue(maxsize=self._max_backlog)
            return sid

    def unsubscribe(self, sid: str):
        """Remove a subscriber."""
        with self._lock:
            self._subscribers.pop(sid, None)

    def broadcast(self, event_type: str, data: dict = None):
        """Push a pre-formatted SSE payload to every active subscriber queue.
        If a subscriber's queue is full the event is silently dropped for
        that client — it will catch up on the next full refresh."""
        payload = f"event: {event_type}\ndata: {json.dumps(data or {})}\n\n"
        with self._lock:
            for q in self._subscribers.values():
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    pass  # drop for this slow client

    def listener_count(self) -> int:
        with self._lock:
            return len(self._subscribers)


# ── Global State ─────────────────────────────────────────────────────────────

broadcaster = SSEBroadcaster()
drive_detector = DriveDetector()
iscsi_manager = ISCSIManager()
bitlocker_manager = BitLockerManager()
job_manager = JobManager()

# Last iSCSI discovery result shared by all web clients. Keeping this state on
# the service host lets newly connected browsers synchronize without asking a
# second client to run discovery again.
_iscsi_targets_lock = threading.Lock()
_iscsi_targets: list[dict] = []

# Track last progress push per job to throttle SSE events
_last_progress_time: dict = {}
_PROGRESS_SSE_MIN_INTERVAL = 1.0  # seconds between per-job progress SSE pushes

# Remote users can browse only destination locations on the Forensic Imager
# host. Network shares should be mounted beneath one of these directories.
DIRECTORY_BROWSER_ROOTS = tuple(
    path.resolve() for path in (Path('/mnt'), Path('/media'), Path('/home'))
    if path.is_dir()
)


def _resolve_browser_directory(value: str) -> Path:
    """Resolve a browsable destination path and enforce the allowed roots."""
    candidate = Path(value).expanduser().resolve()
    if not candidate.is_dir():
        raise ValueError('Directory does not exist')
    if not any(candidate == root or root in candidate.parents for root in DIRECTORY_BROWSER_ROOTS):
        raise ValueError('Directory is outside the allowed destination locations')
    return candidate


def _validate_browser_directory_name(name: str) -> str:
    """Validate a single safe folder name for browser-side management."""
    name = str(name).strip()
    if not name or name in ('.', '..') or Path(name).name != name or '\\' in name:
        raise ValueError('Enter a valid folder name without a path')
    if '\x00' in name:
        raise ValueError('Folder name contains an invalid character')
    return name


def _is_browser_root(path: Path) -> bool:
    return any(path == root for root in DIRECTORY_BROWSER_ROOTS)


def _broadcast_iscsi_target_status(iqn: str, portal: str, is_logged_in: bool) -> None:
    """Update a cached target state and synchronize it to every web client."""
    with _iscsi_targets_lock:
        changed = False
        for target in _iscsi_targets:
            if target.get('iqn') == iqn and (not portal or target.get('portal') == portal):
                target['is_logged_in'] = is_logged_in
                if not is_logged_in:
                    target['block_device'] = ''
                changed = True
        targets = list(_iscsi_targets)
    if changed:
        push_event('iscsi_targets_changed', {'targets': targets})


def _broadcast_connected_iscsi_targets() -> None:
    """Push the real active iSCSI sessions to every connected browser."""
    try:
        devices = iscsi_manager.get_connected_iscsi_devices()
        push_event('iscsi_connected_targets_changed', {'devices': devices})
    except Exception:
        logger.exception('Could not broadcast connected iSCSI targets')


def _broadcast_bitlocker_sources() -> None:
    """Synchronize non-secret metadata of unlocked BitLocker mappers."""
    push_event('bitlocker_sources_changed', {'sources': bitlocker_manager.list_sources()})


# ── Helpers ───────────────────────────────────────────────────────────────────

def push_event(event_type: str, data: dict = None):
    """Broadcast an SSE event to all connected clients."""
    broadcaster.broadcast(event_type, data)


def device_to_dict(d: StorageDevice) -> dict:
    return {
        'device_path': d.device_path,
        'name': d.name,
        'size_bytes': d.size_bytes,
        'size_human': d.size_human,
        'model': d.model,
        'vendor': d.vendor,
        'connection_type': d.connection_type,
        'is_removable': d.is_removable,
        'is_read_only': d.is_read_only,
        'serial': d.serial,
        'iscsi_portal_ip': d.iscsi_portal_ip,
        'iscsi_iqn': d.iscsi_iqn,
        'is_bitlocker': d.is_bitlocker,
        'partitions': [
            {
                'device_path': partition.device_path,
                'name': partition.name,
                'size_bytes': partition.size_bytes,
                'size_human': partition.size_human,
                'filesystem': partition.filesystem,
                'label': partition.label,
                'partition_type': partition.partition_type,
                'is_bitlocker': partition.is_bitlocker,
            }
            for partition in d.partitions
        ],
    }


def target_to_dict(t: ISCSITarget) -> dict:
    return {
        'iqn': t.iqn,
        'portal': t.portal,
        'portal_ip': t.portal_ip,
        'is_logged_in': t.is_logged_in,
        'block_device': t.block_device,
        'device_name': t.device_name,
        'size_human': t.size_human,
        'model': t.model,
        'vendor': t.vendor,
        'display_name': t.display_name,
    }


def progress_to_dict(p: ImagingProgress) -> dict:
    return dataclasses.asdict(p)


def generate_default_image_name(source_device: str) -> str:
    """Create a filesystem-safe default name from the date and device name."""
    device_name = Path(source_device).name or 'device'
    device_name = re.sub(r'[^A-Za-z0-9._-]+', '_', device_name).strip('._') or 'device'
    return f"{datetime.now().strftime('%Y_%m_%d')}_{device_name}"


def job_to_dict(j: ImagingJob) -> dict:
    return {
        'job_id': j.job_id,
        'status': j.status.value,
        'is_active': j.is_active,
        'progress': progress_to_dict(j.progress),
        'start_time': j.start_time.isoformat() if j.start_time else None,
        'end_time': j.end_time.isoformat() if j.end_time else None,
        'duration_seconds': j.duration_seconds,
        'log_messages': j.log_messages[-200:],
        'command_used': j.command_used,
        'source': j.config.source_device,
        'destination': j.config.destination_path,
        'format': j.config.image_format.value,
    }


# ── Signal → SSE Bridge ───────────────────────────────────────────────────

job_manager.job_started.connect(lambda jid: push_event('job_started', {'job_id': jid}))
# Create, start, finish, and removal all emit this signal. Broadcast it so
# every connected browser refreshes its job list, not only the browser that
# made the API call.
job_manager.job_list_changed.connect(lambda: push_event('jobs_changed', {}))

def _on_job_progress(jid, p):
    """Throttled progress handler: only push an SSE event if enough time
    has elapsed since the last push for this job, preventing client flood."""
    now = time.time()
    last = _last_progress_time.get(jid, 0)
    if now - last >= _PROGRESS_SSE_MIN_INTERVAL:
        _last_progress_time[jid] = now
        push_event('job_progress', {'job_id': jid, 'progress': progress_to_dict(p)})

job_manager.job_progress.connect(_on_job_progress)
job_manager.job_log.connect(lambda jid, m: push_event('job_log', {
    'job_id': jid, 'message': m
}))
def _on_job_finished(jid):
    """Broadcast completion and close a decrypted mapper once its job ends."""
    job = job_manager.get_job(jid)
    if job and bitlocker_manager.is_managed_mapper(job.config.source_device):
        success, _ = bitlocker_manager.close(job.config.source_device)
        if success:
            _broadcast_bitlocker_sources()
    push_event('job_finished', {'job_id': jid})

job_manager.job_finished.connect(_on_job_finished)

# Auto-refresh: broadcast drive list changes to all connected browsers
def _on_drives_updated(drive_list):
    push_event('drives_updated', {
        'drives': [device_to_dict(d) for d in drive_list]
    })

drive_detector.drives_updated.connect(_on_drives_updated)

# Broadcast periodic viewer-count so every client can show connected-peers info
_viewer_count_interval = 10  # seconds
def _viewer_count_loop():
    """Background thread that pushes the current subscriber count
    to all clients every few seconds so the UI can show how many
    browsers are watching."""
    while True:
        time.sleep(_viewer_count_interval)
        try:
            count = broadcaster.listener_count()
            push_event('viewer_count', {'count': count})
        except Exception:
            break

threading.Thread(target=_viewer_count_loop, daemon=True, name='viewer-count').start()


# ── SSE Endpoint ─────────────────────────────────────────────────────────────

@app.route('/api/events')
def sse_stream():
    """Server-Sent Events endpoint for real-time updates.

    Each caller gets its own subscriber queue so that *all* connected
    browsers receive every event (broadcast / pub-sub model).
    """
    sid = broadcaster.subscribe()
    q = broadcaster._subscribers.get(sid)

    def generate():
        try:
            while True:
                try:
                    payload = q.get(timeout=25)
                    yield payload
                except Exception:
                    # timeout or empty-check — send keepalive
                    yield ": keepalive\n\n"
        except GeneratorExit:
            pass
        finally:
            broadcaster.unsubscribe(sid)

    return Response(
        generate(),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
            'Connection': 'keep-alive',
        }
    )


@app.route('/api/viewers')
def viewer_count():
    """Return the current number of connected SSE clients."""
    return jsonify({'ok': True, 'count': broadcaster.listener_count()})


# ── Drive API ────────────────────────────────────────────────────────────────

@app.route('/api/drives', methods=['GET'])
def get_drives():
    try:
        drives = drive_detector._scan_drives()
        return jsonify({'ok': True, 'drives': [device_to_dict(d) for d in drives]})
    except Exception as e:
        logger.exception('Drive scan failed')
        return jsonify({'ok': False, 'error': str(e)}), 500


# ── BitLocker API ────────────────────────────────────────────────────────────

@app.route('/api/bitlocker/sources', methods=['GET'])
def bitlocker_sources():
    """Return non-secret metadata of mappers created by this service."""
    return jsonify({'ok': True, 'sources': bitlocker_manager.list_sources()})


@app.route('/api/bitlocker/unlock', methods=['POST'])
def bitlocker_unlock():
    body = request.get_json(silent=True) or {}
    source_device = str(body.get('source_device', '')).strip()
    secret = body.get('secret', '')
    secret_kind = str(body.get('secret_kind', 'password')).strip().lower()
    source_label = str(body.get('source_label', '')).strip()

    if secret_kind not in {'password', 'recovery_key'}:
        return jsonify({'ok': False, 'error': 'Choose a BitLocker password or recovery key.'}), 400
    if not source_device:
        return jsonify({'ok': False, 'error': 'Select a BitLocker device or partition first.'}), 400
    if not bitlocker_manager.detect(source_device):
        return jsonify({'ok': False, 'error': 'The selected source is not a supported BitLocker volume or cryptsetup BitLocker support is unavailable.'}), 400

    success, message, source = bitlocker_manager.unlock(
        source_device, secret, secret_kind=secret_kind, source_label=source_label,
    )
    if not success:
        return jsonify({'ok': False, 'error': message}), 400

    _broadcast_bitlocker_sources()
    return jsonify({'ok': True, 'message': message, 'source': source.to_dict()})


@app.route('/api/bitlocker/lock', methods=['POST'])
def bitlocker_lock():
    body = request.get_json(silent=True) or {}
    mapper_path = str(body.get('mapper_path', '')).strip()
    if not mapper_path:
        return jsonify({'ok': False, 'error': 'Mapper source is required.'}), 400

    active_job = next(
        (job for job in job_manager.get_active_jobs() if job.config.source_device == mapper_path),
        None,
    )
    if active_job:
        return jsonify({
            'ok': False,
            'error': f'{mapper_path} is in use by active job {active_job.job_id} and cannot be locked yet.',
        }), 409

    success, message = bitlocker_manager.close(mapper_path)
    if not success:
        return jsonify({'ok': False, 'error': message}), 400
    _broadcast_bitlocker_sources()
    return jsonify({'ok': True, 'message': message})


# ── iSCSI API ────────────────────────────────────────────────────────────────

@app.route('/api/iscsi/targets', methods=['GET'])
def iscsi_targets():
    """Return the last discovery result for a newly connected web client."""
    with _iscsi_targets_lock:
        targets = list(_iscsi_targets)
    return jsonify({'ok': True, 'targets': targets})


@app.route('/api/iscsi/discover', methods=['POST'])
def iscsi_discover():
    body = request.get_json(silent=True) or {}
    portal_ip = body.get('portal_ip', '')

    def _do():
        try:
            targets = iscsi_manager._do_discovery(portal_ip)
            target_data = [target_to_dict(t) for t in targets]
            with _iscsi_targets_lock:
                _iscsi_targets[:] = target_data
            # This event updates the shared table silently for every browser.
            push_event('iscsi_targets_changed', {'targets': target_data})
            # Keep the existing completion event for user-facing status/logs.
            push_event('iscsi_discovery_complete', {'targets': target_data})
        except Exception as e:
            push_event('iscsi_discovery_complete', {'error': str(e), 'targets': []})

    threading.Thread(target=_do, daemon=True, name='iscsi-discover').start()
    push_event('iscsi_discovery_started', {})
    return jsonify({'ok': True, 'message': 'Discovery started'})


@app.route('/api/iscsi/login', methods=['POST'])
def iscsi_login():
    body = request.get_json(silent=True) or {}
    iqn = body.get('iqn', '')
    portal = body.get('portal', '')
    portal_ip = body.get('portal_ip', '')
    chap_username = body.get('chap_username', '')
    chap_password = body.get('chap_password', '')

    if not iqn or not portal_ip:
        return jsonify({'ok': False, 'error': 'IQN and portal_ip are required'}), 400

    # CHAP password logic:
    #   1. Auto-derive password from the target IQN via caesar_encode(iqn, 4)
    #   2. Preserve a custom password typed in the web form without
    #      re-encoding it.
    auto_password = caesar_encode(iqn, 4)
    if chap_username:
        if chap_password and chap_password != auto_password:
            encoded_password = chap_password
        else:
            encoded_password = auto_password
    else:
        encoded_password = ''

    target = ISCSITarget(
        iqn=iqn,
        portal=portal or f'{portal_ip}:3260',
        portal_ip=portal_ip,
        chap_username=chap_username,
        chap_password=encoded_password,
    )

    def _do():
        success, msg = iscsi_manager._do_login(target)
        if success:
            _broadcast_iscsi_target_status(iqn, target.portal, True)
            _broadcast_connected_iscsi_targets()
        push_event('iscsi_login_complete', {'success': success, 'message': msg, 'iqn': iqn})

    threading.Thread(target=_do, daemon=True, name='iscsi-login').start()
    push_event('iscsi_login_started', {'iqn': iqn})
    return jsonify({'ok': True, 'message': 'Login initiated'})


@app.route('/api/iscsi/logout', methods=['POST'])
def iscsi_logout():
    body = request.get_json(silent=True) or {}
    iqn = body.get('iqn', '')
    portal = body.get('portal', '')
    portal_ip = body.get('portal_ip', '')

    if not iqn:
        return jsonify({'ok': False, 'error': 'IQN is required'}), 400

    target = ISCSITarget(
        iqn=iqn,
        portal=portal or f'{portal_ip}:3260',
        portal_ip=portal_ip,
    )

    def _do():
        success, msg = iscsi_manager._do_logout(target)
        if success:
            _broadcast_iscsi_target_status(iqn, target.portal, False)
            _broadcast_connected_iscsi_targets()
        push_event('iscsi_logout_complete', {'success': success, 'message': msg, 'iqn': iqn})

    threading.Thread(target=_do, daemon=True, name='iscsi-logout').start()
    push_event('iscsi_logout_started', {'iqn': iqn})
    return jsonify({'ok': True, 'message': 'Logout initiated'})


@app.route('/api/iscsi/connected', methods=['GET'])
def iscsi_connected():
    try:
        devices = iscsi_manager.get_connected_iscsi_devices()
        return jsonify({'ok': True, 'devices': devices})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500


@app.route('/api/browse-directories', methods=['POST'])
def browse_directories():
    """List safe destination subdirectories for the network web interface."""
    body = request.get_json(silent=True) or {}
    requested = str(body.get('path', '')).strip()
    if not DIRECTORY_BROWSER_ROOTS:
        return jsonify({'ok': False, 'error': 'No destination locations are configured'}), 500

    try:
        if requested:
            current = _resolve_browser_directory(requested)
        else:
            current = DIRECTORY_BROWSER_ROOTS[0]

        directories = []
        try:
            children = sorted(current.iterdir(), key=lambda item: item.name.casefold())
            for child in children:
                try:
                    resolved = child.resolve()
                    if child.is_dir() and any(
                        resolved == root or root in resolved.parents for root in DIRECTORY_BROWSER_ROOTS
                    ):
                        directories.append({'name': child.name, 'path': str(resolved)})
                except OSError:
                    continue
        except (OSError, PermissionError) as e:
            return jsonify({'ok': False, 'error': f'Cannot read directory: {e}'}), 403

        parent = current.parent
        parent_path = str(parent) if any(
            parent == root or root in parent.parents for root in DIRECTORY_BROWSER_ROOTS
        ) else ''
        return jsonify({
            'ok': True,
            'path': str(current),
            'parent': parent_path,
            'roots': [str(root) for root in DIRECTORY_BROWSER_ROOTS],
            'directories': directories,
        })
    except ValueError as e:
        return jsonify({'ok': False, 'error': str(e)}), 400
    except OSError as e:
        return jsonify({'ok': False, 'error': str(e)}), 500


@app.route('/api/browse-directories/create', methods=['POST'])
def create_browser_directory():
    body = request.get_json(silent=True) or {}
    try:
        parent = _resolve_browser_directory(str(body.get('parent_path', '')).strip())
        name = _validate_browser_directory_name(body.get('name', ''))
        new_directory = parent / name
        if new_directory.exists():
            return jsonify({'ok': False, 'error': 'A folder with this name already exists'}), 409
        new_directory.mkdir()
        return jsonify({'ok': True, 'path': str(new_directory.resolve()), 'message': 'Folder created'})
    except ValueError as e:
        return jsonify({'ok': False, 'error': str(e)}), 400
    except OSError as e:
        return jsonify({'ok': False, 'error': f'Cannot create folder: {e}'}), 500


@app.route('/api/browse-directories/rename', methods=['POST'])
def rename_browser_directory():
    body = request.get_json(silent=True) or {}
    try:
        current = _resolve_browser_directory(str(body.get('path', '')).strip())
        if _is_browser_root(current):
            return jsonify({'ok': False, 'error': 'Configured root folders cannot be renamed'}), 403
        name = _validate_browser_directory_name(body.get('name', ''))
        renamed = current.parent / name
        if renamed.exists() and renamed.resolve() != current:
            return jsonify({'ok': False, 'error': 'A folder with this name already exists'}), 409
        current.rename(renamed)
        return jsonify({'ok': True, 'path': str(renamed.resolve()), 'message': 'Folder renamed'})
    except ValueError as e:
        return jsonify({'ok': False, 'error': str(e)}), 400
    except OSError as e:
        return jsonify({'ok': False, 'error': f'Cannot rename folder: {e}'}), 500


@app.route('/api/browse-directories/delete', methods=['POST'])
def delete_browser_directory():
    body = request.get_json(silent=True) or {}
    if body.get('confirm') is not True:
        return jsonify({'ok': False, 'error': 'Deletion requires explicit confirmation'}), 400
    try:
        current = _resolve_browser_directory(str(body.get('path', '')).strip())
        if _is_browser_root(current):
            return jsonify({'ok': False, 'error': 'Configured root folders cannot be deleted'}), 403
        current.rmdir()  # Deliberately delete empty folders only.
        return jsonify({'ok': True, 'message': 'Empty folder deleted'})
    except ValueError as e:
        return jsonify({'ok': False, 'error': str(e)}), 400
    except OSError as e:
        return jsonify({
            'ok': False,
            'error': 'Folder cannot be deleted. Only empty folders may be deleted.',
        }), 400


@app.route('/api/iscsi/cleanup', methods=['POST'])
def iscsi_cleanup():
    def _do():
        success, msg = iscsi_manager.cleanup_iscsi()
        if success:
            with _iscsi_targets_lock:
                for target in _iscsi_targets:
                    target['is_logged_in'] = False
                    target['block_device'] = ''
                targets = list(_iscsi_targets)
            push_event('iscsi_targets_changed', {'targets': targets})
            _broadcast_connected_iscsi_targets()
        push_event('iscsi_cleanup_complete', {'success': success, 'message': msg})

    threading.Thread(target=_do, daemon=True, name='iscsi-cleanup').start()
    return jsonify({'ok': True, 'message': 'Cleanup initiated'})


# ── Jobs API ─────────────────────────────────────────────────────────────────

@app.route('/api/validate-destination', methods=['POST'])
def validate_destination():
    """Validate a destination directory and return human-readable details."""
    body = request.get_json(silent=True) or {}
    path = str(body.get('path', '')).strip()
    if not path:
        return jsonify({'ok': False, 'error': 'Destination directory is required'}), 400

    try:
        is_valid, message, info = DestinationValidator.validate_destination(path, 0)
        return jsonify({
            'ok': is_valid,
            'valid': is_valid,
            'message': message,
            'info': info,
        })
    except Exception as e:
        logger.exception('Destination validation failed')
        return jsonify({'ok': False, 'valid': False, 'error': str(e)}), 500


@app.route('/api/jobs', methods=['GET'])
def get_jobs():
    jobs = job_manager.get_all_jobs()
    return jsonify({'ok': True, 'jobs': [job_to_dict(j) for j in jobs]})


@app.route('/api/jobs', methods=['POST'])
def create_job():
    body = request.get_json(silent=True) or {}
    source = body.get('source_device', '')
    dest_dir = body.get('destination_dir', '')
    image_name = str(body.get('image_name', '')).strip()
    fmt = body.get('format', 'E01')
    compression = body.get('compression', 'best')
    split_size_mb = int(body.get('split_size_mb', 8192))
    # BUG FIX: Default block_size is now 1MB (was 64KB), matching ImagingConfig
    block_size = int(body.get('block_size', 1024 * 1024))

    # Validation
    if not source or not dest_dir:
        return jsonify({'ok': False, 'error': 'source_device and destination_dir are required'}), 400
    if source.startswith('/dev/mapper/forensic_bitlk_') and not bitlocker_manager.is_managed_mapper(source):
        return jsonify({'ok': False, 'error': 'The selected decrypted BitLocker source is no longer available. Unlock it again.'}), 400

    if not image_name:
        image_name = generate_default_image_name(source)

    # Validate destination
    try:
        is_valid, msg, info = DestinationValidator.validate_destination(dest_dir, 0)
        if not is_valid:
            return jsonify({'ok': False, 'error': msg}), 400
    except Exception as e:
        return jsonify({'ok': False, 'error': f'Destination validation failed: {e}'}), 400

    image_format = ImageFormat.DD if fmt.upper() == 'DD' else ImageFormat.E01
    comp_level = {
        'none': CompressionLevel.NONE,
        'fast': CompressionLevel.FAST,
        'best': CompressionLevel.BEST,
    }.get(compression.lower(), CompressionLevel.BEST)

    config = ImagingConfig(
        source_device=source,
        destination_dir=dest_dir,
        image_name=image_name,
        image_format=image_format,
        compression=comp_level,
        split_size_mb=split_size_mb,
        block_size=block_size,
    )

    cmd = f"dd if={source} of={config.destination_path} bs={block_size}" if image_format == ImageFormat.DD else f"ewfacquire {source} -> {config.destination_path}"
    job_id = job_manager.create_job(config, command_used=cmd)

    auto_start = body.get('auto_start', False)
    if auto_start:
        job_manager.start_job(job_id)

    return jsonify({
        'ok': True,
        'job_id': job_id,
        'status': 'started' if auto_start else 'pending',
        'image_name': image_name,
        'destination_path': config.destination_path,
    })


@app.route('/api/jobs/<job_id>/start', methods=['POST'])
def start_job(job_id):
    success = job_manager.start_job(job_id)
    if success:
        return jsonify({'ok': True, 'message': f'Job {job_id} started'})
    return jsonify({'ok': False, 'error': f'Cannot start job {job_id}'}), 400


@app.route('/api/jobs/<job_id>/cancel', methods=['POST'])
def cancel_job(job_id):
    success = job_manager.cancel_job(job_id)
    if success:
        return jsonify({'ok': True, 'message': f'Job {job_id} cancellation requested'})
    return jsonify({'ok': False, 'error': f'Cannot cancel job {job_id}'}), 400


@app.route('/api/jobs/<job_id>', methods=['DELETE'])
def delete_job(job_id):
    success = job_manager.remove_job(job_id)
    if success:
        return jsonify({'ok': True, 'message': f'Job {job_id} removed'})
    return jsonify({'ok': False, 'error': f'Cannot remove job {job_id}'}), 400


# ── Page Routes ──────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')


# ── Graceful Shutdown ────────────────────────────────────────────────────────

_shutdown_requested = False


def _signal_handler(signum, frame):
    """Handle SIGTERM/SIGINT by cancelling active jobs and stopping."""
    global _shutdown_requested
    if _shutdown_requested:
        return  # Already handling
    _shutdown_requested = True
    logger.info("Shutdown signal received, cancelling active jobs...")
    job_manager.cancel_all()
    bitlocker_manager.close_all()
    drive_detector.stop()
    logger.info("All active jobs cancelled, exiting.")
    # Raise SystemExit to let Flask shut down
    raise SystemExit(0)


def run_web_server(host='0.0.0.0', port=8080, debug=False):
    """Start the Flask web server (call from main entry point)."""
    logger.info(f"Starting web server on http://{host}:{port}")

    # Register shutdown handlers
    signal.signal(signal.SIGTERM, _signal_handler)
    signal.signal(signal.SIGINT, _signal_handler)

    # Start the drive detector background scan
    drive_detector.start()

    # Silence werkzeug access log for production feel
    log = logging.getLogger('werkzeug')
    log.setLevel(logging.WARNING)

    try:
        app.run(host=host, port=port, debug=debug, threaded=True, use_reloader=False)
    finally:
        drive_detector.stop()
        job_manager.cancel_all()
        bitlocker_manager.close_all()
