import ast
import os
import re
from pathlib import Path
from types import SimpleNamespace

source = Path('core/iscsi_manager.py').read_text()
tree = ast.parse(source)
manager_class = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'ISCSIManager')
method = next(node for node in manager_class.body if isinstance(node, ast.FunctionDef) and node.name == 'get_connected_iscsi_devices')
namespace = {'re': re, 'os': os, 'List': list}
exec(compile(ast.Module(body=[method], type_ignores=[]), '<connected_iscsi>', 'exec'), namespace)
get_connected_iscsi_devices = namespace['get_connected_iscsi_devices']

sessions = (
    'tcp: [1] 192.168.50.10:3260,1 iqn.2026-01.example:disk-a (non-flash)\n'
    'tcp: [2] 192.168.50.11:3260,1 iqn.2026-01.example:disk-b (non-flash)\n'
)
worker = SimpleNamespace(
    _iscsiadm_sessions=lambda: sessions,
    _find_block_device=lambda iqn: '/dev/sdb' if iqn.endswith('disk-a') else '',
)
devices = get_connected_iscsi_devices(worker)
assert len(devices) == 2
assert devices[0]['portal'] == '192.168.50.10:3260'
assert devices[0]['portal_ip'] == '192.168.50.10'
assert devices[0]['block_device'] == '/dev/sdb'
assert devices[0]['device_name'] == 'sdb'
assert devices[1]['iqn'].endswith('disk-b')
assert devices[1]['block_device'] == ''

frontend = Path('web/static/app.js').read_text()
template = Path('web/templates/index.html').read_text()
app = Path('web/app.py').read_text()
assert 'function renderConnectedIscsiTargets(devices)' in frontend
assert 'function disconnectConnectedTarget(index)' in frontend
assert 'setupConnectedIscsiAutoRefresh' in frontend
assert "'iscsi_connected_targets_changed'" in frontend
assert 'id="iscsi-connected-table"' in template
assert "push_event('iscsi_connected_targets_changed'" in app
print('connected iSCSI overview regression test passed')
