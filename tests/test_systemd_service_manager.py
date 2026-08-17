import subprocess
import tempfile
from pathlib import Path

project_root = Path(__file__).resolve().parents[1]
installer = (project_root / 'install.sh').read_text()
readme = (project_root / 'README.md').read_text()

start_marker = 'cat > "$SERVICE_MANAGER" <<\'SERVICE_MANAGER_EOF\'\n'
end_marker = '\nSERVICE_MANAGER_EOF\n'
assert start_marker in installer
manager_script = installer.split(start_marker, 1)[1].split(end_marker, 1)[0]

# The generated manager must remain syntactically valid before a live host
# uses it to register a privileged boot service.
with tempfile.TemporaryDirectory() as directory:
    manager_path = Path(directory) / 'manage_service.sh'
    manager_path.write_text(manager_script)
    subprocess.run(['bash', '-n', str(manager_path)], check=True)
    help_result = subprocess.run(
        ['bash', str(manager_path), '--help'],
        check=True,
        text=True,
        capture_output=True,
    )

assert 'install [--host ADDRESS] [--port PORT]' in manager_script
assert 'uninstall' in manager_script
assert 'ExecStart=/usr/bin/env bash "${LAUNCHER}" --no-browser --host ${host} --port ${port}' in manager_script
assert 'Restart=on-failure' in manager_script
assert 'WantedBy=multi-user.target' in manager_script
assert 'systemctl enable --now "$SERVICE_NAME"' in manager_script
assert 'systemctl disable --now "$SERVICE_NAME" || true' in manager_script
assert 'rm -f "$SERVICE_FILE"' in manager_script
assert 'systemctl daemon-reload' in manager_script
assert 'validate_host "$host"' in manager_script
assert 'validate_port "$port"' in manager_script
assert 'Run this command with sudo.' in manager_script
assert 'Usage: sudo ./manage_service.sh <command> [options]' in help_result.stdout
assert 'install [--host ADDRESS] [--port PORT]' in help_result.stdout
assert 'uninstall' in help_result.stdout

# install.sh must generate the manager, and documentation must explain both
# lifecycle endpoints instead of leaving a persistent privileged service opaque.
assert 'create_service_manager' in installer
assert 'create_service_manager\n    create_desktop_entry' in installer
assert 'sudo ./manage_service.sh install' in readme
assert 'sudo ./manage_service.sh uninstall' in readme
assert 'does not delete evidence images' in readme
print('systemd service manager regression test passed')
