from pathlib import Path

source = Path('web/static/app.js').read_text()

assert 'const IDLE_RECONCILE_INTERVAL_MS = 3000;' in source
assert 'hasActiveJobs || due >= IDLE_RECONCILE_INTERVAL_MS' in source
assert 'lastJobRefreshAt = Date.now();' in source
assert "eventSource.onopen = () =>" in source
assert 'refreshJobs();\n        refreshIscsiTargets();' in source
assert "eventSource.addEventListener('jobs_changed'" in source
print('multiuser job synchronization regression test passed')
