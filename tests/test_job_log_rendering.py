import ast
import re
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

source = Path('core/job_manager.py').read_text()
tree = ast.parse(source)
manager = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'JobManager')
method = next(node for node in manager.body if isinstance(node, ast.FunctionDef) and node.name == '_on_log')
namespace = {'datetime': datetime}
exec(compile(ast.Module(body=[method], type_ignores=[]), '<job_log>', 'exec'), namespace)
on_log = namespace['_on_log']

class TestEvent:
    def __init__(self):
        self.events = []

    def emit(self, *args):
        self.events.append(args)

job = SimpleNamespace(log_messages=[])
signal = TestEvent()
worker = SimpleNamespace(_get_job=lambda job_id: job, job_log=signal)
on_log(worker, 'JOB-0001', 'first line\nsecond line')
assert len(job.log_messages) == 2
assert len(signal.events) == 2
assert all(re.match(r'^\[\d{2}:\d{2}:\d{2}\] ', line) for line in job.log_messages)
assert job.log_messages[0].endswith('first line')
assert job.log_messages[1].endswith('second line')

frontend = Path('web/static/app.js').read_text()
assert 'function appendJobLog(jobId, message)' in frontend
assert 'log.appendChild(entry);' in frontend
assert 'log.scrollTop = state.followTail ? log.scrollHeight : state.scrollTop;' in frontend
assert 'data-job-id=' in frontend
assert 'function scrollUninitializedJobLogsToBottom()' in frontend
assert "log.dataset.initialized = 'false';" in frontend
assert "requestAnimationFrame(scrollUninitializedJobLogsToBottom);" in frontend
assert "log.scrollTop = log.scrollHeight;" in frontend
print('job log rendering regression test passed')
