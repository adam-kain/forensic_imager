import ast
import re
import time
from pathlib import Path
from types import SimpleNamespace

source = Path('core/imaging_engine.py').read_text()
tree = ast.parse(source)
e01_class = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'E01Imager')
method = next(node for node in e01_class.body if isinstance(node, ast.FunctionDef) and node.name == '_parse_ewfacquire_output')
namespace = {'re': re, 'time': time}
exec(compile(ast.Module(body=[method], type_ignores=[]), '<e01_progress>', 'exec'), namespace)
parse_progress = namespace['_parse_ewfacquire_output']

worker = SimpleNamespace(_progress=SimpleNamespace(
    percentage=0.0,
    bytes_read=0,
    bytes_written=0,
    current_speed_mbps=0.0,
    average_speed_mbps=0.0,
    elapsed_seconds=0.0,
    estimated_remaining_seconds=0.0,
))
parse_progress(worker, 'Status: acquired 1.5 GiB (15%) at 150 MiB/s', time.time() - 10, 10 * 1024**3)
assert worker._progress.bytes_read == int(1.5 * 1024**3)
assert worker._progress.bytes_written == worker._progress.bytes_read
assert worker._progress.percentage == 15.0
assert worker._progress.current_speed_mbps == 150.0
print('E01 written-bytes regression test passed')
