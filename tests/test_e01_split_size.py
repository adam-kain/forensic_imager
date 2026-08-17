import ast
from pathlib import Path
from types import SimpleNamespace

source = Path('core/imaging_engine.py').read_text()
tree = ast.parse(source)
e01_class = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'E01Imager')
method = next(node for node in e01_class.body if isinstance(node, ast.FunctionDef) and node.name == '_build_command')
namespace = {'Path': Path}
exec(compile(ast.Module(body=[method], type_ignores=[]), '<e01_command>', 'exec'), namespace)
build_command = namespace['_build_command']

config = SimpleNamespace(
    destination_path='/mnt/evidence/case_001.E01',
    destination_dir='/mnt/evidence',
    split_size_mb=2048,
    compression=SimpleNamespace(value='fast'),
    source_device='/dev/sdb',
)
worker = SimpleNamespace(config=config)
command = build_command(worker)
segment_index = command.index('-S') + 1
assert command[segment_index] == str(2048 * 1024 * 1024)
assert command[segment_index] == '2147483648'
print('E01 split-size regression test passed')
