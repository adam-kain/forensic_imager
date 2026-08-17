import ast
import re
from datetime import datetime
from pathlib import Path

source = Path('web/app.py').read_text()
tree = ast.parse(source)
function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'generate_default_image_name')
namespace = {'Path': Path, 're': re, 'datetime': datetime}
exec(compile(ast.Module(body=[function], type_ignores=[]), '<default_image_name>', 'exec'), namespace)
generate_default_image_name = namespace['generate_default_image_name']

today = datetime.now().strftime('%Y_%m_%d')
assert generate_default_image_name('/dev/sdb') == f'{today}_sdb'
assert generate_default_image_name('/dev/mapper/evidence disk') == f'{today}_evidence_disk'

app_source = Path('web/app.py').read_text()
frontend_source = Path('web/static/app.js').read_text()
assert "if not image_name:\n        image_name = generate_default_image_name(source)" in app_source
assert "if (!imageName) return toast('Please enter an image name', 'error');" not in frontend_source
print('default image-name regression test passed')
