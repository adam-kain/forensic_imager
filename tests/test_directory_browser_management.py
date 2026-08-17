import ast
from pathlib import Path

source = Path('web/app.py').read_text()
tree = ast.parse(source)
function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == '_validate_browser_directory_name')
namespace = {'Path': Path}
exec(compile(ast.Module(body=[function], type_ignores=[]), '<directory_name>', 'exec'), namespace)
validate_name = namespace['_validate_browser_directory_name']

assert validate_name('Case_001') == 'Case_001'
assert validate_name('Evidence Folder') == 'Evidence Folder'
for invalid_name in ('', '.', '..', '../outside', 'nested/folder', 'nested\\folder'):
    try:
        validate_name(invalid_name)
        raise AssertionError(f'{invalid_name!r} should be rejected')
    except ValueError:
        pass

frontend = Path('web/static/app.js').read_text()
html = Path('web/templates/index.html').read_text()
assert '/api/browse-directories/create' in frontend
assert '/api/browse-directories/rename' in frontend
assert '/api/browse-directories/delete' in frontend
assert 'window.confirm(' in frontend
assert 'confirm: true' in frontend
assert 'New Folder' in html
assert 'current.rmdir()  # Deliberately delete empty folders only.' in source
print('directory browser management regression test passed')
