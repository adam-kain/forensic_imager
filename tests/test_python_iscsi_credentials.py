import ast
from pathlib import Path

source = Path('core/iscsi_manager.py').read_text()
tree = ast.parse(source)
function_node = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'caesar_encode')
namespace = {}
exec(compile(ast.Module(body=[function_node], type_ignores=[]), '<caesar_encode>', 'exec'), namespace)
caesar_encode = namespace['caesar_encode']

first = 'iqn.2019-03.com.logicube.iscsi-live:sdb'
second = 'iqn.2019-03.com.logicube.iscsi-live:sda'
expected = 'murgsqpskmgyfimwgwmpmziwhf'
assert caesar_encode(first) == expected
assert caesar_encode(first) != caesar_encode(second)
print('python iSCSI credential regression tests passed')
