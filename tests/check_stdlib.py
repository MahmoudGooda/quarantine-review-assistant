"""Check every shipped Python source without importing it."""
import ast
from pathlib import Path
import sys


def violations(root):
    files = sorted(root.rglob('*.py'))
    own_modules = {path.stem for path in files if path.stem != '__init__'}
    own_modules.update(path.parent.name for path in files if path.stem == '__init__')
    allowed = sys.stdlib_module_names | own_modules
    for path in files:
        for node in ast.walk(ast.parse(path.read_bytes(), filename=str(path))):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                names = [node.module]
            else:
                continue
            for name in names:
                if name.split('.')[0] not in allowed:
                    yield f'{path.relative_to(root)}:{node.lineno}: {name}'


if __name__ == '__main__':
    problems = list(violations(Path(sys.argv[1])))
    if problems:
        sys.exit('\n'.join(problems))
