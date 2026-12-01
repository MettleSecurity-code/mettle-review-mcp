"""Static checks for local Python source and JSON manifests."""
import ast
from dataclasses import dataclass
import json
from pathlib import PurePosixPath

from review_data import digest

CHECKS = {
    'python-syntax': 'Parse Python source',
    'python-http': 'Check explicit HTTP timeouts and TLS verification in Python',
    'json-syntax': 'Parse package manifests and dependency lockfiles',
}
JSON_MANIFESTS = {'package.json', 'package-lock.json', 'composer.json', 'composer.lock', 'Pipfile.lock'}
INVENTORY_ONLY = {'requirements.txt', 'pyproject.toml', 'uv.lock', 'poetry.lock',
                  'Cargo.toml', 'Cargo.lock', 'go.mod', 'go.sum', 'Dockerfile'}


@dataclass(frozen=True)
class Observation:
    rule: str
    file: str
    line: int
    location: str
    severity: str
    confidence: str
    title: str
    impact: str
    remediation: str


def python_checks(data, file):
    try:
        tree = ast.parse(data, filename='<project source>')
    except (SyntaxError, ValueError) as error:
        return [Observation('python-syntax', file, getattr(error, 'lineno', None) or 1, 'parse',
                            'high', 'confirmed', 'Python source failed to parse',
                            'The audit could not check HTTP calls in this file.',
                            'Correct the syntax and run the audit again.')], False

    findings = []
    # Restrict inspection to direct module calls. Resolve ordinary aliases using
    # the lexical scope of the call. Local bindings mask imports.
    class Calls(ast.NodeVisitor):
        methods = {'request', 'get', 'post', 'put', 'patch', 'delete', 'head', 'options'}

        def __init__(self):
            self.scopes = []
            self.names = []

        def visit_Module(self, node):
            self.visit_scope(node, [])

        def visit_FunctionDef(self, node):
            self.visit_scope(node, [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs,
                                    node.args.vararg, node.args.kwarg])

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_ClassDef(self, node):
            self.visit_scope(node, [])

        def visit_scope(self, node, parameters):
            bindings = {param.arg: None for param in parameters if param is not None}
            for statement in node.body:
                if isinstance(statement, ast.Import):
                    for alias in statement.names:
                        name = alias.asname or alias.name.split('.')[0]
                        bindings[name] = alias.name if name not in bindings else None
                elif isinstance(statement, (ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    names = [alias.asname or alias.name for alias in statement.names] if isinstance(
                        statement, ast.ImportFrom) else [statement.name]
                    bindings.update(dict.fromkeys(names))
            # Mask names assigned in the current scope, including in control flow.
            pending = list(node.body)
            while pending:
                item = pending.pop()
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    continue
                if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del)):
                    bindings[item.id] = None
                pending.extend(ast.iter_child_nodes(item))
            self.scopes.append(bindings)
            self.names.append(getattr(node, 'name', '<module>'))
            for statement in node.body:
                self.visit(statement)
            self.names.pop()
            self.scopes.pop()

        def visit_Call(self, node):
            func = node.func
            if (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                    and func.attr in self.methods):
                name = func.value.id
                module = next((scope[name] for scope in reversed(self.scopes) if name in scope), None)
                if module in ('requests', 'httpx'):
                    self.inspect(node, module, func.attr)
            self.generic_visit(node)

        def inspect(self, node, module, method):
            keywords = {keyword.arg: keyword.value for keyword in node.keywords}
            location = '.'.join(self.names) + ':' + module + '.' + method
            if module == 'requests' and None not in keywords and 'timeout' not in keywords:
                findings.append(Observation('python-http-timeout', file, node.lineno, location,
                    'medium', 'probable', 'Requests call omits an explicit timeout',
                    'A stalled request can block the application.',
                    'Set an explicit timeout and handle timeouts in the calling code.'))
            verify = keywords.get('verify')
            if isinstance(verify, ast.Constant) and verify.value is False:
                findings.append(Observation('python-http-tls', file, node.lineno, location,
                    'high', 'probable', 'HTTP call explicitly disables TLS verification',
                    'The call can accept an untrusted server certificate.',
                    'Enable certificate verification and use the intended trust store.'))

    Calls().visit(tree)
    return findings, True


def manifest_checks(data, file):
    try:
        json.loads(data, parse_constant=_invalid_json)
    except (ValueError, RecursionError) as error:
        return [Observation('json-syntax', file, getattr(error, 'lineno', 1), 'parse',
                            'high', 'confirmed', 'JSON manifest failed to parse',
                            'Build or dependency tools may be unable to read this manifest.',
                            'Correct the syntax and run the audit again.')]
    return []


def _invalid_json(_):
    raise ValueError('Non-finite JSON constant')


def artifact_kind(file):
    name = PurePosixPath(file).name
    if name.endswith('.py'):
        return 'python'
    if name in JSON_MANIFESTS:
        return 'json'
    if name in INVENTORY_ONLY:
        return 'manifest'
    return None


def finding_record(item, number, occurrences):
    key = (item.rule, item.file, item.location)
    occurrences[key] += 1
    return {
        'id': f'MS-{number:03}', 'fingerprint': digest(*key, occurrences[key]),
        'status': 'open', 'confidence': item.confidence, 'severity': item.severity,
        'title': item.title, 'description': item.title, 'impact': item.impact,
        'remediation': item.remediation, 'file': item.file, 'line': item.line,
        'endpoint': item.file, 'source': {'tool': 'mettle-static', 'rule': item.rule},
    }
