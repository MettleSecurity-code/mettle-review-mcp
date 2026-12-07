"""Read and safely edit literal crypto/tls.Config policies in the Go syntax tree."""
import re

from syntax_tree import content, field, label, literal, replace_spans, syntax, walk

CLASSICAL = {'X25519', 'CurveP256', 'CurveP384', 'CurveP521'}
PQC = {'X25519MLKEM768'}
TLS_VERSIONS = {'VersionTLS10', 'VersionTLS11', 'VersionTLS12', 'VersionTLS13'}


def shadowed(tree, alias):
    for node in walk(tree):
        if node.type in ('var_spec', 'const_spec', 'parameter_declaration', 'type_spec', 'variadic_parameter_declaration'):
            if any(label(child) == alias for child in node.children_by_field_name('name')):
                return True
        if node.type in ('short_var_declaration', 'range_clause', 'receive_statement'):
            left = field(node, 'left')
            if left and any(n.type == 'identifier' and label(n) == alias for n in walk(left)):
                return True
    return False


def profiles(text, tree=None):
    tree = tree if tree is not None else syntax('Go', text)
    imports = [n for n in walk(tree) if n.type == 'import_spec' and literal(field(n, 'path')) == 'crypto/tls']
    if not imports:
        return []
    alias = label(field(imports[0], 'name')) or 'tls'
    if len(imports) != 1 or alias in ('.', '_') or shadowed(tree, alias):
        raise ValueError('Indirect Go TLS import requires source review')
    configs = []
    for node in walk(tree):
        if node.type != 'composite_literal':
            continue
        typ = field(node, 'type')
        if typ.type != 'qualified_type' or label(field(typ, 'package')) != alias or label(field(typ, 'name')) != 'Config':
            continue
        body = field(node, 'body')
        fields = {}
        for entry in content(body):
            if entry.type != 'keyed_element':
                raise ValueError('Unkeyed Go TLS configuration needs source review')
            name = label(field(entry, 'key'))
            expr = content(field(entry, 'value'))
            if name in fields or len(expr) != 1:
                raise ValueError('Ambiguous Go TLS configuration fields')
            fields[name] = expr[0]
        configs.append((alias, body.start_byte + 1, fields))
    return configs


def key_operations(tree):
    api = {('crypto/ed25519', 'GenerateKey'): ('Ed25519', 'signature', 'classical'),
           ('crypto/ecdsa', 'GenerateKey'): ('ECDSA', 'signature', 'classical'),
           ('crypto/rsa', 'GenerateKey'): ('RSA', 'asymmetric key generation', 'classical'),
           ('crypto/ecdh', 'X25519'): ('X25519', 'key agreement', 'classical'),
           ('crypto/mlkem', 'GenerateKey768'): ('ML-KEM-768', 'key establishment', 'pq_primitive'),
           ('crypto/mlkem', 'GenerateKey1024'): ('ML-KEM-1024', 'key establishment', 'pq_primitive')}
    modules = {module for module, _ in api}
    aliases = {}
    for node in walk(tree):
        if node.type == 'import_spec':
            module = literal(field(node, 'path'))
            if module in modules:
                alias = label(field(node, 'name')) or module.rsplit('/', 1)[-1]
                if alias not in ('.', '_') and not shadowed(tree, alias):
                    aliases[alias] = module
    rows = []
    for node in walk(tree):
        if node.type == 'call_expression':
            callee = field(node, 'function')
            if callee.type == 'selector_expression':
                info = api.get((aliases.get(label(field(callee, 'operand'))), label(field(callee, 'field'))))
                if info:
                    rows.append((node.start_point.row + 1, *info, None))
    return rows


def selector(node, alias):
    if node.type == 'selector_expression' and label(field(node, 'operand')) == alias:
        return label(field(node, 'field'))
    return ''


def values(profile):
    alias, _, fields = profile
    names = []
    if 'CurvePreferences' in fields:
        expr = fields['CurvePreferences']
        if expr.type != 'composite_literal':
            raise ValueError('Dynamic Go CurvePreferences requires source review')
        typ = field(expr, 'type')
        elem = field(typ, 'element')
        if (typ.type != 'slice_type' or elem is None or elem.type != 'qualified_type'
                or label(field(elem, 'package')) != alias or label(field(elem, 'name')) != 'CurveID'):
            raise ValueError('Unknown Go TLS curve type requires source review')
        for item in content(field(expr, 'body')):
            children = content(item)
            name = selector(children[0], alias) if len(children) == 1 else ''
            if name not in CLASSICAL | PQC:
                raise ValueError('Unknown Go TLS curve requires source review')
            names.append(name)
    versions = {}
    for key in ('MinVersion', 'MaxVersion'):
        if key in fields:
            version = selector(fields[key], alias)
            if version not in TLS_VERSIONS:
                raise ValueError('Dynamic Go TLS version requires source review')
            versions[key] = version
    return names, versions


def evidence(profile):
    names, versions = values(profile)
    if 'GetConfigForClient' in profile[2]:
        return 'Go runtime TLS configuration callback', 'runtime_dependent'
    hybrid = any(n in PQC for n in names)
    classical = any(n in CLASSICAL for n in names)
    if hybrid and classical:
        return 'Go hybrid and classical TLS groups', 'classical_fallback'
    if classical:
        return 'Go classical TLS groups', 'classical'
    if hybrid and versions.get('MinVersion') == 'VersionTLS13' and versions.get('MaxVersion', 'VersionTLS13') == 'VersionTLS13':
        return 'X25519MLKEM768', 'strict_hybrid_config'
    return 'Go TLS runtime or protocol defaults', 'runtime_dependent'


def migrate_go(text):
    configs = profiles(text)
    if len(configs) != 1:
        raise ValueError('Select a file with exactly one explicit crypto/tls.Config literal')
    alias, opening, fields = configs[0]
    _, versions = values(configs[0])
    if versions.get('MaxVersion', 'VersionTLS13') != 'VersionTLS13':
        raise ValueError('Review MaxVersion before requiring TLS 1.3')
    if 'GetConfigForClient' in fields:
        raise ValueError('Dynamic TLS configuration selection needs a tailored proposal')
    raw = text.encode()
    added, changes = [], []
    newline = '\r\n' if '\r\n' in text else '\n'
    multiline = b'\n' in re.match(rb'\s*', raw[opening:])[0]
    lead = re.match(rb'[ \t]*', raw[raw.rfind(b'\n', 0, opening) + 1:opening])[0].decode() + '\t'
    policy = {'CurvePreferences': f'[]{alias}.CurveID{{{alias}.X25519MLKEM768}}', 'MinVersion': alias + '.VersionTLS13'}
    for name, value in policy.items():
        if name in fields:
            node = fields[name]
            if any(n.type == 'comment' for n in walk(node)):
                raise ValueError('Preserve embedded curve policy comments in a tailored proposal')
            changes.append((node.start_byte, node.end_byte, value))
        else:
            added.append((newline + lead if multiline else ' ') + f'{name}: {value},')
    changes.append((opening, opening, ''.join(added)))
    result = replace_spans(text, changes)
    if evidence(profiles(result)[0])[1] != 'strict_hybrid_config':
        raise ValueError('Unable to verify the edited Go configuration')
    return result
