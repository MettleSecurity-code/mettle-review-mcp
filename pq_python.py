"""Identify explicit pyca/cryptography operations without importing the reviewed application."""
import ast
from collections import Counter
import re

ASYMMETRIC = 'cryptography.hazmat.primitives.asymmetric.'
IMPORT_ALIAS = '_MettleMLDSA65PrivateKey'
KEY_METHODS = {'generate', 'from_private_bytes', 'from_public_bytes', 'from_seed_bytes'}


def dotted(node):
    if isinstance(node, ast.Attribute):
        root = dotted(node.value)
        return root + '.' + node.attr if root else ''
    return node.id if isinstance(node, ast.Name) else ''


def bindings(tree):
    """Use unambiguous module imports. Shadowing anywhere makes the name unresolved."""
    counts = Counter()
    imports = {}
    indirect = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                name = alias.asname or alias.name.split('.')[0]
                counts[name] += 1
                if node not in tree.body or isinstance(node, ast.ImportFrom) and node.level:
                    if (getattr(node, 'module', '') or alias.name).startswith('cryptography'):
                        indirect = True
                    continue
                if isinstance(node, ast.ImportFrom):
                    target = (node.module or '') + '.' + alias.name
                else:
                    target = alias.name if alias.asname else name
                imports[name] = (target, node)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            counts[node.id] += 1
        elif isinstance(node, ast.arg):
            counts[node.arg] += 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)) and node.name:
            counts[node.name] += 1
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            counts[node.name] += 1
        elif isinstance(node, ast.MatchMapping) and node.rest:
            counts[node.rest] += 1
    if '*' in counts:
        return {}, True
    skipped = any(counts[name] != 1 and target.startswith('cryptography') for name, (target, _) in imports.items())
    return {k: v for k, v in imports.items() if counts[k] == 1}, skipped or indirect


def identify(name):
    if name in ('ssl.SSLContext', 'ssl.create_default_context'):
        return 'TLS provider policy', 'TLS configuration', 'runtime_dependent'
    if not name.startswith(ASYMMETRIC):
        return None
    parts = name[len(ASYMMETRIC):].split('.')
    if len(parts) == 2:
        ops = {'rsa.generate_private_key': ('RSA', 'asymmetric key generation'),
               'ec.generate_private_key': ('EC', 'asymmetric key generation'),
               'ec.ECDSA': ('ECDSA', 'signature'), 'ec.ECDH': ('ECDH', 'key agreement'),
               'dsa.generate_private_key': ('DSA', 'signature'),
               'dh.generate_parameters': ('DH', 'key agreement')}
        entry = ops.get('.'.join(parts))
        return (*entry, 'classical') if entry else None
    if len(parts) != 3 or parts[2] not in KEY_METHODS:
        return None
    module, key, _ = parts
    for alg, role in [('Ed25519', 'signature'), ('Ed448', 'signature'),
                      ('X25519', 'key agreement'), ('X448', 'key agreement')]:
        if module == alg.lower() and key in (alg + 'PrivateKey', alg + 'PublicKey'):
            return alg, role, 'classical'
    for family, pattern, role in [('mldsa', r'MLDSA(44|65|87)', 'signature'),
                                  ('mlkem', r'MLKEM(512|768|1024)', 'key establishment')]:
        match = re.fullmatch(pattern + r'(Private|Public)Key', key)
        if module == family and match:
            return ('ML-DSA-' if family == 'mldsa' else 'ML-KEM-') + match[1], role, 'pq_primitive'
    return None


def operations(tree):
    imports, shadowed = bindings(tree)
    found = []
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        name = dotted(call.func)
        head, _, tail = name.partition('.')
        if head not in imports:
            continue
        target, origin = imports[head]
        resolved = target + ('.' + tail if tail else '')
        info = identify(resolved)
        if info:
            found.append((call, origin, info, resolved))
    return sorted(found, key=lambda row: (row[0].lineno, row[0].col_offset)), shadowed


def parse(text):
    try:
        return ast.parse(text.removeprefix('\ufeff'))
    except (SyntaxError, ValueError, RecursionError):
        raise ValueError('Python source could not be parsed within audit limits') from None


def migrate_signer(text):
    tree = parse(text)
    found, shadowed = operations(tree)
    targets = [(call, origin) for call, origin, (alg, _, _), name in found
               if alg in ('Ed25519', 'Ed448') and name.endswith('PrivateKey.generate')
               and not call.args and not call.keywords]
    if not targets or shadowed:
        raise ValueError('Recipe requires an unambiguous imported Ed25519 or Ed448 private-key generator')
    if IMPORT_ALIAS in text or any(isinstance(n, ast.Attribute) and n.attr in {
            'private_bytes', 'public_bytes', 'private_bytes_raw', 'public_bytes_raw',
            'from_private_bytes', 'from_public_bytes', 'from_encoded_point'}
            or isinstance(n, ast.Constant) and isinstance(n.value, str)
            and re.search(r'\b(?:EdDSA|Ed25519|Ed448|JWK|PKCS8)\b', n.value, re.I) for n in ast.walk(tree)):
        raise ValueError('Key serialization, an algorithm-bound protocol or an alias collision needs a tailored proposal')
    # Old type references outside the replaced factories can constrain types and wire contracts.
    imports, _ = bindings(tree)
    classes = {id(call.func.value) for call, _ in targets}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Name, ast.Attribute)) or id(node) in classes:
            continue
        head, _, tail = dotted(node).partition('.')
        if head in imports:
            name = imports[head][0] + ('.' + tail if tail else '')
            if re.fullmatch(re.escape(ASYMMETRIC) + r'ed(?:25519|448)\.Ed(?:25519|448)(?:Private|Public)Key', name):
                raise ValueError('Additional EdDSA type uses require a tailored proposal')
    bom = '\ufeff' if text.startswith('\ufeff') else ''
    raw = text.removeprefix(bom).encode()
    offsets = [0]
    for line in raw.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))
    replacements = []
    for call, _ in targets:
        cls = call.func.value
        replacements.append((offsets[cls.lineno - 1] + cls.col_offset,
                             offsets[cls.end_lineno - 1] + cls.end_col_offset, IMPORT_ALIAS.encode()))
    insert = offsets[min(origin.lineno for _, origin in targets) - 1]
    newline = b'\r\n' if b'\r\n' in raw else b'\n'
    replacements.append((insert, insert, (f'from {ASYMMETRIC}mldsa import MLDSA65PrivateKey as {IMPORT_ALIAS}').encode() + newline))
    for start, end, data in sorted(replacements, reverse=True):
        raw = raw[:start] + data + raw[end:]
    after = bom + raw.decode()
    parse(after)
    return after
