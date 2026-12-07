"""Inventory selected RustCrypto/dalek calls. Rust name resolution still needs crate review."""
import re

from syntax_tree import content, field, label, syntax, walk


def imports(node, prefix, bindings):
    if node.type == 'scoped_use_list':
        imports(field(node, 'list'), prefix + label(field(node, 'path')) + '::', bindings)
    elif node.type == 'use_list':
        for child in content(node):
            imports(child, prefix, bindings)
    elif node.type in ('identifier', 'scoped_identifier', 'use_as_clause'):
        path = prefix + (label(field(node, 'path')) if node.type == 'use_as_clause' else label(node))
        local = label(field(node, 'alias')) or path.rsplit('::', 1)[-1]
        bindings[local] = None if local in bindings else path


def test_scope(call):
    node = call
    while node is not None:
        prev = node.prev_named_sibling
        while prev and prev.type in ('attribute_item', 'line_comment', 'block_comment'):
            if prev.type == 'attribute_item' and re.fullmatch(r'#\[\s*(?:test|cfg\(\s*test\s*\))\s*\]', label(prev)):
                return True
            prev = prev.prev_named_sibling
        node = node.parent
    return False


def operations(text):
    tree = syntax('Rust', text)
    bound = {}
    for stmt in content(tree):
        if stmt.type == 'use_declaration':
            imports(field(stmt, 'argument'), '', bound)
    for node in walk(tree):
        if node.type in ('mod_item', 'type_item', 'struct_item', 'enum_item'):
            bound[label(field(node, 'name'))] = None
        if node.type == 'use_declaration' and node.parent != tree:
            nested = {}
            imports(field(node, 'argument'), '', nested)
            for name in nested:
                bound[name] = None
    def resolve(match):
        name = match[0]
        return bound.get(name, name) or '__unresolved__'
    rows = []
    for node in walk(tree):
        if node.type != 'call_expression':
            continue
        func = field(node, 'function')
        if func.type not in ('scoped_identifier', 'generic_function'):
            continue
        path = re.sub(r'(?<![\w:])[a-zA-Z_]\w*', resolve, re.sub(r'\s+', '', label(func)).removeprefix('::'))
        info = None
        if path in ('ed25519_dalek::SigningKey::generate', 'ed25519_dalek::SigningKey::from_bytes'):
            info = ('Ed25519', 'signature', 'classical')
        elif re.fullmatch(r'x25519_dalek::(?:StaticSecret|EphemeralSecret)::(?:random|random_from_rng)', path):
            info = ('X25519', 'key agreement', 'classical')
        elif path in ('rsa::RsaPrivateKey::new', 'rsa::RsaPrivateKey::new_with_exp'):
            info = ('RSA', 'asymmetric key generation', 'classical')
        else:
            kem = re.fullmatch(r'ml_kem::MlKem(512|768|1024)::generate_keypair', path)
            dsa = re.fullmatch(r'ml_dsa::SigningKey::?<(?:ml_dsa::)?MlDsa(44|65|87)>::(?:generate|from_seed)', path)
            if kem:
                info = ('ML-KEM-' + kem[1], 'key establishment', 'pq_primitive')
            elif dsa:
                info = ('ML-DSA-' + dsa[1], 'signature', 'pq_primitive')
        if info:
            rows.append((node.start_point.row + 1, *info, 'test' if test_scope(node) else None))
    return rows
