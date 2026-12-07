"""Inspect Node's native key generation through explicit ESM and CommonJS bindings."""
import re

from syntax_tree import content, field, label, literal, replace_spans, syntax, walk

FACTORIES = {'generateKeyPair', 'generateKeyPairSync'}
MODULES = {'node:crypto', 'crypto'}


def names(pattern):
    return [n for n in walk(pattern) if n.type in ('identifier', 'shorthand_property_identifier_pattern')]


def bindings(tree):
    bound, other, requires = {}, set(), []
    for statement in content(tree):
        if statement.type == 'import_statement' and literal(field(statement, 'source')) in MODULES:
            for node in walk(statement):
                if node.type == 'import_specifier':
                    public = label(field(node, 'name'))
                    local = field(node, 'alias') or field(node, 'name')
                    if public in FACTORIES:
                        bound[local] = public
                if node.type in ('import_clause', 'namespace_import'):
                    for local in content(node):
                        if local.type == 'identifier':
                            bound[local] = 'module'
        if statement.type == 'lexical_declaration':
            for decl in content(statement):
                if decl.type != 'variable_declarator':
                    continue
                call = field(decl, 'value')
                if call is None or call.type != 'call_expression' or label(field(call, 'function')) != 'require':
                    continue
                args = content(field(call, 'arguments'))
                if len(args) == 1 and literal(args[0]) in MODULES:
                    requires.append(field(decl, 'name'))
    declared = []
    for node in walk(tree):
        if node.type in ('variable_declarator', 'class_declaration', 'function_declaration',
                         'function_expression', 'class', 'generator_function_declaration'):
            pattern = field(node, 'name')
        elif node.type in ('arrow_function', 'catch_clause'):
            pattern = field(node, 'parameter')
        elif node.type in ('assignment_expression', 'augmented_assignment_expression'):
            pattern = field(node, 'left')
        elif node.type in ('formal_parameters', 'import_clause'):
            pattern = node
        else:
            continue
        if pattern is not None:
            declared.extend(names(pattern))
    if not any(label(n) == 'require' for n in declared):
        for pattern in requires:
            if pattern.type == 'identifier':
                bound[pattern] = 'module'
            elif pattern.type == 'object_pattern':
                for member in content(pattern):
                    if member.type == 'shorthand_property_identifier_pattern' and label(member) in FACTORIES:
                        bound[member] = label(member)
                    elif member.type == 'pair_pattern' and label(field(member, 'key')) in FACTORIES:
                        local = field(member, 'value')
                        if local.type == 'identifier':
                            bound[local] = label(field(member, 'key'))
    for n in declared:
        if n not in bound:
            other.add(label(n))
    resolved = {label(node): target for node, target in bound.items() if label(node) not in other}
    return resolved, bool(other.intersection(label(n) for n in bound))


def classify(alg):
    if alg in {'rsa', 'rsa-pss', 'dsa', 'ec', 'ed25519', 'ed448', 'dh', 'x25519', 'x448'}:
        role = ('signature' if alg in {'rsa-pss', 'dsa', 'ed25519', 'ed448'} else
                'key agreement' if alg in {'dh', 'x25519', 'x448'} else 'asymmetric key generation')
        return alg, role, 'classical'
    if re.fullmatch(r'ml-dsa-(44|65|87)', alg):
        return alg.upper(), 'signature', 'pq_primitive'
    if re.fullmatch(r'ml-kem-(512|768|1024)', alg):
        return alg.upper(), 'key establishment', 'pq_primitive'
    if re.fullmatch(r'slh-dsa-(sha2|shake)-(128|192|256)[fs]', alg):
        return alg.upper(), 'signature', 'pq_primitive'
    return None


def operations(tree):
    bound, ambiguous = bindings(tree)
    rows = []
    for node in walk(tree):
        if node.type != 'call_expression':
            continue
        callee = field(node, 'function')
        if callee.type == 'identifier':
            factory = bound.get(label(callee))
        elif callee.type == 'member_expression' and bound.get(label(field(callee, 'object'))) == 'module':
            factory = label(field(callee, 'property'))
        else:
            continue
        if factory not in FACTORIES:
            continue
        args = content(field(node, 'arguments'))
        info = classify(literal(args[0])) if args and args[0].type == 'string' else None
        if info:
            rows.append((node, args[0], info, factory == 'generateKeyPairSync' and len(args) == 1))
        else:
            ambiguous = True
    return rows, ambiguous


def migrate(text):
    tree = syntax('JavaScript', text)
    rows, ambiguous = operations(tree)
    targets = [arg for _, arg, (alg, _, _), simple in rows if alg in ('ed25519', 'ed448') and simple]
    if not targets or ambiguous:
        raise ValueError('Select an unambiguous native Node EdDSA synchronous key factory without encoding options')
    for node in walk(tree):
        if node.type == 'string' and node not in targets and re.search(r'eddsa|ed25519|ed448|pkcs8|jwk', literal(node), re.I):
            raise ValueError('Review other protocol or key format references before changing the signing keys')
        if node.type == 'property_identifier' and label(node) in ('export', 'asymmetricKeyType'):
            raise ValueError('Review serialized keys and key-type consumers in a tailored proposal')
    return replace_spans(text, [(n.start_byte + 1, n.end_byte - 1, 'ml-dsa-65') for n in targets])
