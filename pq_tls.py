"""Review the explicitly linked OpenSSL system_default profile without loading it."""
import re

HYBRID = 'X25519MLKEM768'
HYBRID_GROUPS = {HYBRID, 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'}
CLASSICAL_GROUPS = {'x25519', 'x448', 'p-256', 'p-384', 'p-521', 'prime256v1',
                    'secp256r1', 'secp384r1', 'secp521r1', 'ffdhe2048', 'ffdhe3072',
                    'ffdhe4096', 'ffdhe6144', 'ffdhe8192'}
ASSIGN = re.compile(r'(\s*)([A-Za-z_0-9.-]+)([ \t]*=[ \t]*)([^#\r\n]*?)([ \t]*(?:#[^\r\n]*)?)$')


def profile(text):
    section = ''
    entries = {'': {}}
    headings = {}
    lines = text.removeprefix('\ufeff').splitlines(keepends=True)
    for i, line in enumerate(lines):
        bare = line.rstrip('\r\n')
        stripped = bare.strip()
        if not stripped or stripped.startswith('#'):
            continue
        if stripped.startswith('.') or stripped.endswith('\\'):
            raise ValueError('Configuration includes a directive or continuation requiring manual resolution')
        header = re.fullmatch(r'\[\s*([A-Za-z_0-9.-]+)\s*\]\s*(?:#.*)?', stripped)
        if header:
            section = header[1]
            if section in entries or section == 'default':
                raise ValueError('Repeated or explicit default sections require manual resolution')
            entries[section], headings[section] = {}, i
            continue
        match = ASSIGN.fullmatch(bare)
        if not match or match[2] in entries[section]:
            raise ValueError('Unsupported syntax or duplicate configuration keys require manual resolution')
        entries[section][match[2]] = (i, match[4], match.span(4))
    def follow(section, name):
        record = entries[section].get(name)
        if not record or record[1] not in headings:
            raise ValueError('The OpenSSL system_default section chain is missing or indirect')
        return record[1]
    init = follow('', 'openssl_conf')
    settings = follow(init, 'ssl_conf')
    target = follow(settings, 'system_default')
    selected = {}
    for key, value in entries[target].items():
        lower = key.lower()
        if lower in selected or '.' in lower or lower == 'protocol':
            raise ValueError('Repeated, prefixed or alternate protocol commands require manual resolution')
        selected[lower] = value
    if 'curves' in selected and 'groups' in selected:
        raise ValueError('Both Groups and Curves configure this profile')
    return lines, headings[target], selected


def evidence(text):
    _, heading, selected = profile(text)
    groups = selected.get('groups', selected.get('curves'))
    if not groups:
        return heading + 1, 'provider defaults', 'runtime_dependent'
    names = groups[1].split(':')
    hybrid = [n for n in names if n in HYBRID_GROUPS]
    classical = [n for n in names if n.lower() in CLASSICAL_GROUPS]
    minimum = selected.get('minprotocol', (None, None))[1]
    maximum = selected.get('maxprotocol', (None, None))[1]
    if all(n in classical for n in names):
        signal, label = 'classical', 'classical TLS groups'
    elif len(hybrid) == len(names) and minimum == 'TLSv1.3' and maximum in (None, 'TLSv1.3'):
        signal, label = 'strict_hybrid_config', ':'.join(dict.fromkeys(hybrid))
    elif hybrid and classical:
        signal, label = 'classical_fallback', 'hybrid and classical TLS groups'
    else:
        signal, label = 'runtime_dependent', 'unresolved TLS group or protocol policy'
    return groups[0] + 1, label, signal


def migrate_tls(text):
    lines, heading, selected = profile(text)
    maximum = selected.get('maxprotocol')
    if maximum and maximum[1] != 'TLSv1.3':
        raise ValueError('Review the explicit MaxProtocol constraint before requiring TLS 1.3')
    groups = selected.get('groups', selected.get('curves'))
    minimum = selected.get('minprotocol')
    if minimum and minimum[1] not in ('TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'):
        raise ValueError('Indirect or unfamiliar MinProtocol requires a tailored proposal')
    if groups and not all(n in HYBRID_GROUPS or n.lower() in CLASSICAL_GROUPS for n in groups[1].split(':')):
        raise ValueError('Indirect or unfamiliar group policy requires a tailored proposal')
    newline = '\r\n' if '\r\n' in text else '\n'
    additions = []
    for key, value, record in [('Groups', HYBRID, groups), ('MinProtocol', 'TLSv1.3', minimum)]:
        if record:
            i, _, (start, end) = record
            lines[i] = lines[i][:start] + value + lines[i][end:]
        else:
            additions.append(f'{key} = {value}{newline}')
    if additions:
        if not lines[heading].endswith(('\r', '\n')):
            lines[heading] += newline
        lines[heading + 1:heading + 1] = additions
    return ('\ufeff' if text.startswith('\ufeff') else '') + ''.join(lines)
