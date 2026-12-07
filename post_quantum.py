"""Source-level cryptographic inventory and proposals for supported provider APIs."""
from collections import Counter
from pathlib import PurePosixPath

import pq_go
import pq_javascript
import pq_python
import pq_rust
import pq_tls
from syntax_tree import syntax
from audit_workspace import FINDING_LIMIT, TOTAL_BYTES, issues_from
from upgrade_changes import candidates, current, stage, text_sha, validate_path

RECIPES = {
    'openssl_tls_hybrid': ('openssl', 'Require hybrid TLS key establishment in the OpenSSL system profile', pq_tls.migrate_tls,
        ['Check that the application actually loads this profile and its OpenSSL provider offers X25519MLKEM768.',
         'Verify a TLS 1.3 handshake with X25519MLKEM768 and rejection of a classical-only peer.',
         'Exercise deployed clients, proxies, resumption and rollback. Review certificate signatures independently.']),
    'go_tls_hybrid': ('.go', 'Require hybrid TLS key establishment in the Go configuration', pq_go.migrate_go,
        ['Build with a Go toolchain that supports tls.X25519MLKEM768 (Go 1.24 or later).',
         'Test the real client/server configuration with a compatible peer and a classical-only peer.',
         'Check runtime configuration overrides, certificate authentication and client compatibility.']),
    'python_ml_dsa65': ('.py', 'Use ML-DSA-65 for newly generated application signing keys', pq_python.migrate_signer,
        ['Check the application dependency constraints, cryptography 47+ and ML-DSA support in its backend.',
         'Generate a new key, sign and verify a message, then reject a changed message or signature.',
         'Test downstream verifiers, formats and message-size limits. Plan versioned key rotation and old-key verification.']),
    'node_ml_dsa65': ('javascript', 'Use Node ML-DSA-65 for newly generated application signing keys', pq_javascript.migrate,
        ['Check the deployed Node runtime supports native ML-DSA key generation (added in 24.6.0).',
         'Sign and verify a message with the actual application and reject modified signed data.',
         'Test downstream key and signature formats, size constraints and verification of historical signatures.']),
}
JS_SUFFIXES = {'.js', '.mjs', '.cjs', '.jsx'}
ANALYZED = {'.py': 'python', '.rs': 'rust', '.go': 'go', **dict.fromkeys(JS_SUFFIXES, 'javascript')}
MANUAL = ['Identify which reviewed entry points and configurations run in production.',
          'Check provider and toolchain versions, negotiated groups, downgrade behavior and actual peers.',
          'Review certificate chains, persisted keys, historical signatures, PKI/KMS/HSMs and external TLS terminators.']


def context(path):
    p = PurePosixPath(path)
    if any(part.casefold() in {'tests', 'test', 'testdata', '__tests__', 'fixtures', 'spec'} for part in p.parts[:-1]) or (
            p.name == 'conftest.py' or p.name.startswith('test_') or p.stem.endswith(('_test', '.test', '.spec'))):
        return 'test'
    if any(part.casefold() in {'example', 'examples', 'sample', 'samples', 'demo', 'demos', 'benches'} for part in p.parts[:-1]):
        return 'example'
    return 'application'


def inspect_file(path, category, text):
    if category == 'openssl':
        line, name, signal = pq_tls.evidence(text)
        return [(line, name, 'TLS key establishment', signal, None)], []
    if path.endswith('.rs'):
        return pq_rust.operations(text), []
    if PurePosixPath(path).suffix in JS_SUFFIXES:
        found, ambiguous = pq_javascript.operations(syntax('JavaScript', text))
        return [(node.start_point.row + 1, *info, None) for node, _, info, _ in found], (
            ['Dynamic Node key algorithms or shadowed imports need manual review'] if ambiguous else [])
    if path.endswith('.go'):
        tree = syntax('Go', text)
        rows = pq_go.key_operations(tree)
        gaps = []
        try:
            profiles = pq_go.profiles(text, tree)
        except ValueError as error:
            return rows, [str(error)]
        for profile in profiles:
            try:
                name, signal = pq_go.evidence(profile)
                rows.append((text.encode().count(b'\n', 0, profile[1]) + 1, name, 'TLS key establishment', signal, None))
            except ValueError as error:
                gaps.append(str(error))
        return sorted(rows, key=lambda row: row[0]), gaps
    tree = pq_python.parse(text)
    found, shadowed = pq_python.operations(tree)
    return [(call.lineno, *info, None) for call, _, info, _ in found], (
        ['Ambiguous Python import bindings need manual review'] if shadowed else [])


def assess(audit, offset, limit, manual_offset=0):
    audit.grant.check()
    if min(offset, manual_offset) < 0 or not 1 <= limit <= 100:
        raise ValueError('Use a nonnegative offset and a limit of 1–100')
    files, gaps = candidates(audit)
    rows, incomplete = [], Counter()
    gap_paths = {}
    scanned, manual = Counter(), Counter()
    size = 0
    for path, category in sorted(files.items()):
        suffix = PurePosixPath(path).suffix
        if category != 'openssl' and suffix not in ANALYZED:
            manual[category if category != 'source' else suffix] += 1
            gap_paths[path] = ['Provider and algorithm usage needs manual review for this file type']
            continue
        try:
            original, _ = current(audit.root, path)
            if original is None:
                raise ValueError('Inventoried file disappeared')
            size += len(original.encode())
            if size > TOTAL_BYTES:
                incomplete['Cryptographic inventory byte limit reached'] += 1
                gap_paths[path] = ['Scanning stopped here at the total byte limit']
                break
            found, reasons = inspect_file(path, category, original)
            scanned['openssl' if category == 'openssl' else ANALYZED[suffix]] += 1
            for reason in set(reasons):
                incomplete[reason] += 1
            if reasons:
                gap_paths[path] = sorted(set(reasons))
            digest = text_sha(original)
            for line, name, role, signal, local_context in found:
                rows.append({'path': path, 'line': line, 'sha256': digest, 'role': role,
                             'algorithm': name, 'signal': signal, 'context': local_context or context(path)})
                if len(rows) == FINDING_LIMIT:
                    break
        except (OSError, ValueError, RecursionError) as error:
            reason = str(error) if isinstance(error, ValueError) else 'Source unavailable or over parser limits'
            incomplete[reason] += 1
            gap_paths[path] = [reason]
        if len(rows) == FINDING_LIMIT:
            incomplete['Cryptographic observation limit reached'] += 1
            break
    signals = Counter(row['signal'] for row in rows if row['context'] == 'application')
    status = 'inconclusive'
    if signals['classical'] or signals['classical_fallback']:
        status = 'migration_required'
    elif signals['pq_primitive'] or signals['strict_hybrid_config']:
        status = 'pq_evidence_needs_verification'
    audit.grant.check()
    return {'status': status, 'scope': 'static source and configuration', 'project': audit.project,
            'application_signals': dict(signals), 'total': len(rows), 'observations': rows[offset:offset + limit],
            'next_offset': offset + limit if offset + limit < len(rows) else None,
            'files_analyzed': dict(scanned), 'files_requiring_manual_review': dict(manual),
            'coverage_gaps': gaps + issues_from(incomplete),
            'manual_review_paths': dict(list(gap_paths.items())[manual_offset:manual_offset + limit]),
            'manual_total': len(gap_paths), 'next_manual_offset': (
                manual_offset + limit if manual_offset + limit < len(gap_paths) else None),
            'deployment_checks': MANUAL}


def propose(audit, path, expected_sha256, recipe):
    audit.grant.check()
    validate_path(path)
    filetype, title, transform, checks = RECIPES[recipe]
    files, _ = candidates(audit)
    suffix = PurePosixPath(path).suffix
    if path not in files or filetype not in (files[path], suffix, ANALYZED.get(suffix)):
        raise ValueError('The selected recipe does not support this path')
    before, _ = current(audit.root, path)
    if before is None or text_sha(before) != expected_sha256:
        raise ValueError('Read the current revision before creating a migration')
    after = transform(before)
    if before == after:
        raise ValueError('This file already has the requested configuration')
    return stage(audit, 'post_quantum', title, [
        {'path': path, 'expected_sha256': expected_sha256, 'old_text': before, 'new_text': after}], checks)
