"""Revision-bound local proposals, redacted review, atomic file changes and rollback."""
from collections import defaultdict
from contextlib import ExitStack, contextmanager
import ctypes
import difflib
import fcntl
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import stat
import sys
import unicodedata
from uuid import uuid4

from typing_extensions import NotRequired, TypedDict

from audit_workspace import DEPTH_LIMIT, EXCLUDED, FILE_BYTES, SOURCE_SUFFIXES, create_file, inventory, issues_from
from report_reader import _directory, _read_file
from report_values import redact

MANIFESTS = {'Cargo.toml', 'Cargo.lock', 'go.mod', 'go.sum', 'requirements.txt', 'pyproject.toml',
             'package.json', 'package-lock.json', 'pom.xml', 'Gemfile', 'composer.json', 'CMakeLists.txt'}
SKIP = EXCLUDED | {'target', 'dist', 'build', 'site-packages'}
MAX_CHANGE_BYTES = 2 * 1024 * 1024
MAX_RECORD_BYTES = 16 * 1024 * 1024
KINDS = {'upgrade', 'rust', 'post_quantum'}


class Edit(TypedDict):
    path: str
    expected_sha256: str | None
    old_text: str
    new_text: str
    delete_file: NotRequired[bool]


class Anchor(TypedDict):
    path: str
    sha256: str


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def kind(name):
    if name in MANIFESTS:
        return 'manifest'
    if re.fullmatch(r'(?:openssl|ssl|tls)(?:[-_.][\w.-]+)?\.(?:cnf|conf)', name, re.I):
        return 'openssl'
    if PurePosixPath(name).suffix.lower() in SOURCE_SUFFIXES:
        return 'source'
    return None


def validate_path(path):
    parts = path.split('/')
    if (not path.isprintable() or len(path.encode('utf-8')) > 2048 or len(parts) > DEPTH_LIMIT + 1
            or '\\' in path or ':' in path or any(not p or p.startswith('.') or p.casefold() in SKIP
            or len(p.encode('utf-8')) > 255 for p in parts) or not kind(parts[-1])):
        raise ValueError('Select a supported relative source, manifest or OpenSSL configuration path')


def canonical(path):
    return unicodedata.normalize('NFD', path).casefold()


def candidates(audit):
    files, gaps = inventory(audit.root, classify=kind, excluded=SKIP)
    eligible = {}
    for path, category in files.items():
        try:
            validate_path(path)
            eligible[path] = category
        except (ValueError, UnicodeError):
            gaps['paths outside upgrade limits'] += 1
    return eligible, issues_from(gaps)


@contextmanager
def parent_dir(root, path, *, create=False):
    """Walk from the pinned workspace fd. None means a real parent is absent."""
    with ExitStack() as stack:
        fd = root
        for part in path.split('/')[:-1]:
            if create:
                try:
                    os.mkdir(part, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
            try:
                fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                yield None
                return
            except OSError:
                raise ValueError('Workspace parent is inaccessible or is a link') from None
            stack.callback(os.close, fd)
        yield fd


def file_value(fd, leaf):
    if fd is None:
        return None, None
    try:
        handle = os.open(leaf, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd)
    except FileNotFoundError:
        return None, None
    except OSError:
        raise ValueError('Upgrade requires an accessible, ordinary file') from None
    try:
        info = os.fstat(handle)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o7000 or info.st_size > FILE_BYTES:
            raise ValueError('Upgrade requires an ordinary, single-link file within the size limit')
        with os.fdopen(handle, 'rb', closefd=False) as stream:
            raw = stream.read(FILE_BYTES + 1)
        if len(raw) > FILE_BYTES:
            raise ValueError('File exceeds the upgrade size limit')
    finally:
        os.close(handle)
    if b'\0' in raw:
        raise ValueError('Binary files cannot be edited through an upgrade')
    try:
        return raw.decode('utf-8'), stat.S_IMODE(info.st_mode)
    except UnicodeDecodeError:
        raise ValueError('Upgrade requires UTF-8 source') from None


def current(root, path):
    with parent_dir(root, path) as fd:
        return file_value(fd, path.split('/')[-1])


def text_sha(text):
    return None if text is None else sha(text.encode())


def private_json(audit, name, raw):
    audit.check_output()
    tmp = '.save-' + uuid4().hex
    try:
        create_file(audit.output, tmp, raw)
        audit.grant.check()
        os.replace(tmp, name, src_dir_fd=audit.output, dst_dir_fd=audit.output)
    finally:
        try:
            os.unlink(tmp, dir_fd=audit.output)
        except FileNotFoundError:
            pass


def encode(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()


def clear_receipt(audit, proposal_id):
    try:
        os.unlink('verified-' + proposal_id + '.json', dir_fd=audit.output)
    except FileNotFoundError:
        pass


def modified(before, edits):
    if any(edit.get('delete_file') for edit in edits):
        if before is None or len(edits) != 1 or edits[0]['old_text'] or edits[0]['new_text']:
            raise ValueError('Deleting a file requires its current digest, one edit and two empty text fields')
        return None
    if before in (None, ''):
        if len(edits) != 1 or edits[0]['old_text'] or not edits[0]['new_text']:
            raise ValueError('Creating or initializing a file requires one edit with empty old_text and nonempty new_text')
        return edits[0]['new_text']
    replacements = []
    crlf = '\r\n' in before and '\n' not in before.replace('\r\n', '')
    for edit in edits:
        old, new = edit['old_text'], edit['new_text']
        if crlf:
            old, new = (s.replace('\r\n', '\n').replace('\n', '\r\n') for s in (old, new))
        start = before.find(old)
        if not old or start < 0 or before.find(old, start + 1) >= 0:
            raise ValueError('old_text must match one nonempty span in the original file')
        replacements.append((start, start + len(old), new))
    chunks, end = [], 0
    for start, stop, new in sorted(replacements):
        if start < end:
            raise ValueError('Overlapping edits to the same file')
        chunks.extend((before[end:start], new))
        end = stop
    return ''.join([*chunks, before[end:]])


def stage(audit, goal, title, edits, validation, anchors=()):
    audit.grant.check()
    if (goal not in KINDS or not 1 <= len(edits) <= 48 or not 1 <= len(title.strip()) <= 240
            or not 1 <= len(validation) <= 16 or any(not s.strip() or len(s) > 500 for s in validation)
            or len(anchors) > 32):
        raise ValueError('Provide a title, 1–48 edits and 1–16 verification criteria')
    grouped = defaultdict(list)
    for edit in edits:
        validate_path(edit['path'])
        grouped[edit['path']].append(edit)
    paths = {canonical(p) for p in grouped}
    if len(paths) != len(grouped) or any(str(parent) in paths for p in paths for parent in PurePosixPath(p).parents):
        raise ValueError('Colliding file paths in proposal')
    files = []
    size = 0
    for path, changes in sorted(grouped.items()):
        before, mode = current(audit.root, path)
        if any(edit['expected_sha256'] != text_sha(before) for edit in changes):
            raise ValueError(f'Stale revision or creation conflict at {path}')
        after = modified(before, changes)
        after_bytes = (after or '').encode()
        size += len(after_bytes) + len((before or '').encode())
        if len(after_bytes) > FILE_BYTES or size > MAX_CHANGE_BYTES or b'\0' in after_bytes or before == after:
            raise ValueError('Empty change, binary content or proposal size limit exceeded')
        files.append({'path': path, 'before': before, 'after': after, 'mode': mode})
    for anchor in anchors:
        validate_path(anchor['path'])
        if not re.fullmatch('[0-9a-f]{64}', anchor['sha256']) or text_sha(current(audit.root, anchor['path'])[0]) != anchor['sha256']:
            raise ValueError('Migration input changed before proposal creation')
    record = {'version': 1, 'workspace': audit.grant.data['workspace_id'], 'goal': goal, 'title': title,
              'files': files, 'anchors': list(anchors), 'validation': validation}
    raw = encode(record)
    if len(raw) > MAX_RECORD_BYTES:
        raise ValueError('Proposal encoding exceeds storage limit')
    proposal_id = sha(raw)
    private_json(audit, 'upgrade-' + proposal_id + '.json', raw)
    return {'proposal_id': proposal_id, 'goal': goal, 'files': list(sorted(grouped)),
            'validation': [redact(item) for item in validation]}


def load(audit, proposal_id):
    audit.grant.check()
    audit.check_output()
    if not re.fullmatch('[0-9a-f]{64}', proposal_id):
        raise ValueError('Invalid proposal ID')
    raw = _read_file(audit.output, 'upgrade-' + proposal_id + '.json', MAX_RECORD_BYTES, reject_hardlinks=True)
    if sha(raw) != proposal_id:
        raise ValueError('Proposal integrity check failed')
    record = json.loads(raw)
    if record['version'] != 1 or record['workspace'] != audit.grant.data['workspace_id']:
        raise ValueError('Proposal belongs to another workspace')
    for item in [*record['files'], *record['anchors']]:
        validate_path(item['path'])
    return record


def side(text, mode, item):
    if text == item['before'] and mode == item['mode']:
        return 'before'
    after_mode = None if item['after'] is None else (0o644 if item['mode'] is None else item['mode'])
    if text == item['after'] and mode == after_mode:
        return 'after'
    return 'conflict'


def states(audit, record):
    rows = {}
    for item in record['files']:
        path = item['path']
        rows[path] = side(*current(audit.root, path), item)
    for anchor in record['anchors']:
        if anchor['path'] not in rows and text_sha(current(audit.root, anchor['path'])[0]) != anchor['sha256']:
            rows[anchor['path']] = 'conflict'
    sides = set(rows.values())
    if 'conflict' in sides:
        return 'conflict', rows
    return {frozenset({'before'}): 'proposed', frozenset({'after'}): 'applied'}.get(frozenset(sides), 'partial'), rows


def review_change(audit, proposal_id, offset=0):
    record = load(audit, proposal_id)
    state, rows = states(audit, record)
    diff = []
    for f in record['files']:
        a = redact(f['before'] or '', keep_lines=True).splitlines(keepends=True)
        b = redact(f['after'] or '', keep_lines=True).splitlines(keepends=True)
        if f['before'] is None or f['after'] is None:
            action = 'create' if f['before'] is None else 'delete'
            diff.append(f'{action} {f["path"]}\n')
        elif a == b:
            diff.append(f'{f["path"]}: redaction masks the changed content\n')
        for line in difflib.unified_diff(a, b, fromfile='/dev/null' if f['before'] is None else 'a/' + f['path'],
                                        tofile='/dev/null' if f['after'] is None else 'b/' + f['path']):
            diff.append(line if line.endswith('\n') else line + '\n\\ No newline at end of file\n')
    patch = ''.join(diff)
    if not 0 <= offset <= len(patch):
        raise ValueError('Diff offset outside proposal')
    receipt_name = 'verified-' + proposal_id + '.json'
    try:
        os.stat(receipt_name, dir_fd=audit.output, follow_symlinks=False)
    except FileNotFoundError:
        receipt = None
    else:
        receipt = json.loads(_read_file(audit.output, receipt_name, 32768, reject_hardlinks=True))
    audit.grant.check()
    end = offset + 8192
    return {'proposal_id': proposal_id, 'title': redact(record['title']), 'goal': record['goal'], 'state': state,
            'files': rows, 'anchors': record['anchors'], 'validation': [redact(v) for v in record['validation']],
            'revisions': {f['path']: {'before': text_sha(f['before']), 'after': text_sha(f['after'])}
                          for f in record['files']},
            'diff': patch[offset:end], 'next_offset': end if end < len(patch) else None,
            'last_local_test': receipt}


@contextmanager
def workspace_lock(audit):
    with _directory('.', audit.root) as fd:
        fcntl.flock(fd, fcntl.LOCK_EX)
        audit.grant.check()
        yield


def publish_new(directory, staged_name, name):
    # A single no-replace rename leaves only one name even if the process dies during publication.
    symbol, flag = ('renameatx_np', 4) if sys.platform == 'darwin' else ('renameat2', 1)
    rename = getattr(ctypes.CDLL(None, use_errno=True), symbol, None)
    if rename is None:
        raise ValueError('This runtime lacks atomic no-replace rename for creating a file')
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    if rename(directory, os.fsencode(staged_name), directory, os.fsencode(name), flag) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), name)


def write_side(audit, item, desired):
    path = item['path']
    target = item[desired]
    leaf = path.split('/')[-1]
    with parent_dir(audit.root, path, create=target is not None) as parent:
        actual = side(*file_value(parent, leaf), item)
        if actual == desired:
            return False
        if actual == 'conflict':
            raise ValueError(f'File changed during upgrade: {path}')
        if target is None:
            os.unlink(leaf, dir_fd=parent)
            return True
        temp = '.mettle-' + uuid4().hex
        try:
            create_file(parent, temp, target.encode())
            os.chmod(temp, item['mode'] if item['mode'] is not None else 0o644, dir_fd=parent)
            if side(*file_value(parent, leaf), item) != actual:
                raise ValueError(f'File changed during upgrade: {path}')
            if item[actual] is None:
                # Publish a new file without overwriting a concurrent external creation.
                publish_new(parent, temp, leaf)
            else:
                os.replace(temp, leaf, src_dir_fd=parent, dst_dir_fd=parent)
        finally:
            try:
                os.unlink(temp, dir_fd=parent)
            except FileNotFoundError:
                pass
        return True


def apply_change(audit, proposal_id, direction):
    if audit.grant.data.get('allow_upgrades') is not True:
        raise ValueError('This operator grant authorizes preview only')
    desired = {'apply': 'after', 'rollback': 'before'}[direction]
    with workspace_lock(audit):
        record = load(audit, proposal_id)
        state, rows = states(audit, record)
        if state == 'conflict':
            raise ValueError('Workspace differs from the proposal: ' + ', '.join(p for p, s in rows.items() if s == 'conflict'))
        changed = []
        if state != ('applied' if desired == 'after' else 'proposed'):
            clear_receipt(audit, proposal_id)
        try:
            for item in record['files']:
                audit.grant.check()
                if write_side(audit, item, desired):
                    changed.append(item)
            audit.grant.check()
            final, _ = states(audit, record)
            if final != ('applied' if desired == 'after' else 'proposed'):
                raise ValueError('Workspace changed while processing the proposal')
        except (OSError, ValueError) as error:
            # Undo only writes from this invocation. Preserve independent edits.
            unresolved = []
            for item in reversed(changed):
                try:
                    write_side(audit, item, 'before' if desired == 'after' else 'after')
                except (OSError, ValueError):
                    unresolved.append(item['path'])
            if unresolved:
                raise ValueError('Recovery needs review of: ' + ', '.join(unresolved)) from error
            raise
        for cache in ('source_inventory', 'package_catalog'):
            audit.__dict__.pop(cache, None)
        return {'proposal_id': proposal_id, 'state': final, 'changed_files': [item['path'] for item in changed]}
