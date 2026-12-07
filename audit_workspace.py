"""Run the fixed local audit profile and publish immutable report bundles."""
from collections import Counter
from contextlib import ExitStack
from datetime import datetime, timezone
from functools import cached_property
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from uuid import uuid4

from access import identity
from audit_checks import CHECKS, artifact_kind, finding_record, manifest_checks, python_checks
from dependency_inventory import npm_packages
from report_reader import _directory, _read_file, ReportReader
from report_values import redact, sanitize
from review_data import digest, review

EXCLUDED = {'.git', '.hg', '.svn', '.venv', 'venv', 'node_modules', '__pycache__', 'vendor'}
ENTRY_LIMIT = 12000
DEPTH_LIMIT = 16
FILE_LIMIT = 500
FILE_BYTES = 256 * 1024
TOTAL_BYTES = 16 * 1024 * 1024
FINDING_LIMIT = 1000
RUN_NAME = re.compile(r'audit-[0-9a-f]{32}')
SOURCE_SUFFIXES = frozenset("""
    .c .cc .cpp .cs .cxx .go .h .hpp .java .js .jsx .mjs .cjs .kt .kts .php
    .py .pyi .rb .rs .sh .sol .swift .ts .tsx .mts .cts .vue .svelte
""".split())
SOURCE_PAGE_CHARS = 8192


def inventory(root_fd, *, for_code_review=False, classify=None, excluded=EXCLUDED):
    files = {}
    issues = Counter()
    remaining = ENTRY_LIMIT

    def visit(fd, prefix, depth):
        nonlocal remaining
        names = []
        with os.scandir(fd) as iterator:
            for entry in iterator:
                if remaining <= 0:
                    issues['directory entry limit reached'] += 1
                    break
                remaining -= 1
                names.append(entry.name)
        for name in sorted(names):
            if name in excluded or name.startswith('.'):
                continue
            relative = prefix + name
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    issues['symbolic links skipped'] += 1
                elif stat.S_ISDIR(info.st_mode):
                    if depth >= DEPTH_LIMIT:
                        issues['directory depth limit reached'] += 1
                    else:
                        with _directory(name, fd) as child:
                            visit(child, relative + '/', depth + 1)
                else:
                    if for_code_review or classify is not None:
                        kind = classify(name) if classify else ('source' if Path(name).suffix.lower() in SOURCE_SUFFIXES else None)
                        if not kind:
                            continue
                        if not relative.isprintable() or info.st_nlink != 1 or info.st_size > FILE_BYTES:
                            issues['source paths, link counts or sizes outside review limits'] += 1
                            continue
                    else:
                        kind = artifact_kind(relative)
                    if kind:
                        if len(files) >= FILE_LIMIT:
                            issues['candidate file limit reached'] += 1
                        elif stat.S_ISREG(info.st_mode):
                            files[relative] = kind
                        else:
                            issues['non-regular candidate files skipped'] += 1
            except (ValueError, OSError):
                issues['workspace entries unavailable'] += 1

    with _directory('.', root_fd) as scan_root:
        visit(scan_root, '', 0)
    return files, issues


def read_source(root_fd, name):
    with ExitStack() as stack:
        *directories, leaf = name.split('/')
        for directory in directories:
            root_fd = stack.enter_context(_directory(directory, root_fd))
        return _read_file(root_fd, leaf, FILE_BYTES, reject_hardlinks=True)


def create_file(directory, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)


def issues_from(counts):
    return [f'{reason} ({count})' for reason, count in sorted(counts.items())]


def write_capture(fd, owner, text):
    name = f'{owner}-01.txt'
    data = text.encode('utf-8')
    create_file(fd, name, data)
    return [{'file': f'evidence/{name}', 'sha256': hashlib.sha256(data).hexdigest()}]


def markdown(report, summary):
    # Encode data as a code block. Filenames are never interpreted as Markdown.
    lines = ['# Mettle audit', '', f'**Review policy passed** `{summary["passed"]}`', '',
             *[f'- {reason}' for reason in summary['reasons']], '',
             '## Coverage', '']
    lines.extend(f'- {check["name"]} · {check["status"]} · {check["files_checked"]} files'
                 for check in report['checks'])
    lines.extend(f'- {reason}' for reason in summary['coverage_issues'])
    lines.extend(['', '## Findings', ''])
    if not report['findings']:
        lines.append('The executed checks recorded zero findings.')
    for row in report['findings']:
        location = json.dumps(row['file'], ensure_ascii=True)
        lines.extend([f'### {row["id"]} · {row["title"]}', '',
                      f'{row["severity"].capitalize()} severity · {row["confidence"]} confidence', '',
                      f'    {location}:{row["line"]}', '',
                      row['impact'], row['remediation'], '',
                      f'Capture `{row["evidence"][0]["file"]}`', ''])
    return '\n'.join(lines) + '\n'


class AuditWorkspace:
    def __init__(self, stack, grant):
        self.grant = grant
        scope = grant.data
        self.root = stack.enter_context(_directory(scope['workspace']))
        output_root = stack.enter_context(_directory(scope['output']))
        self.project = scope['project']
        info = os.fstat(output_root)
        if (identity(os.fstat(self.root)) != scope['workspace_id']
                or identity(info) != scope['output_id'] or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError('Audit directories no longer match the operator grant')
        # Grants for different workspaces may share an output root. A session
        # should only resolve the latest report for its own authorized scope.
        namespace = 'project-' + digest(scope['workspace'], scope['workspace_id'], self.project)[:24]
        try:
            os.mkdir(namespace, 0o700, dir_fd=output_root)
        except FileExistsError:
            pass
        self.output = stack.enter_context(_directory(namespace, output_root))
        self.output_path = Path(scope['output']) / namespace
        self.check_output()

    def check_output(self):
        info = os.fstat(self.output)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('Audit report directory must be private to the operator')

    def open_current(self, stack):
        self.check_output()
        try:
            run = _read_file(self.output, 'latest', 64).decode('ascii')
        except (ValueError, UnicodeError):
            raise ValueError('No audit report available. Run run_audit first.') from None
        if not RUN_NAME.fullmatch(run):
            raise ValueError('Invalid audit report pointer')
        return ReportReader(stack.enter_context(_directory(run, self.output)), 'report.json')

    def plan(self):
        return {'project': self.project, 'checks': CHECKS, 'max_candidate_files': FILE_LIMIT,
                'max_bytes_per_file': FILE_BYTES, 'max_total_source_bytes': TOTAL_BYTES,
                'excluded_directory_names': sorted(EXCLUDED), 'hidden_entries_excluded': True}

    def inventory(self):
        files, issues = inventory(self.root)
        return sanitize({'project': self.project, 'counts': dict(Counter(files.values())),
                         'coverage_gaps': issues_from(issues)})

    @cached_property
    def package_catalog(self):
        files, gaps = inventory(self.root)
        rows = []
        size = 0
        manifests = 0
        for path in sorted(files):
            if Path(path).name != 'package-lock.json':
                continue
            if not path.isprintable():
                gaps['lockfile paths outside review limits'] += 1
                continue
            try:
                data = read_source(self.root, path)
            except ValueError:
                gaps['npm lockfiles unavailable or above the file limit'] += 1
                continue
            size += len(data)
            if size > TOTAL_BYTES:
                gaps['total lockfile byte limit reached'] += 1
                break
            try:
                packages, skipped = npm_packages(data)
            except ValueError as error:
                gaps[str(error)] += 1
                continue
            manifests += 1
            if skipped:
                gaps['unresolved or unsupported package entries'] += skipped
            rows.extend({'name': name, 'version': version, 'manifest': path} for name, version in packages)
        if not manifests:
            gaps['no supported npm lockfiles read'] += 1
        return rows, manifests, issues_from(gaps)

    @cached_property
    def source_inventory(self):
        files, issues = inventory(self.root, for_code_review=True)
        return tuple(sorted(files)), issues_from(issues)

    def list_source_files(self, offset, limit):
        if offset < 0 or not 1 <= limit <= 100:
            raise ValueError('Expected a nonnegative offset and a limit of 1–100')
        files, gaps = self.source_inventory
        end = offset + limit
        self.grant.check()
        return {'project': self.project, 'files': files[offset:end], 'total': len(files),
                'next_offset': end if end < len(files) else None, 'coverage_gaps': gaps}

    def read_source_file(self, path, offset, expected_sha256):
        files, _ = self.source_inventory
        if path not in files:
            raise ValueError('Select a path returned by list_source_files')
        return self.source_page(path, offset, expected_sha256)

    def source_page(self, path, offset, expected_sha256):
        """Read a page after the caller has checked path membership in its inventory."""
        if offset < 0 or (offset > 0 and expected_sha256 is None):
            raise ValueError('Use a nonnegative offset and supply expected_sha256 for continuation pages')
        raw = read_source(self.root, path)
        sha = hashlib.sha256(raw).hexdigest()
        if expected_sha256 is not None and expected_sha256 != sha:
            raise ValueError('Source revision changed. Read again from offset 0.')
        try:
            content = raw.decode('utf-8-sig').replace('\r\n', '\n').replace('\r', '\n')
        except UnicodeDecodeError:
            raise ValueError('Source is not UTF-8 text') from None
        if '\x00' in content:
            raise ValueError('Source contains binary data')
        content = redact(content, keep_lines=True)
        if offset > len(content):
            raise ValueError('Offset is outside this file')
        end = offset + SOURCE_PAGE_CHARS
        self.grant.check()
        return {'path': path, 'sha256': sha, 'first_line': content.count('\n', 0, offset) + 1,
                'text': content[offset:end], 'next_offset': end if end < len(content) else None}

    def run(self, policy, baseline):
        self.check_output()
        files, issues = inventory(self.root)
        observed = {name: [] for name in CHECKS}
        attempted = Counter()
        total = 0
        size = 0
        for file, kind in files.items():
            if kind == 'manifest':
                continue
            try:
                data = read_source(self.root, file)
            except ValueError:
                issues['source files unavailable or above the file limit'] += 1
                continue
            size += len(data)
            if size > TOTAL_BYTES:
                issues['total source byte limit reached'] += 1
                break
            if kind == 'python':
                try:
                    rows, parsed = python_checks(data, file)
                except RecursionError:
                    issues['Python files above parser complexity limit'] += 1
                    continue
                attempted['python-syntax'] += 1
                attempted['python-http'] += int(parsed)
                observed['python-syntax' if not parsed else 'python-http'].extend(rows[:FINDING_LIMIT-total])
                if not parsed:
                    issues['HTTP checks skipped for Python files with syntax errors'] += 1
            else:
                rows = manifest_checks(data, file)
                attempted['json-syntax'] += 1
                observed['json-syntax'].extend(rows[:FINDING_LIMIT-total])
            total += len(rows)
            if total >= FINDING_LIMIT:
                issues['finding limit reached'] += 1
                break
        if not any(attempted.values()):
            issues['no supported source files or JSON manifests checked'] += 1
        self.grant.check()
        return self._publish(observed, attempted, issues, policy, baseline)

    def _publish(self, observed, attempted, issues, policy, baseline):
        self.check_output()
        run = 'audit-' + uuid4().hex
        stage = '.' + run
        pointer = '.' + run + '.latest'
        os.mkdir(stage, 0o700, dir_fd=self.output)
        leaves = []
        capture_names = []
        evidence_created = False
        renamed = False
        try:
            with _directory(stage, self.output) as folder:
                os.mkdir('evidence', 0o700, dir_fd=folder)
                evidence_created = True
                with _directory('evidence', folder) as evidence:
                    findings, checks, pending, occurrences = [], [], [], Counter()
                    for check, rows in observed.items():
                        if not attempted[check]:
                            continue
                        check_id = 'C-' + digest(check)[:12]
                        capture_names.append(f'{check_id}-01.txt')
                        refs = write_capture(evidence, check_id,
                            f'{CHECKS[check]}. Files checked: {attempted[check]}. Findings: {len(rows)}.\n')
                        linked = []
                        for item in rows:
                            row = sanitize(finding_record(item, len(findings) + 1, occurrences))
                            capture_names.append(f'{row["id"]}-01.txt')
                            row['evidence'] = write_capture(evidence, row['id'],
                                f'{row["source"]["rule"]}\nLocation: {json.dumps(row["file"])}:{row["line"]}\n'
                                f'{row["title"]}\n{row["remediation"]}\n')
                            findings.append(row)
                            linked.append(row['id'])
                            if row['confidence'] != 'confirmed':
                                pending.append(f'{row["id"]} requires analyst confirmation')
                        checks.append({'id': check_id, 'name': check, 'files_checked': attempted[check],
                                       'status': 'finding' if linked else 'passed', 'evidence': refs,
                                       'finding_ids': linked})
                gaps = issues_from(issues) + pending
                report = {'product': 'mettlesecurity', 'schema_version': '1.0', 'project': self.project,
                          'generated_at': datetime.now(timezone.utc).isoformat(),
                          'environment': 'local-source', 'scope': {'source_root': 'workspace',
                          'actions': ['static-audit-v1']}, 'findings': findings, 'checks': checks,
                          'coverage_gaps': gaps, 'coverage': {'complete': bool(checks) and not gaps,
                          'counts': dict(Counter(row['status'] for row in checks)), 'issues': gaps,
                          'unresolved_references': 0}}
                leaves.append('report.json')
                create_file(folder, 'report.json', (json.dumps(report, indent=2) + '\n').encode())
                ReportReader(folder, 'report.json').load(verify_evidence=True)
                summary = review(report, baseline, **policy)
                leaves.append('report.md')
                create_file(folder, 'report.md', markdown(report, summary).encode())
            create_file(self.output, pointer, run.encode('ascii'))
            self.grant.check()
            os.rename(stage, run, src_dir_fd=self.output, dst_dir_fd=self.output)
            renamed = True
            os.replace(pointer, 'latest', src_dir_fd=self.output, dst_dir_fd=self.output)
        finally:
            if not renamed:
                self._discard(stage, leaves, capture_names, evidence_created)
            try:
                os.unlink(pointer, dir_fd=self.output)
            except FileNotFoundError:
                pass
        return {'audit_id': run, 'report': str(self.output_path / run / 'report.json'),
                'markdown': str(self.output_path / run / 'report.md'), 'findings': len(findings),
                'coverage_complete': report['coverage']['complete'], 'passed': summary['passed']}

    def _discard(self, stage, leaves, capture_names, evidence_created):
        def unlink(fd, names):
            for name in names:
                try:
                    os.unlink(name, dir_fd=fd)
                except FileNotFoundError:
                    pass

        with _directory(stage, self.output) as folder:
            unlink(folder, leaves)
            if evidence_created:
                with _directory('evidence', folder) as evidence:
                    unlink(evidence, capture_names)
                os.rmdir('evidence', dir_fd=folder)
        os.rmdir(stage, dir_fd=self.output)
