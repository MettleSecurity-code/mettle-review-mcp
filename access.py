"""Issue local operator grants for Mettle's stdio server."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import stat

from report_reader import open_report


def identity(info):
    return [info.st_dev, info.st_ino]


class Grant:
    def __init__(self, path):
        self.path = Path(path).expanduser()
        document, self.file_id = self._read()
        self.data = document.get('scope') if isinstance(document, dict) else None
        self.check()

    def _read(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                    raise ValueError
                raw = stream.read(16385)
                if len(raw) > 16384:
                    raise ValueError
                document = json.loads(raw)
            return document, identity(info)
        except (OSError, ValueError, TypeError, RecursionError):
            raise ValueError('A valid operator grant owned by this user with mode 0600 is required') from None

    def check(self):
        try:
            document, file_id = self._read()
            expires = datetime.fromisoformat(document['expires_at'])
            if (isinstance(self.data, dict) and file_id == self.file_id
                    and document['version'] == 1 and document['scope'] == self.data
                    and self.data['mode'] in ('review', 'audit')
                    and expires > datetime.now(timezone.utc)):
                return
        except (KeyError, ValueError, TypeError):
            pass
        raise ValueError('Operator grant is invalid, expired, or revoked')


def scope_for(args):
    verifier = None
    if args.verify_with is not None or args.test_timeout is not None:
        if not args.workspace or not args.allow_upgrades or not args.verify_with:
            raise ValueError('--verify-with requires --workspace, --allow-upgrades and a test program')
        timeout = args.test_timeout if args.test_timeout is not None else 120
        if not 1 <= timeout <= 3600 or len(args.verify_with) > 64 or sum(len(a.encode()) for a in args.verify_with) > 4096:
            raise ValueError('Choose a test timeout of 1–3600 seconds and up to 64 arguments / 4096 bytes')
        program = shutil.which(args.verify_with[0])
        if program is None:
            raise ValueError('Operator-selected test program is unavailable or not executable')
        verifier = {'argv': [os.path.abspath(program), *args.verify_with[1:]], 'timeout': timeout}
    baseline = args.baseline
    if baseline:
        baseline = authorized_report(baseline)
    scope = {'mode': 'review', 'baseline': baseline}
    if args.report:
        if args.output or args.project or args.allow_upgrades:
            raise ValueError('--output, --project and --allow-upgrades require --workspace')
        scope['current'] = authorized_report(args.report)
        return scope

    if not args.output:
        raise ValueError('--workspace requires --output')
    root = Path(args.workspace).expanduser().resolve(strict=True)
    output = Path(args.output).expanduser().resolve()
    if root == output or root in output.parents or output in root.parents:
        raise ValueError('Workspace and output must be separate directories')
    project = args.project or root.name
    if not project or len(project) > 120 or not all(c.isalnum() or c in ' ._-/' for c in project):
        raise ValueError('Invalid project label')
    root_info = root.stat()
    if not stat.S_ISDIR(root_info.st_mode):
        raise ValueError('Workspace must be a directory')
    output.mkdir(mode=0o700, exist_ok=True)
    output_info = output.stat()
    if (not stat.S_ISDIR(output_info.st_mode) or output_info.st_uid != os.getuid()
            or stat.S_IMODE(output_info.st_mode) != 0o700):
        raise ValueError('Output must be a directory owned by this user with mode 0700')
    return {**scope, 'mode': 'audit', 'allow_upgrades': args.allow_upgrades,
            'verifier': verifier,
            'workspace': str(root), 'workspace_id': identity(root_info),
            'output': str(output), 'output_id': identity(output_info), 'project': project}


def report_path(value):
    path = Path(value).expanduser().absolute()
    return path.parent.resolve(strict=True) / path.name


def authorized_report(value):
    selected = report_path(value)
    with open_report(selected) as reader:
        reader.load()
        return {'path': str(selected), 'directory_id': identity(os.fstat(reader.root_fd))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--grant', type=Path, required=True, help='Path to a new grant file')
    targets = parser.add_mutually_exclusive_group(required=True)
    targets.add_argument('--report')
    targets.add_argument('--workspace')
    parser.add_argument('--baseline')
    parser.add_argument('--output')
    parser.add_argument('--project', help='Stable project label across different checkouts')
    parser.add_argument('--allow-upgrades', action='store_true',
                        help='Allow applying and rolling back reviewed changes in the selected workspace')
    parser.add_argument('--test-timeout', type=int, help='Maximum seconds for the registered suite (default 120)')
    parser.add_argument('--verify-with', nargs=argparse.REMAINDER, metavar='COMMAND',
                        help='Register a fixed local test command for the agent. Supply this option last')
    parser.add_argument('--minutes', type=int, default=60, help='Valid for 1 to 1440 minutes')
    args = parser.parse_args()
    if not 1 <= args.minutes <= 1440:
        parser.error('--minutes must be between 1 and 1440')
    try:
        scope = scope_for(args)
        expiry = datetime.now(timezone.utc) + timedelta(minutes=args.minutes)
        content = json.dumps({'version': 1, 'scope': scope, 'expires_at': expiry.isoformat()}, indent=2)
        fd = os.open(args.grant.expanduser(), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(content + '\n')
        print(f'Authorized Mettle {scope["mode"]} until {expiry.isoformat()}')
    except (OSError, ValueError) as error:
        parser.exit(1, f'Mettle access: {error}\n')


if __name__ == '__main__':
    main()
