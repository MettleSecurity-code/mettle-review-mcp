"""Run an operator-selected test on an applied proposal and save its exit status for MCP review."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from access import Grant
from audit_workspace import AuditWorkspace
from upgrade_changes import clear_receipt, encode, load, private_json, states, workspace_lock


def stop(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def verify(audit, proposal_id, command, timeout, *, quiet=False):
    if audit.grant.data.get('allow_upgrades') is not True:
        raise ValueError('Test receipts require a workspace grant with --allow-upgrades')
    with workspace_lock(audit):
        record = load(audit, proposal_id)
        if states(audit, record)[0] != 'applied':
            raise ValueError('Apply the complete proposal at its reviewed revision before testing')
        clear_receipt(audit, proposal_id)
        # Only the child changes directory. Keep the workspace pinned through rename or path replacement.
        enter_workspace = ('import os,sys; fd=int(sys.argv[1]); os.fchdir(fd); os.close(fd); '
                           'os.execvp(sys.argv[2], sys.argv[2:])')
        stream = subprocess.DEVNULL if quiet else None
        process = subprocess.Popen([sys.executable, '-I', '-S', '-c', enter_workspace, str(audit.root), *command],
                                   pass_fds=(audit.root,), stdin=subprocess.DEVNULL, stdout=stream, stderr=stream,
                                   start_new_session=True)
        deadline = time.monotonic() + timeout
        try:
            while True:
                audit.grant.check()
                left = deadline - time.monotonic()
                if left <= 0:
                    stop(process)
                    code, outcome = 124, 'timeout'
                    break
                try:
                    status = process.wait(timeout=min(left, 0.5))
                except subprocess.TimeoutExpired:
                    continue
                code = status if status >= 0 else 128 - status
                outcome = 'passed' if code == 0 else 'failed'
                break
        except BaseException:
            stop(process)
            raise
        audit.grant.check()
        if states(audit, record)[0] != 'applied':
            raise ValueError('A reviewed file changed during testing. No verification receipt was issued')
        receipt = {'proposal_id': proposal_id, 'program': Path(command[0]).name, 'exit_code': code,
                   'outcome': outcome, 'finished_at': datetime.now(timezone.utc).isoformat()}
        private_json(audit, 'verified-' + proposal_id + '.json', encode(receipt))
        return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--grant', required=True)
    parser.add_argument('--proposal', required=True)
    parser.add_argument('--timeout', type=int, default=120)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if not command or not 1 <= args.timeout <= 86400:
        parser.error('Supply a test program after -- and a timeout between 1 and 86400 seconds')
    try:
        with ExitStack() as stack:
            grant = Grant(args.grant)
            if grant.data['mode'] != 'audit':
                raise ValueError('A workspace grant is required')
            receipt = verify(AuditWorkspace(stack, grant), args.proposal, command, args.timeout)
            print(json.dumps(receipt))
            return receipt['exit_code']
    except (OSError, ValueError) as error:
        parser.exit(1, f'Mettle verification: {error}\n')


if __name__ == '__main__':
    sys.exit(main())
