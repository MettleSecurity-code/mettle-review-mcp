"""Exercise upgrade, real Rust cutover, signing and TLS changes through stdio."""
from contextlib import ExitStack
import asyncio
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from access import Grant
from audit_workspace import AuditWorkspace
from pq_go import migrate_go
from pq_python import migrate_signer
from pq_tls import migrate_tls
from test_stdio import ROOT, REPORTS, connect_grant, issue_grant
import upgrade_changes as changes

OPENSSL_CONFIG = """openssl_conf = init
[init]
ssl_conf = ssl_settings
[ssl_settings]
system_default = defaults
[unused]
Groups = P-256
[defaults]
MinProtocol = TLSv1.2
Groups = X25519:P-256 # client contract
"""
SIGNER = """from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as Key

def new_key():
    return Key.generate()
"""
GO_CONFIG = '''package policy

import "crypto/tls"

func Config() *tls.Config {
    return &tls.Config{
        MinVersion: tls.VersionTLS12,
        CurvePreferences: []tls.CurveID{tls.X25519},
    }
}
'''


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def run(cmd, **kw):
    return subprocess.run(list(map(str, cmd)), capture_output=True, text=True, timeout=90, **kw)


class ModernizationTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir='/tmp')
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.workspace = self.home / 'app'
        self.workspace.mkdir()
        opts = ('--workspace', self.workspace, '--output', self.home / 'out')
        self.preview = issue_grant(self.home / 'read.json', *opts)
        self.edit = issue_grant(self.home / 'edit.json', *opts, '--allow-upgrades')

    def write(self, path, value):
        dest = self.workspace / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(value.encode())
        return dest

    async def call(self, client, name, **kw):
        result = await client.call_tool(name, kw)
        self.assertFalse(result.isError, result.content)
        self.assertEqual(result.structuredContent, json.loads(result.content[0].text))
        return result.structuredContent

    async def error(self, client, name, **kw):
        result = await client.call_tool(name, kw)
        self.assertTrue(result.isError, result.content)
        return result.content[0].text

    def verify(self, proposal, *command, timeout=45):
        return run([sys.executable, ROOT / 'verify_upgrade.py', '--grant', self.edit, '--proposal', proposal,
                    '--timeout', str(timeout), '--', *command])

    async def test_grants_review_and_reversible_upgrade(self):
        original = 'password = "private-regression-marker"\r\nvalue = 1\r\n'
        source = self.write('entry.py', original)
        source.chmod(0o750)
        self.write('requirements.txt', 'requests==1\n')
        doc = json.loads(self.preview.read_text())
        del doc['scope']['allow_upgrades']  # Previously issued grants retain preview semantics.
        self.preview.write_text(json.dumps(doc))
        args = {'title': 'Raise the value', 'edits': [{'path': 'entry.py', 'expected_sha256': digest(original),
                'old_text': 'value = 1\n', 'new_text': 'value = 2\n'}], 'validation': ['Check the public value.']}
        async with connect_grant(self.preview) as client:
            self.assertEqual(len((await client.list_tools()).tools), 21)
            for name in ('upgrade_reviewer', 'rust_migrator', 'post_quantum_auditor'):
                reply = (await client.get_prompt(name)).messages[0].content.text
                self.assertIn('review_upgrade', reply)
            plan = await self.call(client, 'plan_upgrade', target='entry.py', limit=1)
            self.assertEqual((plan['target']['sha256'], plan['can_apply'], plan['next_offset']), (digest(original), False, 1))
            self.assertIn('[REDACTED]', (await self.call(client, 'read_upgrade_file', path='entry.py'))['text'])
            self.assertIn('requests', (await self.call(client, 'read_upgrade_file', path='requirements.txt'))['text'])
            staged = await self.call(client, 'propose_upgrade', **args)
            pid = staged['proposal_id']
            self.assertEqual(staged, await self.call(client, 'propose_upgrade', **args))
            review = await self.call(client, 'review_upgrade', proposal_id=pid)
            self.assertEqual(review['state'], 'proposed')
            self.assertEqual(review['revisions']['entry.py']['before'], digest(original))
            self.assertNotIn('private-regression-marker', review['diff'])
            self.assertIn('+value = 2', review['diff'])
            await self.error(client, 'apply_upgrade', proposal_id=pid)
            self.assertEqual(source.read_bytes(), original.encode())
        async with connect_grant(self.edit) as client:
            self.assertEqual(len((await client.list_tools()).tools), 22)
            self.assertEqual((await self.call(client, 'apply_upgrade', proposal_id=pid))['state'], 'applied')
            self.assertEqual(source.read_bytes(), original.replace('value = 1', 'value = 2').encode())
            self.assertEqual(source.stat().st_mode & 0o777, 0o750)
            self.assertEqual((await self.call(client, 'apply_upgrade', proposal_id=pid))['changed_files'], [])
            passed = self.verify(pid, sys.executable, '-c', 'from entry import value; assert value == 2')
            self.assertEqual(passed.returncode, 0, passed.stderr)
            receipt = (await self.call(client, 'review_upgrade', proposal_id=pid))['last_local_test']
            self.assertEqual(receipt['outcome'], 'passed')
            self.assertEqual(self.verify(pid, sys.executable, '-c', 'raise SystemExit(7)').returncode, 7)
            self.assertEqual((await self.call(client, 'review_upgrade', proposal_id=pid))['last_local_test']['outcome'], 'failed')
            self.assertEqual(self.verify(pid, sys.executable, '-c', 'import time; time.sleep(10)', timeout=1).returncode, 124)
            self.assertEqual((await self.call(client, 'review_upgrade', proposal_id=pid))['last_local_test']['outcome'], 'timeout')
            source.write_text('independent = True\n')
            await self.error(client, 'apply_upgrade', proposal_id=pid, direction='rollback')
            self.assertEqual(source.read_text(), 'independent = True\n')
            self.write('entry.py', original.replace('value = 1', 'value = 2'))
            await self.call(client, 'apply_upgrade', proposal_id=pid, direction='rollback')
            self.assertEqual(source.read_bytes(), original.encode())
            self.assertIsNone((await self.call(client, 'review_upgrade', proposal_id=pid))['last_local_test'])
            self.edit.unlink()
            await self.error(client, 'apply_upgrade', proposal_id=pid)
        report = issue_grant(self.home / 'report.json', '--report', REPORTS / 'fixed/report.json')
        async with connect_grant(report) as client:
            self.assertEqual(len((await client.list_tools()).tools), 4)
            await self.error(client, 'assess_post_quantum')
        self.assertNotEqual(run([sys.executable, ROOT / 'access.py', '--report', REPORTS / 'fixed/report.json',
                                 '--grant', self.home / 'invalid', '--allow-upgrades']).returncode, 0)

    async def test_stale_anchors_conflicts_scope_and_recovery(self):
        original = self.write('source.py', 'value = 1\n')
        outside = self.home / 'outside.py'
        outside.write_text('untouched\n')
        (self.workspace / 'escape').symlink_to(self.home, target_is_directory=True)
        (self.workspace / 'link.py').symlink_to(outside)
        os.link(outside, self.workspace / 'multi.py')
        def recipe(path):
            return {'path': path, 'expected_sha256': None, 'old_text': '', 'new_text': 'value = 2\n'}
        async with connect_grant(self.edit) as client:
            for path in ('../outside.py', 'escape/add.py', 'link.py', 'multi.py', '.git/hook.py',
                         '/a.py', 'target/bad.py', 'plain.key'):
                with self.subTest(path=path):
                    await self.error(client, 'propose_upgrade', title='boundary', validation=['test'], edits=[recipe(path)])
            for edits in ([recipe('a.py'), recipe('A.py')], [recipe('cell.rs'), recipe('cell.rs/mod.rs')]):
                await self.error(client, 'propose_upgrade', title='collision', validation=['test'], edits=edits)
            e = {'path': 'source.py', 'expected_sha256': '0' * 64, 'old_text': 'value', 'new_text': 'x'}
            await self.error(client, 'propose_upgrade', title='stale', validation=['test'], edits=[e])
            pid = (await self.call(client, 'propose_upgrade', title='side by side', edits=[recipe('a.py'), recipe('b.py')],
                   validation=['test'], anchors=[{'path': 'source.py', 'sha256': digest(original.read_text())}]))['proposal_id']
            original.write_text('value = 9\n')
            await self.error(client, 'apply_upgrade', proposal_id=pid)
            self.assertFalse((self.workspace / 'a.py').exists())
            original.write_text('value = 1\n')
        with ExitStack() as stack:
            audit = AuditWorkspace(stack, Grant(self.edit))
            write = changes.write_side
            def fail_second(audit, item, desired):
                if item['path'] == 'b.py' and desired == 'after':
                    raise OSError('simulated write failure')
                return write(audit, item, desired)
            with patch.object(changes, 'write_side', side_effect=fail_second), self.assertRaises(OSError):
                changes.apply_change(audit, pid, 'apply')
            self.assertFalse((self.workspace / 'a.py').exists())
            self.write('a.py', 'value = 2\n')  # A known intermediate on-disk state after interruption.
            self.assertEqual(changes.review_change(audit, pid)['state'], 'partial')
            self.assertEqual(changes.apply_change(audit, pid, 'apply')['changed_files'], ['b.py'])
            changes.apply_change(audit, pid, 'rollback')
            self.assertFalse((self.workspace / 'a.py').exists())
            self.assertFalse((self.workspace / 'b.py').exists())
        self.assertEqual(outside.read_text(), 'untouched\n')

    @unittest.skipUnless(shutil.which('cargo'), 'Rust/Cargo required for real caller cutover')
    async def test_rust_port_parity_caller_and_rollback(self):
        original = 'def fee(n):\n    return max(0, n) // 10\n'
        entry = 'import sys\nfrom pricing import fee\nprint(fee(int(sys.argv[1])))\n'
        self.write('pricing.py', original)
        self.write('app.py', entry)
        contract = [-1, 0, 9, 10, 12345]
        def results():
            return [run([sys.executable, 'app.py', str(n)], cwd=self.workspace, check=True).stdout for n in contract]
        before = results()
        rust = 'pub fn fee(n: i64) -> i64 { n.max(0) / 10 }\n'
        tests = '#[test]\nfn prices_match() { for (n,v) in [(-1,0),(0,0),(9,0),(10,1),(12345,1234)] { assert_eq!(pricing_port::fee(n),v); } }\n'
        binary = 'fn main() { let n: i64 = std::env::args().nth(1).unwrap().parse().unwrap(); println!("{}", pricing_port::fee(n)); }\n'
        adapter = 'import subprocess, sys\nfrom pathlib import Path\nexe = Path(__file__).parent / "native/target/debug/pricing_port"\nsubprocess.run([exe, sys.argv[1]], check=True)\n'
        async with connect_grant(self.edit) as client:
            staged = await self.call(client, 'propose_rust_migration', source_path='pricing.py', expected_sha256=digest(original),
                crate_dir='native', crate_name='pricing_port', library_source=rust, binary_source=binary, parity_tests=tests,
                integration_edits=[{'path': 'app.py', 'expected_sha256': digest(entry), 'old_text': entry, 'new_text': adapter}])
            pid = staged['proposal_id']
            diff = await self.call(client, 'review_upgrade', proposal_id=pid)
            self.assertIn('native/tests/parity.rs', diff['diff'])
            self.assertFalse((self.workspace / 'native').exists())
            await self.call(client, 'apply_upgrade', proposal_id=pid)
            build = self.verify(pid, shutil.which('cargo'), 'test', '--offline', '--manifest-path', 'native/Cargo.toml')
            self.assertEqual(build.returncode, 0, build.stderr)
            self.assertIn('prices_match ... ok', build.stdout)
            self.assertEqual(before, results())
            self.assertEqual((await self.call(client, 'review_upgrade', proposal_id=pid))['last_local_test']['outcome'], 'passed')
            await self.call(client, 'apply_upgrade', proposal_id=pid, direction='rollback')
            self.assertFalse((self.workspace / 'native/src/lib.rs').exists())
            self.assertEqual(before, results())

    async def test_pq_assessment_coverage_context_and_ambiguity(self):
        self.write('app.py', 'import hashlib\n# x25519.X25519PrivateKey.generate()\na = "Key.generate()"\n')
        self.write('tests/test_sign.py', SIGNER)
        self.write('main.ts', 'export const service = true;\n')
        self.write('bad.py', '(\n')
        self.write('openssl-dynamic.cnf', '.include /elsewhere.cnf\n')
        async with connect_grant(self.edit) as client:
            data = await self.call(client, 'assess_post_quantum')
            self.assertEqual(data['status'], 'inconclusive')
            self.assertEqual([(r['algorithm'], r['context']) for r in data['observations']], [('Ed25519', 'test')])
            self.assertEqual(data['files_requiring_manual_review']['.ts'], 1)
            self.assertIn('bad.py', data['manual_review_paths'])
            self.assertIn('openssl-dynamic.cnf', data['manual_review_paths'])
            self.assertTrue(data['coverage_gaps'])
            self.write('service.py', SIGNER)
            self.write('openssl.cnf', OPENSSL_CONFIG.replace('X25519:P-256', 'X25519MLKEM768:X25519'))
            data = await self.call(client, 'assess_post_quantum', limit=1)
            self.assertEqual((data['status'], data['next_offset'], data['application_signals']['classical_fallback']),
                             ('migration_required', 1, 1))
            row = (await self.call(client, 'assess_post_quantum', offset=1, limit=1))['observations'][0]
            self.assertEqual((row['path'], row['line'], row['sha256']), ('service.py', 4, digest(SIGNER)))
            await self.error(client, 'propose_pq_migration', path='openssl-dynamic.cnf', expected_sha256=digest('.include /elsewhere.cnf\n'), recipe='openssl_tls_hybrid')
        with self.assertRaises(ValueError):
            migrate_signer(SIGNER + '\ndef shadow(Key):\n    return Key.generate()\n')
        with self.assertRaises(ValueError):
            migrate_signer(SIGNER + '\ndef serialize(k):\n    return k.public_bytes_raw()\n')
        with self.assertRaises(ValueError):
            migrate_tls(OPENSSL_CONFIG + 'MaxProtocol = TLSv1.2\n')
        with self.assertRaises(ValueError):
            migrate_go(GO_CONFIG.replace('[]tls.CurveID{tls.X25519}', 'getCurves()'))

    async def test_python_ml_dsa_roundtrip_on_real_provider(self):
        try:
            from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
            from cryptography.exceptions import UnsupportedAlgorithm
        except ImportError:
            self.skipTest('cryptography 47+ required for real ML-DSA verification')
        try:
            MLDSA65PrivateKey.generate()
        except UnsupportedAlgorithm:
            self.skipTest('ML-DSA unavailable in the installed provider')
        source = self.write('signer.py', SIGNER)
        check = ('from signer import new_key\nfrom cryptography.exceptions import InvalidSignature\n'
                 'from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey\n'
                 'k = new_key()\nassert isinstance(k, MLDSA65PrivateKey)\ns = k.sign(b"message")\n'
                 'k.public_key().verify(s, b"message")\ntry:\n k.public_key().verify(s, b"changed")\n'
                 'except InvalidSignature:\n pass\nelse:\n raise AssertionError("accepted changed data")\n')
        async with connect_grant(self.edit) as client:
            prior = await self.call(client, 'assess_post_quantum')
            self.assertEqual(prior['status'], 'migration_required')
            proposal = await self.call(client, 'propose_pq_migration', path='signer.py', expected_sha256=digest(SIGNER), recipe='python_ml_dsa65')
            pid = proposal['proposal_id']
            self.assertIn('MLDSA65PrivateKey', (await self.call(client, 'review_upgrade', proposal_id=pid))['diff'])
            await self.call(client, 'apply_upgrade', proposal_id=pid)
            verify = self.verify(pid, sys.executable, '-c', check)
            self.assertEqual(verify.returncode, 0, verify.stderr)
            after = await self.call(client, 'assess_post_quantum')
            self.assertEqual(after['status'], 'pq_evidence_needs_verification')
            self.assertEqual([r['algorithm'] for r in after['observations']], ['ML-DSA-65'])
            await self.call(client, 'apply_upgrade', proposal_id=pid, direction='rollback')
            self.assertEqual(source.read_text(), SIGNER)

    @unittest.skipUnless(shutil.which('openssl'), 'OpenSSL CLI required for a TLS handshake')
    async def test_openssl_real_negotiation_and_classical_peer_rejection(self):
        exe = shutil.which('openssl')
        capabilities = run([exe, 'list', '-tls-groups', '-tls1_3'])
        if 'X25519MLKEM768' not in capabilities.stdout:
            self.skipTest('OpenSSL with X25519MLKEM768 required')
        config = self.write('openssl.cnf', OPENSSL_CONFIG)
        key, cert = self.home / 'tls.key', self.home / 'tls.crt'
        ca = run([exe, 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
                  '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-days', '1',
                  '-keyout', key, '-out', cert])
        self.assertEqual(ca.returncode, 0, ca.stderr)
        def handshake(group):
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                address = '127.0.0.1:' + str(sock.getsockname()[1])
            proc = subprocess.Popen([exe, 's_server', '-quiet', '-accept', address, '-cert', str(cert), '-key',
                str(key), '-naccept', '1'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                env={**os.environ, 'OPENSSL_CONF': str(config)})
            try:
                deadline = time.monotonic() + 6
                while True:
                    result = run([exe, 's_client', '-connect', address, '-tls1_3', '-groups', group, '-brief',
                                  '-verify_return_error', '-verify_hostname', 'localhost', '-CAfile', cert], input='')
                    if 'refused' not in result.stderr.lower() or time.monotonic() >= deadline:
                        return result
                    time.sleep(.02)
            finally:
                proc.terminate()
                try:
                    proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
        async with connect_grant(self.edit) as client:
            self.assertEqual(handshake('X25519').returncode, 0)
            pid = (await self.call(client, 'propose_pq_migration', path='openssl.cnf', expected_sha256=digest(OPENSSL_CONFIG),
                                   recipe='openssl_tls_hybrid'))['proposal_id']
            await self.call(client, 'apply_upgrade', proposal_id=pid)
            self.assertIn('Groups = P-256\n', config.read_text())
            self.assertIn('X25519MLKEM768 # client contract', config.read_text())
            result = handshake('X25519MLKEM768')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('TLSv1.3', result.stderr + result.stdout)
            rejected = handshake('X25519')
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn('handshake failure', rejected.stderr.lower())
            after = await self.call(client, 'assess_post_quantum')
            self.assertEqual(after['observations'][0]['signal'], 'strict_hybrid_config')
            await self.call(client, 'apply_upgrade', proposal_id=pid, direction='rollback')
            self.assertEqual(handshake('X25519').returncode, 0)

    @unittest.skipUnless(shutil.which('go'), 'Go required for real TLS policy tests')
    async def test_go_tls_policy_with_real_peers(self):
        import re
        toolchain = run([shutil.which('go'), 'version']).stdout
        match = re.search(r'\bgo(\d+)\.(\d+)', toolchain)
        if not match or tuple(map(int, match.groups())) < (1, 24):
            self.skipTest('Go 1.24 or later required')
        self.write('go.mod', 'module example.invalid/localpolicy\n\ngo 1.24\n')
        self.write('policy.go', GO_CONFIG)
        self.write('policy_test.go', '''package policy
import (
    "crypto/tls"
    "crypto/x509"
    "net/http/httptest"
    "testing"
)
func TestPeers(t *testing.T) {
    srv := httptest.NewUnstartedServer(nil)
    srv.TLS = Config()
    srv.StartTLS()
    defer srv.Close()
    roots := x509.NewCertPool()
    roots.AddCert(srv.Certificate())
    for _, tc := range []struct{ group tls.CurveID; ok bool }{{tls.X25519MLKEM768, true}, {tls.X25519, false}} {
        conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{RootCAs:roots, MinVersion:tls.VersionTLS13, CurvePreferences:[]tls.CurveID{tc.group}})
        if (err == nil) != tc.ok { t.Fatalf("group %v: %v", tc.group, err) }
        if err == nil { if conn.ConnectionState().Version != tls.VersionTLS13 {t.Fatal("version")}; conn.Close() }
    }
}
''')
        async with connect_grant(self.edit) as client:
            before = await self.call(client, 'assess_post_quantum')
            self.assertEqual(before['status'], 'migration_required')
            pid = (await self.call(client, 'propose_pq_migration', path='policy.go', expected_sha256=digest(GO_CONFIG),
                                   recipe='go_tls_hybrid'))['proposal_id']
            self.assertIn('tls.X25519MLKEM768', (await self.call(client, 'review_upgrade', proposal_id=pid))['diff'])
            await self.call(client, 'apply_upgrade', proposal_id=pid)
            tested = self.verify(pid, shutil.which('go'), 'test', '-count=1', './...', timeout=80)
            self.assertEqual(tested.returncode, 0, tested.stderr + tested.stdout)
            after = await self.call(client, 'assess_post_quantum')
            self.assertEqual(after['application_signals'], {'strict_hybrid_config': 1})
            await self.call(client, 'apply_upgrade', proposal_id=pid, direction='rollback')
            self.assertEqual((self.workspace / 'policy.go').read_text(), GO_CONFIG)

    async def test_registered_test_runner_can_verify_and_has_no_command_argument(self):
        original = 'value = 1\n'
        self.write('entry.py', original)
        grant = issue_grant(self.home / 'suite.json', '--workspace', self.workspace, '--output', self.home / 'out',
                            '--allow-upgrades', '--test-timeout', '10', '--verify-with', sys.executable,
                            '-c', 'from entry import value; assert value == 2')
        async with connect_grant(grant) as client:
            tools = {t.name: t for t in (await client.list_tools()).tools}
            self.assertEqual(len(tools), 23)
            self.assertEqual(set(tools['verify_upgrade'].inputSchema['properties']), {'proposal_id'})
            self.assertTrue((await self.call(client, 'plan_upgrade'))['can_verify'])
            pid = (await self.call(client, 'propose_upgrade', title='Update public value', edits=[{
                'path': 'entry.py', 'expected_sha256': digest(original), 'old_text': '1', 'new_text': '2'}],
                validation=['public value matches the registered check']))['proposal_id']
            await self.error(client, 'verify_upgrade', proposal_id=pid)
            await self.call(client, 'apply_upgrade', proposal_id=pid)
            receipt = await self.call(client, 'verify_upgrade', proposal_id=pid)
            self.assertEqual((receipt['outcome'], receipt['exit_code']), ('passed', 0))
            self.assertEqual((await self.call(client, 'review_upgrade', proposal_id=pid))['last_local_test'], receipt)
            doc = json.loads(grant.read_text())
            doc['expires_at'] = '2000-01-01T00:00:00+00:00'
            grant.write_text(json.dumps(doc))
            await self.error(client, 'verify_upgrade', proposal_id=pid)
        async with connect_grant(self.edit) as client:
            self.assertNotIn('verify_upgrade', [t.name for t in (await client.list_tools()).tools])
        invalid = run([sys.executable, ROOT / 'access.py', '--grant', self.home / 'bad-test', '--workspace',
                       self.workspace, '--output', self.home / 'out', '--verify-with', sys.executable])
        self.assertNotEqual(invalid.returncode, 0)

    async def test_rust_and_go_cryptographic_roles_and_test_context(self):
        self.write('src/lib.rs', '''use ml_kem::{MlKem768, Kem};
fn key() { let _ = MlKem768::generate_keypair(); }
fn signature() { let _ = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::generate(); }
#[cfg(test)] mod regressions {
    fn old_path() { let _ = ed25519_dalek::SigningKey::generate(&mut rng); }
}
''')
        self.write('keys.go', '''package keys
import kem "crypto/mlkem"
func Key() (*kem.DecapsulationKey768, error) { return kem.GenerateKey768() }
''')
        self.write('comment.js', '// import crypto from "node:crypto"; crypto.generateKeyPairSync("rsa");\n')
        async with connect_grant(self.preview) as client:
            data = await self.call(client, 'assess_post_quantum')
            self.assertEqual(data['status'], 'pq_evidence_needs_verification')
            self.assertEqual(data['application_signals'], {'pq_primitive': 3})
            sigs = {(r['algorithm'], r['role'], r['context']) for r in data['observations']}
            self.assertEqual(sigs, {('ML-KEM-768', 'key establishment', 'application'),
                                    ('ML-DSA-65', 'signature', 'application'), ('Ed25519', 'signature', 'test')})
            self.assertEqual(data['files_analyzed'], {'javascript': 1, 'go': 1, 'rust': 1})

    @unittest.skipUnless(shutil.which('node'), 'Node required for native signature verification')
    async def test_node_signing_interoperability_and_shadowed_imports(self):
        node = shutil.which('node')
        supported = run([node, '-e', 'require("node:crypto").generateKeyPairSync("ml-dsa-65")'])
        if supported.returncode:
            self.skipTest('Node native ML-DSA provider required')
        source = "import { generateKeyPairSync as keypair } from 'node:crypto';\nexport const issue = () => keypair('ed25519');\n"
        self.write('signer.mjs', source)
        shadow = ("import * as crypto from 'node:crypto';\nexport function issue(crypto) { return crypto.generateKeyPairSync('ed25519'); }\n")
        self.write('shadow.mjs', shadow)
        program = ("import { issue } from './signer.mjs'; import { sign, verify } from 'node:crypto';"
                   "import assert from 'node:assert/strict'; const { privateKey, publicKey } = issue();"
                   "assert.equal(publicKey.asymmetricKeyType, 'ml-dsa-65'); const m=Buffer.from('payload');"
                   "const sig=sign(null,m,privateKey); assert(verify(null,m,publicKey,sig));"
                   "assert.equal(verify(null,Buffer.from('changed'),publicKey,sig),false);")
        async with connect_grant(self.edit) as client:
            base = await self.call(client, 'assess_post_quantum')
            self.assertEqual(base['application_signals'], {'classical': 1})
            self.assertTrue(any('shadowed' in s for s in base['coverage_gaps']))
            await self.error(client, 'propose_pq_migration', path='shadow.mjs', expected_sha256=digest(shadow), recipe='node_ml_dsa65')
            pid = (await self.call(client, 'propose_pq_migration', path='signer.mjs', expected_sha256=digest(source), recipe='node_ml_dsa65'))['proposal_id']
            await self.call(client, 'apply_upgrade', proposal_id=pid)
            tested = self.verify(pid, node, '--input-type=module', '-e', program)
            self.assertEqual(tested.returncode, 0, tested.stderr)
            self.assertEqual((await self.call(client, 'assess_post_quantum'))['status'], 'pq_evidence_needs_verification')
            await self.call(client, 'apply_upgrade', proposal_id=pid, direction='rollback')
            self.assertEqual((self.workspace / 'signer.mjs').read_text(), source)

    async def test_two_sessions_apply_once_and_single_name_publication(self):
        async with connect_grant(self.edit) as a, connect_grant(self.edit) as b:
            pid = (await self.call(a, 'propose_upgrade', title='Create two application files', validation=['Run suite.'],
                edits=[{'path': name, 'expected_sha256': None, 'old_text': '', 'new_text': 'answer = 42'}
                       for name in ('one.py', 'two.py')]))['proposal_id']
            review = await self.call(b, 'review_upgrade', proposal_id=pid)
            self.assertIn('\\ No newline at end of file', review['diff'])
            calls = await asyncio.gather(self.call(a, 'apply_upgrade', proposal_id=pid), self.call(b, 'apply_upgrade', proposal_id=pid))
            self.assertEqual(sorted(len(c['changed_files']) for c in calls), [0, 2])
            for name in ('one.py', 'two.py'):
                self.assertEqual((self.workspace / name).stat().st_nlink, 1)
            self.write('pending.py', 'independent = 1')
            root = os.open(self.workspace, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(FileExistsError):
                    changes.publish_new(root, 'pending.py', 'one.py')
            finally:
                os.close(root)
            self.assertEqual((self.workspace / 'one.py').read_text(), 'answer = 42')
            self.assertEqual((await self.call(a, 'apply_upgrade', proposal_id=pid, direction='rollback'))['state'], 'proposed')

    async def test_rust_preview_validates_implementation_and_executable_test_syntax(self):
        original = 'def number():\n    return 3\n'
        self.write('app.py', original)
        args = {'source_path': 'app.py', 'expected_sha256': digest(original), 'crate_dir': 'native',
                'crate_name': 'port', 'library_source': 'pub fn number() -> i32 { 3 }\n'}
        async with connect_grant(self.preview) as client:
            for tests in ('// #[test]\n', '#[test]\n#[ignore]\nfn example() { assert!(false); }\n',
                          '#[test]\nfn example() {}\n', '#[test]\nfn example( {{ }'):
                await self.error(client, 'propose_rust_migration', **args, parity_tests=tests)
            good = '#[test]\nfn number() { assert_eq!(port::number(), 3); }\n'
            await self.error(client, 'propose_rust_migration', **args, parity_tests=good, binary_source='fn other() {}')
            pid = (await self.call(client, 'propose_rust_migration', **args, parity_tests=good))['proposal_id']
            self.assertIsNone((await self.call(client, 'review_upgrade', proposal_id=pid))['last_local_test'])
            self.assertFalse((self.workspace / 'native').exists())

    async def test_retire_original_and_initialize_empty_module_reversibly(self):
        legacy = self.write('legacy.py', 'value = 3\n')
        legacy.chmod(0o740)
        self.write('module.py', '')
        async with connect_grant(self.edit) as client:
            deletion = {'path': 'legacy.py', 'expected_sha256': digest(legacy.read_text()),
                        'old_text': '', 'new_text': '', 'delete_file': True}
            initialize = {'path': 'module.py', 'expected_sha256': digest(''), 'old_text': '', 'new_text': 'value = 4\n'}
            pid = (await self.call(client, 'propose_upgrade', title='Retire migrated module',
                                   edits=[deletion, initialize], validation=['Check the new entry point.']))['proposal_id']
            review = await self.call(client, 'review_upgrade', proposal_id=pid)
            self.assertIn('+++ /dev/null', review['diff'])
            self.assertIsNone(review['revisions']['legacy.py']['after'])
            await self.call(client, 'apply_upgrade', proposal_id=pid)
            self.assertFalse(legacy.exists())
            self.assertEqual((self.workspace / 'module.py').read_text(), 'value = 4\n')
            await self.call(client, 'apply_upgrade', proposal_id=pid, direction='rollback')
            self.assertEqual((self.workspace / 'module.py').read_text(), '')
            self.assertEqual(legacy.read_text(), 'value = 3\n')
            self.assertEqual(legacy.stat().st_mode & 0o777, 0o740)
