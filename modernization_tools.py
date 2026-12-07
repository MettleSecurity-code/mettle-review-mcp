"""MCP tools for evidence-based upgrades, Rust migration and post-quantum review."""
from collections import Counter
import json
from pathlib import Path
import re
import shlex

from mcp.types import ToolAnnotations
from typing_extensions import Literal, TypedDict

import post_quantum
from syntax_tree import content, field, label, syntax, walk
from upgrade_changes import Anchor, Edit, apply_change, candidates, current, review_change, stage, text_sha, validate_path
from verify_upgrade import verify

Goal = Literal['upgrade', 'rust', 'post_quantum']
Recipe = Literal['openssl_tls_hybrid', 'go_tls_hybrid', 'python_ml_dsa65', 'node_ml_dsa65']

PHASES = {
    'upgrade': ['Trace affected callers, dependencies and tests with Code Auditor.',
                'Record the current contract, regression case, compatibility constraints and rollback.',
                'Stage version-bound edits and regression tests, then review every diff page.',
                'Apply the reviewed proposal, execute the original and regression suites, and inspect the receipt.'],
    'rust': ['Trace the source entry point, callers, data formats, performance constraints and error contract.',
             'Capture reference outputs for normal, boundary and invalid input on the original implementation.',
             'Stage a Rust implementation, parity tests and any adapter or caller edits.',
             'Review, apply, build and run parity and integration tests. Check which callers now reach Rust.',
             'Keep the old implementation available through cutover and exercise rollback.'],
    'post_quantum': ['Inventory cryptographic roles and static evidence with assess_post_quantum.',
                     'Trace live use and review peers, providers, certificate signatures and key serialization.',
                     'Stage a supported migration recipe or a tailored provider-backed change with interoperability tests.',
                     'Review, apply and test interoperability, downgrade behavior or signature rejection for the affected role.',
                     'Repeat the inventory and record deployed coverage, legacy verification and key rotation work.'],
}


class Proposal(TypedDict):
    proposal_id: str
    goal: str
    files: list[str]
    validation: list[str]


class UpgradePlan(TypedDict):
    project: str
    goal: str
    can_apply: bool
    can_verify: bool
    phases: list[str]
    paths: list[str]
    total: int
    next_offset: int | None
    file_types: dict[str, int]
    test_paths: int
    target: Anchor | None
    coverage_gaps: list[str]


class FilePage(TypedDict):
    path: str
    sha256: str
    first_line: int
    text: str
    next_offset: int | None


class Observation(TypedDict):
    path: str
    line: int
    sha256: str
    role: str
    algorithm: str
    signal: str
    context: str


class Assessment(TypedDict):
    project: str
    scope: str
    status: str
    application_signals: dict[str, int]
    total: int
    observations: list[Observation]
    next_offset: int | None
    files_analyzed: dict[str, int]
    files_requiring_manual_review: dict[str, int]
    manual_review_paths: dict[str, list[str]]
    manual_total: int
    next_manual_offset: int | None
    coverage_gaps: list[str]
    deployment_checks: list[str]


class TestReceipt(TypedDict):
    proposal_id: str
    program: str
    outcome: str
    exit_code: int
    finished_at: str


class ProposalReview(TypedDict):
    proposal_id: str
    title: str
    goal: str
    state: str
    files: dict[str, str]
    revisions: dict[str, dict[str, str | None]]
    anchors: list[Anchor]
    validation: list[str]
    diff: str
    next_offset: int | None
    last_local_test: TestReceipt | None


class ApplyResult(TypedDict):
    proposal_id: str
    state: str
    changed_files: list[str]


def plan(audit, goal, target, offset, limit):
    audit.grant.check()
    if offset < 0 or not 1 <= limit <= 100:
        raise ValueError('Use a nonnegative offset and a limit of 1–100')
    files, gaps = candidates(audit)
    paths = sorted(files)
    anchor = None
    if target is not None:
        if target not in files:
            raise ValueError('Select a path from the upgrade inventory')
        source, _ = current(audit.root, target)
        if source is None:
            raise ValueError('Selected target has changed')
        anchor = {'path': target, 'sha256': text_sha(source)}
    audit.grant.check()
    return {'project': audit.project, 'goal': goal, 'can_apply': audit.grant.data.get('allow_upgrades') is True,
            'can_verify': bool(audit.grant.data.get('verifier')),
            'phases': PHASES[goal], 'paths': paths[offset:offset + limit], 'total': len(paths),
            'next_offset': offset + limit if offset + limit < len(paths) else None,
            'file_types': dict(Counter(files.values())), 'test_paths': sum(post_quantum.context(p) == 'test' for p in paths),
            'target': anchor, 'coverage_gaps': gaps}


def has_parity_test(tree):
    for node in walk(tree):
        if node.type != 'function_item' or not content(field(node, 'body')):
            continue
        attrs = []
        prev = node.prev_named_sibling
        while prev and prev.type in ('attribute_item', 'line_comment', 'block_comment'):
            if prev.type == 'attribute_item':
                attrs.append(re.sub(r'\s+', '', label(prev)))
            prev = prev.prev_named_sibling
        if '#[test]' in attrs and not any(a.startswith('#[ignore') for a in attrs):
            return True
    return False


def rust(audit, source_path, expected_sha256, crate_dir, crate_name, library_source, parity_tests,
         integration_edits, binary_source, dependencies, extra_anchors):
    audit.grant.check()
    validate_path(source_path)
    files, _ = candidates(audit)
    if files.get(source_path) != 'source':
        raise ValueError('Select an original source file from the upgrade inventory')
    if not re.fullmatch('[a-z][a-z0-9_]{0,62}', crate_name):
        raise ValueError('Use a lowercase Rust crate identifier')
    validate_path(f'{crate_dir}/Cargo.toml')
    if not content(syntax('Rust', library_source)) or not has_parity_test(syntax('Rust', parity_tests)):
        raise ValueError('Provide the ported Rust library and at least one explicit parity test')
    if binary_source is not None and not any(n.type == 'function_item' and label(field(n, 'name')) == 'main'
                                              for n in content(syntax('Rust', binary_source))):
        raise ValueError('Provide the complete Rust entry point when requesting a binary')
    manifest = f'[package]\nname = "{crate_name}"\nversion = "0.1.0"\nedition = "2021"\npublish = false\n'
    if dependencies:
        if len(dependencies) > 48:
            raise ValueError('Too many Cargo dependencies in a single proposal')
        manifest += '\n[dependencies]\n'
        for name, version in sorted(dependencies.items()):
            if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}', name) or not re.fullmatch(r'[0-9a-zA-Z.*<>=~^,+ -]{1,100}', version):
                raise ValueError('Provide Cargo registry names and bounded version requirements')
            manifest += f'{json.dumps(name)} = {json.dumps(version)}\n'
    outputs = {'Cargo.toml': manifest, 'src/lib.rs': library_source, 'tests/parity.rs': parity_tests}
    if binary_source is not None:
        outputs['src/main.rs'] = binary_source
    edits = [{'path': f'{crate_dir}/{path}', 'expected_sha256': None, 'old_text': '', 'new_text': code}
             for path, code in outputs.items()]
    checks = [f'Run cargo test --manifest-path {shlex.quote(crate_dir + "/Cargo.toml")} against the recorded reference cases.',
              'Compare original and Rust outputs, error behavior and serialization on the same fixtures.',
              'Exercise the actual caller or adapter and the rollback path. Record any callers still using the original.']
    return stage(audit, 'rust', f'Port {source_path} to the {crate_name} Rust crate',
                 edits + (integration_edits or []), checks, [{'path': source_path, 'sha256': expected_sha256}, *(extra_anchors or [])])


def register(server, audit):
    read = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
    save = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False)

    @server.tool(annotations=read, structured_output=True)
    def plan_upgrade(goal: Goal = 'upgrade', target: str | None = None, offset: int = 0, limit: int = 50) -> UpgradePlan:
        """Plan an upgrade, Rust port or post-quantum review. List eligible paths, tests and an optional revision anchor."""
        return plan(audit, goal, target, offset, limit)

    @server.tool(annotations=read, structured_output=True)
    def read_upgrade_file(path: str, offset: int = 0, expected_sha256: str | None = None) -> FilePage:
        """Read a redacted source, manifest or OpenSSL configuration page from the upgrade inventory."""
        audit.grant.check()
        if path not in candidates(audit)[0]:
            raise ValueError('Select a path from plan_upgrade')
        return audit.source_page(path, offset, expected_sha256)

    @server.tool(annotations=save, structured_output=True)
    def propose_upgrade(title: str, edits: list[Edit], validation: list[str], goal: Goal = 'upgrade',
                        anchors: list[Anchor] | None = None) -> Proposal:
        """Stage exact replacements, file creation or explicit deletion. Bind each existing file to its original SHA-256."""
        return stage(audit, goal, title, edits, validation, anchors or ())

    @server.tool(annotations=save, structured_output=True)
    def propose_rust_migration(source_path: str, expected_sha256: str, crate_dir: str, crate_name: str,
                               library_source: str, parity_tests: str, integration_edits: list[Edit] | None = None,
                               binary_source: str | None = None, dependencies: dict[str, str] | None = None,
                               extra_anchors: list[Anchor] | None = None) -> Proposal:
        """Stage an agent-authored Cargo port and parity tests, optionally its binary, dependencies and caller edits."""
        return rust(audit, source_path, expected_sha256, crate_dir, crate_name, library_source, parity_tests,
                    integration_edits, binary_source, dependencies, extra_anchors)

    @server.tool(annotations=read, structured_output=True)
    def assess_post_quantum(offset: int = 0, limit: int = 50, manual_offset: int = 0) -> Assessment:
        """Inventory classical/PQ operations and TLS configuration by role. Report source, context and deployment gaps."""
        return post_quantum.assess(audit, offset, limit, manual_offset)

    @server.tool(annotations=save, structured_output=True)
    def propose_pq_migration(path: str, expected_sha256: str, recipe: Recipe) -> Proposal:
        """Stage a provider-backed ML-DSA signing or strict hybrid TLS migration for one supported source file."""
        return post_quantum.propose(audit, path, expected_sha256, recipe)

    @server.tool(annotations=read, structured_output=True)
    def review_upgrade(proposal_id: str, offset: int = 0) -> ProposalReview:
        """Review a redacted diff, revisions, validation criteria, workspace state and the last local test receipt."""
        return review_change(audit, proposal_id, offset)

    if audit.grant.data.get('allow_upgrades') is True:
        @server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True,
                                               openWorldHint=False), structured_output=True)
        def apply_upgrade(proposal_id: str, direction: Literal['apply', 'rollback'] = 'apply') -> ApplyResult:
            """Apply or undo a staged change in the granted workspace while checking revisions and conflicts."""
            return apply_change(audit, proposal_id, direction)

        verifier = audit.grant.data.get('verifier')
        if verifier:
            @server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True),
                         structured_output=True)
            def verify_upgrade(proposal_id: str) -> TestReceipt:
                """Run exactly the local test suite fixed by this grant and return its receipt for the applied proposal."""
                return verify(audit, proposal_id, verifier['argv'], verifier['timeout'], quiet=True)

    def make_prompt(agent_name):
        def prompt() -> str:
            audit.grant.check()
            source = Path(__file__).with_name('agents') / (agent_name.replace('_', '-') + '.md')
            return source.read_text(encoding='utf-8').split('\n---\n', 1)[1].strip()
        return prompt

    prompts = {'upgrade_reviewer': 'Review, apply and verify a code or dependency upgrade.',
               'rust_migrator': 'Port a component to Rust and test its callers against the original.',
               'post_quantum_auditor': 'Assess cryptographic roles and verify a supported migration.'}
    for name, description in prompts.items():
        server.prompt(name=name, description=description)(make_prompt(name))
