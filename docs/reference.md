# Server reference

## Launch options

| Argument | Behavior |
| --- | --- |
| `--grant PATH` | Required. Select an active operator grant. |
| `--report PATH`, `--baseline PATH` | Optional assertions that must match the paths in the grant. Set the paths when issuing the grant. |
| `--run-audit` | Run the local audit once and print its result. Requires an audit grant. |
| `--severity LEVEL` | Minimum blocking severity. In descending order the levels are `critical`, `high`, `medium`, `low`, `info`. Default `high`. |
| `--confidence LEVEL` | Minimum blocking confidence. Levels are `confirmed`, `probable`, `unconfirmed`. Default `probable`. |
| `--require-complete` | Default. Fail the decision for incomplete coverage or outstanding coverage issues. |
| `--allow-incomplete` | Evaluate the findings without blocking on coverage. Coverage gaps are still returned. |

An open finding blocks when it meets both thresholds. The server returns the effective policy with each decision. A mismatch between baseline and current scope or environment also blocks the review. A check-profile change is reported separately.

## Calls

The four review tools advertise read-only annotations and an output schema. Successful calls provide structured content. Clients can also read the JSON in the text result.

| Tool | Arguments | Fields to use |
| --- | --- | --- |
| `list_findings` | `offset` defaults to 0. `limit` defaults to 50, range 1–100. | `total` and `findings`. Each row includes `id`, `fingerprint`, `title`, `severity`, `confidence` and `status`. |
| `finding_evidence` | Required `finding_id`. Zero-based `index` and character `offset` default to 0. | `evidence_count`, `text`, `sha256` and `next_offset`. Pages contain up to 8,192 redacted characters. For a finding without captures, the count is zero and the text, digest and next offset are null. |
| `review_status` | None | `policy`, `passed`, `blocking_findings`, `coverage`, `coverage_issues` and `reasons`. |
| `compare_audits` | None | `baseline_available` and `comparison`. With no baseline these are `false` and `null`. |

`mettle://review/summary` is an `application/json` resource with the status fields and `comparison`. Comparisons return `scope_matches`, `check_profile_changes`, `new`, `still_present`, `changed` and `not_observed`. Findings are matched by fingerprint, with a fallback for unambiguous older manual findings. Check the recorded scope and coverage when interpreting a disappearance.

## Workspace tools

A standard workspace grant exposes 21 tools. Adding `--allow-upgrades` exposes `apply_upgrade` as the 22nd tool. Registering a test command with `--verify-with` also exposes `verify_upgrade`, for a total of 23. The six workspace prompts are `code_auditor`, `security_auditor`, `review_auditor`, `upgrade_reviewer`, `rust_migrator` and `post_quantum_auditor`. A report grant exposes four review tools and the `review_auditor` prompt.

| Tool | Arguments and result |
| --- | --- |
| `audit_plan`, `audit_inventory` | No arguments. Return the fixed local check plan or counts and discovery gaps. |
| `run_audit`, `list_audit_checks` | No arguments. Publish a new report bundle or inspect completed checks from the latest one. |
| `list_source_files` | Zero-based `offset` and `limit` (1–100). Returns sorted relative paths, total, next offset and discovery gaps. |
| `read_source_file` | Supply a listed `path`. Continue with `next_offset` as `offset` and the previous `sha256` as `expected_sha256`. Each page contains up to 8,192 characters with a one-based `first_line`. The digest covers the original file bytes. |
| `dependency_inventory` | Zero-based `offset` and `limit` (1–100). Returns unique package/version pairs per npm v2/v3 lockfile, the number of manifests read, and coverage gaps. Versions come from the lockfile. Advisory lookup and installed-state verification are outside this tool's scope. |
| `prepare_code_graph` | No arguments. Starts or polls installation and indexing. Returns `preparing` or `ready`, the version, copied and indexed counts, and coverage gaps. The private session snapshot has a 16 MiB total source budget. |
| `query_code_graph` | Required `relation` (`search`, `callers`, `callees`) and `symbol`. Optional exact `file` for callers/callees and `limit` (1–50). Returns definitions, matched symbols with declaration locations and file digests, ambiguity and limit flags. Caller matches include up to 50 recorded call-site lines in `call_lines`. |
| `read_code_graph_source` | Supply `path`, optional character `offset` and optional `expected_sha256`. Checks the live file against the digest captured during preparation before returning a redacted page with line references. |

| Upgrade tool | Arguments and result |
| --- | --- |
| `plan_upgrade` | A goal, optional target and pagination. Returns eligible paths, a target digest, workflow phases and grant capabilities. |
| `read_upgrade_file` | Read a redacted page from an eligible source file, manifest or OpenSSL config. Supply the digest on continuation pages. |
| `propose_upgrade` | Stage a title, exact edits, creations or explicit deletions, verification criteria and optional revision anchors. Returns a proposal ID stored in private output. |
| `propose_rust_migration` | Stage a new Cargo crate, agent-authored Rust and parity tests. Optionally include binary source, dependencies, caller edits and further input anchors. |
| `assess_post_quantum` | Page through cryptographic observations by file, revision, algorithm, role and context. Returns an aggregate static assessment and coverage gaps. |
| `propose_pq_migration` | Stage a supported provider-specific change for one path at its observed digest. |
| `review_upgrade` | Inspect a proposal's state, redacted diff, validation criteria, anchors and most recent local test receipt. |
| `apply_upgrade` | With an edit grant, apply a proposal or roll it back by ID, with conflict checks. |
| `verify_upgrade` | With an edit grant and registered test suite, run the fixed command on an applied revision and record a receipt. |

[Upgrade, Rust and post-quantum workflow guide](modernization.md)

The source inventory includes common application and test extensions for Python, JavaScript, TypeScript, Go, Rust, JVM languages, C-family languages, Ruby, PHP, Swift, Solidity and shell. Discovery skips hidden entries and dependency directories and caps candidates at 500, traversal at 12,000 entries and depth at 16. Source reads accept regular UTF-8 files up to 256 KiB and reject symlinks, hardlinks and binary data. The server masks recognized credential patterns and normalizes newlines while preserving line references. Masking can obscure an expression and does not recognize every possible secret. Choose the workspace with your model provider's access in mind.

Mettle caches source paths and the npm inventory on first use. Applying or rolling back a proposal clears both caches in that session. Reconnect to pick up files or dependency changes made outside Mettle, or to rebuild a CodeGraph snapshot after editing indexed source. `plan_upgrade` and `assess_post_quantum` scan the current workspace each time. Source page reads also use the current file bytes. If a file changes between pages, restart at offset zero.

## Report and evidence layout

```text
proposed/
  report.json
  evidence/
    MS-001-01.txt
    MS-002-01.txt
    C-88ce0056580d-01.txt
```

The [proposed report](../examples/reports/proposed/report.json) is a complete working example. Its top-level fields include `product` (`mettlesecurity`), `schema_version` (`1.0`), `scope` and `findings`. The `checks` array records the work performed. `coverage` records check counts, outstanding references and issues. Older schema 1.0 exports without structured coverage can be read and return incomplete coverage under the default policy.

Each evidence reference names a capture owned by its finding or check and includes a lowercase SHA-256 digest of the original bytes. The reader limits reports to 16 MiB and individual captures to 2 MiB. Evidence must be a nonempty regular file. Evidence text is decoded as UTF-8 and common credential patterns are redacted before display. The digest still describes the original bytes.

The server checks the selected capture for `finding_evidence` and all referenced current captures for a decision, comparison or summary. It reads baseline metadata for comparisons. A matching digest shows that the bytes match the selected report. Trust in the report's producer is a separate requirement.
