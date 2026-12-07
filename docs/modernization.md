# Upgrade review, Rust migration and post-quantum assessment

Register the MCP server as `mettle-review` with a workspace grant. From the Mettle checkout, Claude Code loads the agent definitions with `claude --plugin-dir "$PWD"`. Other MCP clients can select the corresponding workspace prompt. [Client setup](installation.md)

| Agent | MCP prompt | Output |
| --- | --- | --- |
| Upgrade Reviewer | `upgrade_reviewer` | A revision-bound proposal for the code, callers, dependencies and regression tests affected by an upgrade |
| Rust Migrator | `rust_migrator` | A Cargo library with parity tests, an optional binary and caller integration, plus a reversible cutover |
| Post-Quantum Auditor | `post_quantum_auditor` | A cryptographic inventory by role, supported migration recipes, reviewed changes and follow-up verification |

## Try a preview with the bundled client

The sample Python client has two HTTP calls, one in `read_status` and one in `send_status`. From the Mettle checkout, issue a grant for that directory. [Sample source](../examples/source/proposed/client.py)

```sh
install -d -m 700 "$HOME/.mettle"
.venv/bin/python access.py --grant "$HOME/.mettle/upgrade-preview.json" \
  --workspace "$PWD/examples/source/proposed" --output "$HOME/.mettle/reports"
```

Connect your MCP client using that grant and send this request with the `upgrade_reviewer` prompt.

> Trace both HTTP calls in client.py. Stage a five-second timeout on each call. Show me the diff and the proposal ID.

`review_upgrade` should show the proposal in state `proposed`, with `timeout=5` on both calls in the diff. The sample file still contains its original code. To apply the same proposal later, issue an edit grant for the same workspace, output directory and project label.

## Choose a workspace and test suite

From the Mettle checkout, point the grant at the application you own. Keep the grant and its private output outside the application directory. An ordinary workspace grant enables planning, source reads and saved proposals. Add `--allow-upgrades` for application edits and rollback. Add `--verify-with` last to let the agent run the exact test program and arguments you select. The command runs in the granted application root.

```sh
mkdir -p "$HOME/.mettle"
.venv/bin/python access.py --grant "$HOME/.mettle/modernize.json" \
  --workspace /absolute/path/to/application --output "$HOME/.mettle/reports" \
  --allow-upgrades --test-timeout 120 --verify-with python3 -m unittest discover -s tests
```

Use the application's actual test interpreter or test executable. For a Rust application this could be `--verify-with cargo test --locked --workspace`. The runner executes as the operator and can read, write or access the network as that account. Select a trusted workspace and suite. The MCP tool accepts only a proposal ID. It returns a receipt, and the configured program's stdout and stderr stay off the MCP transport.

Connect the client to `/absolute/path/to/mettle-review-mcp/.venv/bin/python /absolute/path/to/mettle-review-mcp/mcp_server.py --grant /absolute/path/to/modernize.json`. In preview mode keep the proposal ID. A later edit grant can use it when it selects the same workspace, project label and output. Report-only grants expose the existing four review tools.

## From a finding to a verified change

1. Ask Code Auditor to trace the relevant callers in CodeGraph. Give Upgrade Reviewer the finding, implementation and test locations, digest and expected behavior. `plan_upgrade` lists eligible source files, manifests and OpenSSL configurations. Page through `next_offset` and use `read_upgrade_file` to read their redacted contents.
2. Use `propose_upgrade` for agent-authored edits. For existing files supply `path`, the original `expected_sha256`, one unique `old_text` span and its `new_text`. Multiple nonoverlapping replacements may reference the same initial hash. For a new file use a null hash and empty old text. To initialize an existing empty file, use the digest of its empty contents. To remove a retired source file after cutover, use its current digest, two empty text fields and set `delete_file` to true. Rollback restores its contents and mode. Optional `anchors` bind unchanged contracts or fixtures by path and SHA-256. State concrete validation criteria.
3. Page through the redacted diff with `review_upgrade`. Use `apply_upgrade` with the proposal ID and direction `apply`. Mettle checks workspace identity, original bytes, file modes and anchors. A repeat application is safe. Independent edits yield a conflict. Read the changed file and stage a new proposal.
4. Call `verify_upgrade` with the same ID when the grant includes a test program. Read `outcome`, `exit_code`, `program` and `finished_at`. A receipt describes that invocation on the reviewed files. It does not measure deployment coverage. You can also run a test directly from the operator terminal and attach its result.

```sh
.venv/bin/python verify_upgrade.py --grant "$HOME/.mettle/modernize.json" \
  --proposal "$PROPOSAL_ID" --timeout 120 -- cargo test --offline --manifest-path native/Cargo.toml
```

5. Recheck `review_upgrade` for the receipt and final state. To restore the original tracked contents, call `apply_upgrade` with direction `rollback`. A conflicting independent edit must be reconciled first. Mettle removes the files it created and retains empty directories or build artifacts left by the toolchain. An applied change or rollback clears the previous receipt. Reconnect before using CodeGraph to index the changed source.

Proposals store the original and proposed bytes in the operator's private output directory. Treat those files as source backups. Each proposal supports up to 48 edits, 256 KiB per file and 2 MiB of combined original/proposed content. Mettle serializes its writers across sessions and replaces each file atomically. File creation uses the local filesystem’s atomic no-replace rename. A multi-file change can be observed between replacements by other programs. After interruption, review the state and retry the intended direction. Each selected file must still match a reviewed revision.

## Migrate a component to Rust

One way to ask Rust Migrator to port a component is

> Port our pricing calculation to Rust. Trace the checkout caller, preserve its public return values and error behavior, and compare the original and Rust implementations on the same fixtures. Switch the caller after the parity tests pass and report which entry points now use Rust.

The agent authors the Rust implementation and tests from the actual application contract. `propose_rust_migration` takes the original source path and SHA-256, a new relative crate directory, a crate name, Rust library source and test source with at least one `#[test]`. It stages `Cargo.toml`, `src/lib.rs` and `tests/parity.rs`. Supply `binary_source` for a command-line bridge, `dependencies` for registry versions, `integration_edits` for callers or parent Cargo workspace membership, and `extra_anchors` for other contract files. An existing crate can be updated with `propose_upgrade` and goal `rust`.

For phased rollout, verify a side-by-side crate first, then submit caller changes as a second proposal. Test normal input, boundaries, invalid data, serialized formats and the actual entry point. On a full application migration, repeat by component and list the callers still using the old code. [Cargo test reference](https://doc.rust-lang.org/cargo/commands/cargo-test.html)

The integration test ports a Python pricing function, runs the same five inputs through the original caller and its Rust replacement, then rolls back and repeats the comparison. For input `12345`, both paths return `1234`. [Rust migration test](../tests/test_modernization.py#L196)

## Assess quantum resistance by cryptographic role

One way to ask Post-Quantum Auditor to review an application is

> Identify where our application establishes keys and signs messages. Cite the file, line and provider for each observation. Stage a migration for supported paths, test the real peers or verifiers, and tell me what remains unknown in production.

`assess_post_quantum` scans fresh source and configuration. A result of `migration_required` means an application source path contains a recognized classical operation or enables classical fallback. `pq_evidence_needs_verification` means a recognized post-quantum primitive or strict hybrid policy was observed. `inconclusive` means the scan could not establish either. Each observation includes its role, context, source digest and line. Follow `next_offset` for observations and pass `next_manual_offset` as `manual_offset` for paths that need manual review. Test and example paths are reported separately and do not determine the application result.

| Source | Recognized evidence |
| --- | --- |
| Python | Explicit, unambiguous pyca/cryptography key generation, imports of key material and selected signature/key-agreement operations |
| Go | Explicit crypto/tls.Config group and version policies and selected standard-library RSA, Ed25519, ECDSA, ECDH and ML-KEM calls |
| JavaScript / JSX | Literal native Node key-pair algorithms reached through supported ESM or CommonJS bindings |
| Rust | Selected RustCrypto and dalek key operations with fully qualified names or direct module-level imports. Macros, feature selection and dependency resolution need caller review |
| OpenSSL | The system_default profile reached through the file's explicit configuration chain, including named groups and minimum protocol |

Use `propose_pq_migration` with the observed path, SHA-256 and one of these recipes.

| Recipe | Actual change | Verification |
| --- | --- | --- |
| `openssl_tls_hybrid` | Set the active OpenSSL profile's Groups or Curves to X25519MLKEM768 and minimum TLS version to 1.3 | Check the application loads the profile. Establish a compatible handshake and check classical-only refusal. [OpenSSL supported groups](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/) |
| `go_tls_hybrid` | Set one explicit crypto/tls.Config to TLS 1.3 and the X25519MLKEM768 group | Go 1.24+ and compatible peers. Check which config the application passes to TLS. [Go 1.24 release notes](https://go.dev/doc/go1.24) |
| `python_ml_dsa65` | Change supported Ed25519/Ed448 private-key factories to ML-DSA-65 for newly generated signatures | Verify provider support, sign a message, verify it and reject altered data. pyca/cryptography introduced the API in 47. [Provider API](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/mldsa/) |
| `node_ml_dsa65` | Change an explicit native synchronous Ed25519/Ed448 key factory with no encoding options to ML-DSA-65 | Verify the application's Node build supports ML-DSA, introduced in 24.6.0. Test signing, verification and altered messages. [Node crypto API](https://nodejs.org/api/crypto.html#cryptogeneratekeypairsynctype-options) |

For unresolved imports, dynamic provider selection, other source languages or protocol-specific changes, the agent can inspect the corresponding callers and use a tailored `propose_upgrade` with goal `post_quantum`. Choose an existing provider implementation. Remote TLS termination, classical certificate signatures, resumption, stored keys, HSMs, historical signature verification and peer compatibility need separate evidence. A hybrid TLS exchange only covers key establishment. A signing-key migration changes the algorithm and encoding contract for new keys. Neither recipe rotates existing keys. [NIST ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) · [NIST ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) · [NIST SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)

The OpenSSL and Go integration tests accept a compatible hybrid TLS peer and reject a classical-only peer after migration. The Python and Node.js tests generate an ML-DSA-65 key, verify a signature on the original message and reject the same signature on altered data. These tests use local peers and signing providers. [Workflow tests](../tests/test_modernization.py)
