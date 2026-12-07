# Run an authorized local audit

Run the commands from the Mettle repository root after installation. The example selects the bundled proposed Python source. To audit your own project, supply its absolute directory and an audit output directory outside that project. [Installation](installation.md)

```sh
install -d -m 700 "$HOME/.mettle"
.venv/bin/python access.py --grant "$HOME/.mettle/audit.json" \
  --workspace "$PWD/examples/source/proposed" \
  --output "$HOME/.mettle/audits" \
  --project example-client \
  --minutes 60
```

A grant file belongs to your OS account and requires mode `0600`. The audit output directory requires mode `0700`. The server checks the grant at startup and before MCP operations. Removing it revokes access. A replacement grant requires a reconnect.

The stdio client and server share the launching OS account. That account can issue grants and access its own files outside MCP. Deploy under separate OS accounts if you need isolation between mutually untrusted tenants or tools. This configuration is for a local stdio client.

## Run from MCP or the terminal

Connect your client with `--grant "$HOME/.mettle/audit.json"`. Use the MCP prompt `security_auditor` if your client exposes prompts, or ask your agent to run the Mettle audit and review its evidence. [Client configuration](installation.md#connect-your-client)

Claude Code can load the bundled agent and skill from this checkout with `claude --plugin-dir "$PWD"` after registering the MCP server as `mettle-review`. [Security Auditor agent](../agents/security-auditor.md) · [Mettle Audit skill](../skills/mettle-audit/SKILL.md)

| Audit tool | Result |
| --- | --- |
| `audit_plan` | Check names, project label, and scan limits |
| `audit_inventory` | Counts of supported source and manifest files and inventory gaps |
| `run_audit` | Executes the fixed static checks and returns the JSON and Markdown paths |
| `list_audit_checks` | Verified check outcomes and coverage for the latest audit |
| `dependency_inventory` | Package names and versions from npm v2/v3 lockfiles in the workspace |
| `list_source_files`, `read_source_file` | Eligible source and test paths, line references and revision-checked pages |
| `prepare_code_graph`, `query_code_graph`, `read_code_graph_source` | Prepare CodeGraph, navigate symbols and calls, and check source against the indexed revision |

For a one-shot run, use the same grant from your terminal.

```sh
.venv/bin/python mcp_server.py --grant "$HOME/.mettle/audit.json" --run-audit
```

## Read the results

Each run creates a separate directory containing `report.json`, `report.md`, and verified text captures in `evidence/`. Completed runs stay available for later review. The four review tools and `review_auditor` prompt use the latest completed run for the grant's workspace and project label. To compare with an earlier run, issue an audit grant with `--baseline` pointing to its `report.json` and retain the project label across checkouts.

The checks parse Python source, look for direct `requests` calls without a timeout or direct Python HTTP calls that explicitly disable TLS verification, and parse supported JSON package and lockfile formats. Other recognized manifests are counted in the inventory. The scanner skips hidden entries and dependency directories. It records gaps for unreadable files, links that prevent safe access, and traversal or size limits. It parses source as data and performs no imports or execution of project code.

The audit covers these specific checks. Treat probable observations as items for analyst confirmation. The absence of an observation is limited to the selected files, syntax, and detection rules.

## Trace a bug with the Code Auditor

Use the same workspace grant and server registration as above. In Claude Code, launch `claude --plugin-dir "$PWD"` from the Mettle checkout and ask for the **code-auditor** agent. Other clients can select the MCP prompt `code_auditor` or ask their agent to follow the calls below. The source review works before the first static audit.

1. Call `prepare_code_graph`. It reuses CodeGraph 1.6.7 from PATH or installs a private, checksum-verified copy. If the result says `preparing`, call again until it says `ready`. The ready response gives the numbers of copied and indexed files and any coverage gaps.
2. Call `query_code_graph` with `relation="search"` and a symbol name. Use `callers` to see who uses a function or `callees` to follow its dependencies. When the same symbol appears in several files, supply the exact relative `file`.
3. Call `read_code_graph_source` with the returned path and SHA-256 to check the implementation and tests. A changed file requires a new session and snapshot. A missing static edge can require manual inspection.

Mettle builds the index in a private temporary directory from the workspace grant's eligible files. It disables CodeGraph telemetry and the background daemon. The source checkout stays read-only. The index is removed on normal server shutdown. Static audits and report review run independently of CodeGraph. If you ask Security Auditor to trace a reported finding to its callers, it uses the same graph tools for that follow-up. [Setup and offline usage](installation.md#codegraph-for-code-auditor) · [Upstream CLI reference](https://colbymchenry.github.io/codegraph/reference/cli/)

> Use the Code Auditor to review this checkout. Trace each suspected bug through the caller and its tests. Rank findings by impact. For each, cite the file and line, explain the triggering input, and propose a regression assertion. Include the paths you could not verify.

The agent reads implementation and test code. Its reply distinguishes minor, medium, major and critical defects, explains confidence, and identifies the tests it inspected. The source tools only read files. Suggested regression tests are proposals. Agent findings appear in the conversation. The JSON and Markdown written by `run_audit` contain the fixed static checks. [Code Auditor definition](../agents/code-auditor.md)

Pass a source revision and its regression case to Upgrade Reviewer for implementation. Rust Migrator can use the same evidence for a port. Post-Quantum Auditor inventories cryptographic roles and stages provider-specific changes. [Modernization workflows](modernization.md)
