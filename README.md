# Mettle Review MCP

**Trace every finding back to code.**

Mettle connects a coding agent to a local checkout or an existing audit report over stdio. Code Auditor uses CodeGraph to find symbols and trace their callers, then reads the matching source revision to verify suspected bugs. Mettle installs CodeGraph automatically on first use. Security Auditor runs static checks and produces JSON and Markdown reports with evidence.

## What's new in 2.2.0-dev.1

Three new agents join Code Auditor and Security Auditor on `main`.

| Agent | What you can do |
| --- | --- |
| Upgrade Reviewer | Trace a proposed change through its callers, review the diff and apply it to the exact file revisions you inspected. Run your registered test suite and roll back by proposal ID. |
| Rust Migrator | Port a component to a Cargo crate with parity tests. Compare the results against the original on the same inputs, then switch the application caller. |
| Post-Quantum Auditor | Locate key establishment and signing operations in source and configuration. Stage hybrid TLS 1.3 for Go or OpenSSL, or ML-DSA-65 for newly generated signing keys in Python or Node.js. The assessment identifies what still needs runtime verification. |

A standard workspace grant lets you preview changes. Add `--allow-upgrades` to apply or roll back a proposal and `--verify-with` to register the exact test command the agent can run. The update also fixes MCP startup on Python 3.10 and makes empty evidence responses consistent across text and structured JSON. [Upgrade an existing installation](docs/installation.md#update-from-21) · [Try a preview](docs/modernization.md#try-a-preview-with-the-bundled-client)

## Get started

- [Install Mettle, issue an operator grant, and connect a client](docs/installation.md)
- [Run an audit and review the artifacts](docs/audit.md)
- [Use the Code Auditor to trace a bug](docs/audit.md#trace-a-bug-with-the-code-auditor)
- [Review an upgrade, migrate a component to Rust or assess post-quantum readiness](docs/modernization.md)
- [Review findings from an existing report](docs/using-an-agent.md)

Start with the bundled reports for review mode or the bundled Python source for audit mode. An operator grant is required in both modes.

## Review an exported report

| MCP interface | Result |
| --- | --- |
| `list_findings` | A page of finding IDs, titles, fingerprints, severities, confidence levels and statuses |
| `finding_evidence` | A page of redacted capture text and the SHA-256 of the original capture |
| `review_status` | The active thresholds, decision, blocking IDs and coverage gaps |
| `compare_audits` | Changes between the baseline and current report, including scope and check coverage differences |
| `mettle://review/summary` | A JSON resource combining the decision and comparison |

The server uses the project or report selected by the operator grant. A workspace grant also enables source and test reads, a local npm dependency inventory and static checks. A client can send returned data to its model provider, so choose a project suitable for that client.

## Documentation

- [Tool arguments, report format and review policy](docs/reference.md)
- [Capability comparison with claude-pentest and Claude-BugHunter](docs/capabilities.md)
- [Browse the interactive walkthrough on the Mettle website](https://mettlesecurity.xyz/docs/)

Released under the [MIT License](LICENSE).
