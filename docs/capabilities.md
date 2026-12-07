# Capability comparison

Mettle `2.2.0-dev.1` exposes 21 standard workspace tools, 22 with edits enabled and 23 with a registered test suite. Report grants expose four tools. Five plugin agents cover code audit, security audit, upgrade review, Rust migration and post-quantum assessment. The MCP also offers a report-review prompt. [Server reference](reference.md) · [Protocol tests](../tests/test_stdio.py) · [Migration and verification tests](../tests/test_modernization.py)

| Workflow | Coverage in 2.2.0-dev.1 |
| --- | --- |
| Scope and session lifecycle | The operator selects a workspace or reports. Every MCP operation checks the grant. Expiration or removing the grant ends access. |
| Inventory and planning | The server lists eligible source files, reports gaps, describes its static checks and inventories resolved packages in npm v2/v3 lockfiles. |
| Code and security review | Code Auditor uses CodeGraph 1.6.7 to find symbols, follow callers and callees, and verify findings against the indexed source revision. Mettle installs the supported CLI on first use when needed. Security Auditor runs static checks and can use the same graph to trace a reported finding. |
| Findings and reports | Static runs export JSON, Markdown and SHA-256-referenced captures. The code review returns its severity-ranked findings and regression proposals in the conversation. |
| Retesting fixes | Run the local checks again with an earlier report as baseline. Compare scope, coverage and findings, then inspect the changed source. |
| Upgrades and Rust migration | Review revision-bound edits, port components with parity tests, switch callers, apply, verify and roll back. [Workflow](modernization.md) |
| Post-quantum assessment | Inspect recognized cryptographic operations and configuration, stage provider-backed migrations and verify with local applications or peers. [Coverage and recipes](modernization.md#assess-quantum-resistance-by-cryptographic-role) |
| External pentesting and bug bounty | Active target discovery, attack orchestration, exploit executors, Kali sessions, Burp and HackerOne integrations are outside this release. |

The upstream claude-pentest plugin also has specialist testing and inventory agents, target-type routing, attack commands, and per-engagement activity and reproduction artifacts. Its external testing workflow differs from Mettle’s local source and evidence workflow. [Compared claude-pentest revision](https://github.com/Stickman230/claude-pentest/tree/0987f0355d1b9916c1f69ee007d75c6e3c64c625)

## Inventory of the compared plugin

The following comparison records the published Mettle 2.1.0 baseline. The pinned upstream tree contains 15 agent definitions, 5 slash command definitions and 7 top-level skills. The table accounts for each entry by its upstream name. A local counterpart means the two projects address part of the same engineering task. It does not imply command compatibility or equivalent coverage.

| Kind | Upstream entries | Mettle 2.1.0 counterpart or gap |
| --- | --- | --- |
| Agents (2) | `pentester-orchestrator`, `pentester-executor` | Mettle has two local review agents and a fixed static-check runner. External test orchestration and execution are absent. |
| Agents (2) | `inventory-directory-scanner`, `inventory-software-catalog` | Source inventory and resolved npm packages cover the local checkout. Remote enumeration, a comprehensive SBOM and advisory correlation are absent. |
| Agents (3) | `inventory-api-discovery`, `inventory-javascript-mapper`, `inventory-surface-analyzer` | Code Auditor can follow listed source and callers. Mettle does not generate endpoint, JavaScript route or attack-surface inventories. |
| Agents (8) | `domain-assessment`, `patt-fetcher`, `csp-bypass-tester`, `csrf-tester`, `cve-tester`, `injection-tester`, `prototype-pollution-tester`, `xss-tester` | These external assessment, retrieval and active testing agents are absent. |
| Commands (3) | `pentest`, `pentest-scope`, `pentest-exit` | Mettle offers local planning, audit and review over MCP. The operator selects scope and can end access by removing the grant. |
| Commands (2) | `pentest-attacks`, `pentest-kali` | No counterpart. |
| Skills (3) | `pentest`, `common-appsec-patterns`, `web-application-mapping` | The bundled Mettle Audit skill and auditors cover local review. The scanners have three fixed check families and no web mapping workflow. |
| Skills (4) | `authenticating`, `cve-testing`, `domain-assessment`, `mks` | No counterpart for authentication to external targets, live CVE testing, external domain assessment or Kali integration. |

Claude-BugHunter distributes a Claude Code skill and command collection for bug bounty work, with external service integrations. Mettle's public interface is a local MCP server. [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
