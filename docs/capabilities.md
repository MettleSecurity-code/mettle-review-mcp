# Capability comparison

Mettle 2.0 runs on a local checkout or an exported report. Its coverage can be checked using MCP discovery, the published tool schemas and the stdio integration tests. [Server reference](reference.md) · [Tests](../tests/test_stdio.py)

| Workflow | Mettle 2.0 coverage |
| --- | --- |
| Scope and session lifecycle | The operator selects a workspace or reports. Every MCP operation checks the grant. Expiration or removing the grant ends access. |
| Inventory and planning | The server lists eligible source files, reports gaps, describes its static checks and inventories resolved packages in npm v2/v3 lockfiles. |
| Code and security review | Two bundled agents cover correctness and static security checks. Code Auditor follows callers and tests. Security Auditor reviews the check outputs and evidence. |
| Findings and reports | Static runs export JSON, Markdown and SHA-256-referenced captures. The code review returns its severity-ranked findings and regression proposals in the conversation. |
| Retesting fixes | Run the local checks again with an earlier report as baseline. Compare scope, coverage and findings, then inspect the changed source. |
| External pentesting and bug bounty | Active target discovery, attack orchestration, exploit executors, Kali sessions, Burp and HackerOne integrations are outside this release. |

The upstream claude-pentest plugin also has specialist testing and inventory agents, target-type routing, attack commands, and per-engagement activity and reproduction artifacts. Its external testing workflow differs from Mettle’s local source and evidence workflow. [Compared claude-pentest revision](https://github.com/Stickman230/claude-pentest/tree/0987f0355d1b9916c1f69ee007d75c6e3c64c625)

Claude-BugHunter distributes a Claude Code skill and command collection for bug bounty work, with external service integrations. Mettle's public interface is a local MCP server. [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
