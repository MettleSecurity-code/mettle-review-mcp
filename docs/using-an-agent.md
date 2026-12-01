# Use Mettle Review MCP with an agent

## Connect a client

Follow the [installation guide](installation.md) to set up the server and register your client. In Claude Code, open the same project where you registered the server with local scope. In Codex CLI, open a fresh session. Check `/mcp` for `mettle-review`.

Clients that accept a JSON `mcpServers` configuration can launch the same process. Replace every `/absolute/path/mettle-review-mcp` with the full path to your checkout. The JSON values are literal paths.

```json
{
  "mcpServers": {
    "mettle-review": {
      "command": "/absolute/path/mettle-review-mcp/.venv/bin/python",
      "args": [
        "/absolute/path/mettle-review-mcp/mcp_server.py",
        "--report", "/absolute/path/mettle-review-mcp/examples/reports/proposed/report.json",
        "--baseline", "/absolute/path/mettle-review-mcp/examples/reports/baseline/report.json"
      ]
    }
  }
}
```

## Follow a finding

1. Ask the agent to call `review_status`. The proposed sample returns `passed: false`. Both open findings meet the default high severity and probable confidence thresholds. Coverage also records a skipped check.
2. Ask for `compare_audits`. The baseline and proposed reports cover the same project and checks. `MS-002` is new and `MS-001` is still present.
3. Ask for `finding_evidence` with `finding_id` set to `MS-002`. The first capture records Ruff rule S113 at line 11. Your agent can use its own file reader to inspect the corresponding [source revision](../examples/source/proposed/client.py#L11).
4. To review the fix, edit the client's server arguments so that `--report` points to `examples/reports/fixed/report.json` and `--baseline` points to `examples/reports/proposed/report.json`. Use absolute paths. Restart the server connection and ask for the decision again. Both checks pass. The comparison puts both IDs in `not_observed`. A reviewer can inspect the [fixed source](../examples/source/fixed/client.py) before accepting remediation.

## Bring your own report

Point `--report` to a MettleSecurity schema 1.0 export and keep its original `evidence/` directory beside it. The JSON filename is configurable. Add `--baseline` for comparisons, preferably from the same project, environment and scope. Use reliable absolute paths because MCP clients can start the process from a different directory.

Ask the agent to cite each finding ID, distinguish the contents of a capture from its own interpretation, and flag checks with incomplete coverage. The server reads existing review data. Your agent needs its own access to a checkout for a separate source inspection.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Server exits during startup | Run the configured interpreter with `mcp_server.py --help`. Check the report paths and that each file uses schema 1.0. Startup errors identify the affected option. |
| Starting the server in a terminal appears to do nothing | A stdio server waits for an MCP client. Run the test command in the README for a client that connects and makes requests. |
| Evidence verification fails | Restore the original report and matching capture bytes from the producing review. A newline change also changes SHA-256. |
| An agent can list findings but cannot get a decision | Listing reads report metadata. The decision also verifies every referenced current capture, including captures attached to checks. |
| No comparison is available | Configure a baseline and restart the connection. A single report still supports findings, evidence and review status. |
