# Install Mettle Review MCP

Use macOS or Linux, Git, and Python 3.10 or later. To use the server interactively, choose a client that supports local MCP servers over stdio, such as Claude Code or Codex CLI.

## Install the server

Open a terminal in the directory where you want to keep the checkout. The virtual environment keeps Mettle’s dependencies in the checkout.

```sh
git clone https://github.com/MettleSecurity-code/mettle-review-mcp.git
cd mettle-review-mcp
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

## Verify the installation

```sh
.venv/bin/python -m unittest discover -s tests -v
```

The tests launch the server and connect a local MCP client to it. A successful run ends with `OK`. Keep the terminal in the repository root for the next step. The registration commands use `$PWD` to save absolute paths to the interpreter and the sample reports.

## Connect your client

### Claude Code

```sh
claude mcp add --scope local --transport stdio mettle-review -- \
  "$PWD/.venv/bin/python" "$PWD/mcp_server.py" \
  --report "$PWD/examples/reports/proposed/report.json" \
  --baseline "$PWD/examples/reports/baseline/report.json"
```

Start Claude Code in the same checkout. Open `/mcp` and check the connection for `mettle-review`.

### Codex CLI

```sh
codex mcp add mettle-review -- \
  "$PWD/.venv/bin/python" "$PWD/mcp_server.py" \
  --report "$PWD/examples/reports/proposed/report.json" \
  --baseline "$PWD/examples/reports/baseline/report.json"
codex mcp list
```

Open a fresh Codex CLI session and check `/mcp`. For a client that takes JSON, use the [stdio configuration example](using-an-agent.md#connect-a-client).

## Check the first review

Ask your agent: “Use mettle-review to call `review_status`. Which findings block the proposed revision?”

The sample returns `passed: false`, with `MS-001` and `MS-002` as blockers. These are the expected results for the supplied report. To use your own export, update `--report` to its absolute path, keep the original `evidence/` directory beside it, and restart the server connection. Supply `--baseline` when you want to compare two reports.

For help with startup, missing captures, or baseline comparisons, see [troubleshooting](using-an-agent.md#troubleshooting).
