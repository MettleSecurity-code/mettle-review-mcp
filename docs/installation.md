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

The tests launch a local MCP server and connect a client over stdio. A successful run ends with `OK`.

## Issue a review grant

From the repository root, create a grant that selects the sample reports. To scan a local project with the static checks, use the [audit grant instructions](audit.md).

```sh
install -d -m 700 "$HOME/.mettle"
.venv/bin/python access.py --grant "$HOME/.mettle/review.json" \
  --report "$PWD/examples/reports/proposed/report.json" \
  --baseline "$PWD/examples/reports/baseline/report.json" \
  --minutes 60
```

Run this command in your own terminal before connecting the agent. For another report, select it in a new grant and keep its `evidence/` directory beside it. Supply `--baseline` to enable comparison. Grants expire after 60 minutes by default. Removing a grant revokes access. Restart or reconnect the client after issuing a replacement grant.

## Connect your client

Run the command for your client from the repository root. If a previous installation already uses the name `mettle-review`, update its command and arguments to include the grant.

### Claude Code

```sh
claude mcp add --scope local --transport stdio mettle-review -- \
  "$PWD/.venv/bin/python" "$PWD/mcp_server.py" --grant "$HOME/.mettle/review.json"
```

Start Claude Code in the same checkout. Open `/mcp` and check the connection for `mettle-review`.

### Codex CLI

```sh
codex mcp add mettle-review -- \
  "$PWD/.venv/bin/python" "$PWD/mcp_server.py" --grant "$HOME/.mettle/review.json"
codex mcp list
```

Open a fresh Codex CLI session and check `/mcp`. For a client that takes JSON, use the [stdio configuration example](using-an-agent.md#connect-a-client).

## Check the first review

Ask your agent: “Use mettle-review to call `review_status`. Which findings block the proposed revision?”

The sample returns `passed: false`, with `MS-001` and `MS-002` as blockers. These are the expected results for the supplied report. For your own reports, issue a new grant with the intended report and baseline.

For help with startup, missing captures, or baseline comparisons, see [troubleshooting](using-an-agent.md#troubleshooting).
