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

## Update from 2.1

The `2.2.0-dev.1` prerelease is available on `main`. From your existing Mettle checkout, pull the update and install the new source parsers into the same virtual environment your MCP client uses.

```sh
git switch main
git pull --ff-only origin main
.venv/bin/python -m pip install -r requirements.txt
```

Restart the MCP client or reconnect the server. An active report grant keeps its four review tools. An existing workspace grant can preview proposals. To edit application files or run a specific test suite, issue a new grant with those permissions and reconnect using its path. [Workspace grant setup](modernization.md#choose-a-workspace-and-test-suite)

## CodeGraph for Code Auditor

Code Auditor requires CodeGraph 1.6.7. On first use, Mettle checks PATH for that version. If needed, it downloads the official platform package from `registry.npmjs.org`, verifies its pinned SHA-512 digest, and installs it in `~/.local/share/mettle/codegraph/`. The bundle includes its runtime. Allow approximately 60–65 MB for the download and 310 MB for the installed files, plus space for the temporary project index.

Automatic installation supports macOS and Linux on x64 and arm64. For an offline machine, make the supported CLI available on PATH beforehand, or prepare one workspace while online to populate the managed installation. A version already on PATH is preserved if Mettle needs to install its own copy. A single `mettle-review` MCP registration serves all five plugin agents. [Upstream installation guide](https://colbymchenry.github.io/codegraph/getting-started/installation/)

## Verify the installation

```sh
.venv/bin/python -m unittest discover -s tests -v
```

The Rust, Go, Node and OpenSSL integration cases use the corresponding locally installed toolchains. The Python signing case needs an ML-DSA-capable cryptography 47+ build. Unavailable providers are marked as skipped.

The tests launch a local MCP server and connect a client over stdio. The 33 tests for `2.2.0-dev.1` passed on macOS arm64 with Python 3.10, 3.12 and 3.13, with all integration cases enabled. Check the skip count when verifying your own toolchain.

To exercise first-time installation and offline reuse against the real CodeGraph CLI, run `METTLE_TEST_CODEGRAPH_INSTALL=1 .venv/bin/python -m unittest discover -s tests -v`. This test downloads the package into a temporary user directory.

For a workspace grant that can apply changes or run a registered test suite, see [upgrade and migration setup](modernization.md#choose-a-workspace-and-test-suite).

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
