"""Exercise the public server through its normal client transport."""
from contextlib import asynccontextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from mcp import ClientSession, StdioServerParameters
from mcp.shared.exceptions import McpError
from mcp.client.stdio import stdio_client


ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "examples" / "reports"
SUMMARY = "mettle://review/summary"


def issue_grant(path, *options):
    result = subprocess.run([sys.executable, str(ROOT / "access.py"), "--grant", str(path), *map(str, options)],
                            text=True, capture_output=True, timeout=20)
    if result.returncode:
        raise AssertionError(result.stderr)
    return path


@asynccontextmanager
async def connect_grant(grant, *policy, env=None):
    args = [str(ROOT / "mcp_server.py"), "--grant", str(grant), *policy]
    settings = StdioServerParameters(command=sys.executable, args=args, env=env)
    async with stdio_client(settings) as streams, ClientSession(*streams) as client:
        await client.initialize()
        yield client


@asynccontextmanager
async def connect(report, baseline=None, *policy):
    with tempfile.TemporaryDirectory() as directory:
        args = ["--report", report]
        if baseline:
            args.extend(["--baseline", baseline])
        grant = issue_grant(Path(directory) / "operator.json", *args)
        async with connect_grant(grant, *policy) as client:
            yield client


class ReviewProtocolTest(unittest.IsolatedAsyncioTestCase):
    async def call(self, client, tool, **args):
        result = await client.call_tool(tool, args)
        self.assertFalse(result.isError, result.content)
        self.assertEqual(result.structuredContent, json.loads(result.content[0].text))
        return result.structuredContent

    async def test_proposed_review(self):
        async with connect(REPORTS / "proposed/report.json", REPORTS / "baseline/report.json") as client:
            tools = (await client.list_tools()).tools
            self.assertEqual({tool.name for tool in tools},
                             {"list_findings", "finding_evidence", "review_status", "compare_audits"})
            self.assertTrue(all(tool.annotations.readOnlyHint and tool.outputSchema for tool in tools))
            self.assertEqual([p.name for p in (await client.list_prompts()).prompts], ["review_auditor"])
            with self.assertRaises(McpError):
                await client.get_prompt("code_auditor")
            self.assertTrue((await client.call_tool("read_source_file", {"path": "client.py"})).isError)
            self.assertIn(SUMMARY, [str(r.uri) for r in (await client.list_resources()).resources])
            page = await self.call(client, "list_findings", offset=1, limit=1)
            self.assertEqual(page["total"], 2)
            self.assertEqual([row["id"] for row in page["findings"]], ["MS-002"])
            proof = await self.call(client, "finding_evidence", finding_id="MS-002")
            self.assertEqual(json.loads(proof["text"])["line"], 11)
            status = await self.call(client, "review_status")
            self.assertFalse(status["passed"])
            self.assertEqual(status["blocking_findings"], ["MS-001", "MS-002"])
            self.assertEqual(status["coverage"]["counts"], {"finding": 1, "skipped": 1})
            comparison = (await self.call(client, "compare_audits"))["comparison"]
            self.assertTrue(comparison["scope_matches"])
            self.assertEqual(comparison["new"], ["MS-002"])
            self.assertEqual(comparison["still_present"], ["MS-001"])
            summary = await client.read_resource(SUMMARY)
            self.assertEqual(json.loads(summary.contents[0].text), {**status, "comparison": comparison})

    async def test_fixed_review(self):
        async with connect(REPORTS / "fixed/report.json", REPORTS / "proposed/report.json") as client:
            status = await self.call(client, "review_status")
            self.assertTrue(status["passed"])
            self.assertEqual(status["coverage"]["counts"], {"passed": 2})
            comparison = (await self.call(client, "compare_audits"))["comparison"]
            self.assertCountEqual(comparison["not_observed"], ["MS-001", "MS-002"])

    async def test_finding_without_evidence_preserves_optional_page_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "review"
            shutil.copytree(REPORTS / "proposed", root)
            path = root / "report.json"
            report = json.loads(path.read_text())
            finding = report["findings"][0]
            finding["evidence"] = []
            path.write_text(json.dumps(report))
            async with connect(path) as client:
                tool = next(t for t in (await client.list_tools()).tools if t.name == "finding_evidence")
                self.assertCountEqual(tool.outputSchema["required"], ["id", "evidence_count"])
                self.assertEqual(set(tool.outputSchema["properties"]),
                                 {"id", "evidence_count", "sha256", "text", "next_offset"})
                page = await self.call(client, "finding_evidence", finding_id=finding["id"])
                self.assertEqual(page, {"id": finding["id"], "evidence_count": 0,
                                        "sha256": None, "text": None, "next_offset": None})

    async def test_single_report(self):
        async with connect(REPORTS / "fixed/report.json") as client:
            self.assertEqual(await self.call(client, "compare_audits"),
                             {"baseline_available": False, "comparison": None})
            self.assertTrue((await self.call(client, "review_status"))["passed"])

    async def test_changed_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "proposed"
            shutil.copytree(REPORTS / "proposed", root)
            async with connect(root / "report.json") as client:
                (root / "evidence/MS-002-01.txt").write_text("changed")
                for tool, args in [("finding_evidence", {"finding_id": "MS-002"}), ("review_status", {})]:
                    result = await client.call_tool(tool, args)
                    self.assertTrue(result.isError)
                    self.assertIn("Evidence integrity check failed", result.content[0].text)

    async def test_evidence_is_redacted_before_pagination(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "proposed"
            shutil.copytree(REPORTS / "proposed", root)
            path = root / "report.json"
            report = json.loads(path.read_text())
            ref = report["findings"][0]["evidence"][0]
            capture = ("Authorization: example-only\nhttps://example.org/help?sample=hidden\n"
                       + "x" * 8200).encode()
            (root / ref["file"]).write_bytes(capture)
            ref["sha256"] = hashlib.sha256(capture).hexdigest()
            path.write_text(json.dumps(report))
            async with connect(path) as client:
                first = await self.call(client, "finding_evidence", finding_id="MS-001")
                self.assertEqual(first["sha256"], ref["sha256"])
                self.assertEqual(first["next_offset"], 8192)
                last = await self.call(client, "finding_evidence", finding_id="MS-001",
                                       offset=first["next_offset"])
                self.assertIsNone(last["next_offset"])
                self.assertEqual(first["text"] + last["text"],
                                 "Authorization: [REDACTED]\nhttps://example.org/help\n" + "x" * 8200)

    async def test_legacy_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps({"product": "mettlesecurity", "schema_version": "1.0",
                                        "scope": {}, "findings": []}))
            for flags, expected in [((), False), (("--allow-incomplete",), True)]:
                async with connect(path, None, *flags) as client:
                    status = await self.call(client, "review_status")
                    self.assertEqual(status["passed"], expected)
                    self.assertFalse(status["coverage"]["complete"])

    def test_missing_report_exits_before_handshake(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copyfile(REPORTS / "fixed/report.json", root / "report.json")
            grant = issue_grant(root / "access.json", "--report", root / "report.json")
            (root / "report.json").unlink()
            result = subprocess.run([sys.executable, str(ROOT / "mcp_server.py"), "--grant", str(grant)],
                                    input="", capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertIn("--report:", result.stderr)


    def test_requires_valid_grant_before_handshake(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "grant.json"
            base = [sys.executable, str(ROOT / "mcp_server.py")]
            options = ["--report", REPORTS / "fixed/report.json"]
            result = subprocess.run([*base, *options], input="", capture_output=True, text=True, timeout=20)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--grant", result.stderr)
            issue_grant(path, *options)
            result = subprocess.run([*base, "--grant", str(path), "--report",
                                     str(REPORTS / "proposed/report.json")], input="", capture_output=True,
                                    text=True, timeout=20)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not match", result.stderr)
            path.chmod(0o644)
            result = subprocess.run([*base, "--grant", str(path)], input="", capture_output=True,
                                    text=True, timeout=20)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("0600", result.stderr)

    async def test_revocation_and_expiry_during_connection(self):
        for action in ("revoke", "expire"):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as directory:
                path = issue_grant(Path(directory) / "grant.json", "--report", REPORTS / "fixed/report.json")
                async with connect_grant(path) as client:
                    self.assertTrue((await self.call(client, "review_status"))["passed"])
                    if action == "revoke":
                        path.unlink()
                    else:
                        doc = json.loads(path.read_text())
                        doc["expires_at"] = "2000-01-01T00:00:00+00:00"
                        path.write_text(json.dumps(doc))
                    self.assertTrue((await client.call_tool("review_status")).isError)
                    for operation in (client.list_tools, client.list_resources, client.list_prompts):
                        with self.assertRaises(McpError):
                            await operation()
                    with self.assertRaises(McpError):
                        await client.read_resource(SUMMARY)
                    with self.assertRaises(McpError):
                        await client.get_prompt("review_auditor")

    async def test_audit_exports_and_reviews_without_executing_source(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve()
            workspace = home / "source"
            workspace.mkdir()
            output = home / "reports"
            path = issue_grant(home / "audit.json", "--workspace", workspace, "--output", output)
            side_effect = home / "executed"
            source = workspace / "client.py"
            source.write_text(f"import requests as rq\nopen({str(side_effect)!r}, 'w')\nrq.get(url)\n")
            (workspace / "package.json").write_text('{"name": "fixture"}')
            (workspace / "requirements.txt").write_text("requests\n")
            async with connect_grant(path) as client:
                self.assertEqual(len((await client.list_tools()).tools), 21)
                self.assertEqual({p.name for p in (await client.list_prompts()).prompts},
                                 {"security_auditor", "review_auditor", "code_auditor",
                                  "upgrade_reviewer", "rust_migrator", "post_quantum_auditor"})
                self.assertIn("run_audit", (await client.get_prompt("security_auditor")).messages[0].content.text)
                self.assertEqual(len((await self.call(client, "audit_plan"))["checks"]), 3)
                self.assertTrue((await client.call_tool("review_status")).isError)
                counts = (await self.call(client, "audit_inventory"))["counts"]
                self.assertEqual(counts, {"python": 1, "json": 1, "manifest": 1})
                first = await self.call(client, "run_audit")
                self.assertEqual(first["findings"], 1)
                self.assertFalse(first["passed"])
                self.assertTrue(Path(first["markdown"]).is_file())
                checks = await self.call(client, "list_audit_checks")
                self.assertEqual(checks["coverage"]["counts"], {"passed": 2, "finding": 1})
                rows = (await self.call(client, "list_findings"))["findings"]
                self.assertIn("timeout", rows[0]["title"])
                proof = await self.call(client, "finding_evidence", finding_id=rows[0]["id"])
                self.assertIn("client.py", proof["text"])
                self.assertFalse(side_effect.exists())
                source.write_text("import requests as rq\nrq.get(url, timeout=5)\n")
            second_grant = issue_grant(home / "compare.json", "--workspace", workspace, "--output", output,
                                       "--baseline", first["report"])
            async with connect_grant(second_grant) as client:
                fixed = await self.call(client, "run_audit")
                self.assertTrue(fixed["passed"])
                self.assertTrue(Path(first["report"]).is_file())
                comparison = (await self.call(client, "compare_audits"))["comparison"]
                self.assertTrue(comparison["scope_matches"])
                self.assertEqual(comparison["not_observed"], [rows[0]["id"]])

    async def test_audit_ignores_out_of_scope_links(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve()
            workspace = home / "source"
            workspace.mkdir()
            outside = home / "outside.py"
            outside.write_text("not valid @@@")
            (workspace / "linked.py").symlink_to(outside)
            (workspace / "hardlinked.py").hardlink_to(outside)
            (workspace / "clean.py").write_text("x = 1")
            grant = issue_grant(home / "scope.json", "--workspace", workspace, "--output", home / "reports")
            async with connect_grant(grant) as client:
                result = await self.call(client, "run_audit")
                self.assertFalse(result["coverage_complete"])
                self.assertEqual(result["findings"], 0)
                report = json.loads(Path(result["report"]).read_text())
                self.assertTrue(any("symbolic links" in s for s in report["coverage_gaps"]))
                self.assertTrue(any("source files unavailable" in s for s in report["coverage_gaps"]))
                self.assertNotIn("outside.py", json.dumps(report))

    async def test_code_auditor_follows_source_and_tests_by_revision(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            workspace = home / "checkout"
            workspace.mkdir()
            (workspace / "tests").mkdir()
            source = workspace / "limit.ts"
            lines = ["/* -----BEGIN PRIVATE KEY-----", "fixture-secret", "-----END PRIVATE KEY----- */",
                     "const api_key = 'fixture-password';", "// " + "é" * 8250,
                     "export function allowed(n: number, limit: number) { return n < limit; }"]
            original = ("\r\n".join(lines) + "\r\n").encode()
            source.write_bytes(original)
            (workspace / "tests/limit.ts").write_text("expect(allowed(3, 3)).toBe(true);\n")
            grant = issue_grant(home / "grant.json", "--workspace", workspace, "--output", home / "reports")
            async with connect_grant(grant) as client:
                tools = {t.name: t for t in (await client.list_tools()).tools}
                prompt = (await client.get_prompt("code_auditor")).messages[0].content.text
                for name in ("list_source_files", "query_code_graph", "read_code_graph_source"):
                    self.assertTrue(tools[name].annotations.readOnlyHint)
                    self.assertIn(name, prompt)
                files = await self.call(client, "list_source_files", limit=1)
                self.assertEqual(files["files"], ["limit.ts"])
                self.assertEqual(files["total"], 2)
                rest = await self.call(client, "list_source_files", offset=files["next_offset"])
                self.assertEqual(rest["files"], ["tests/limit.ts"])
                self.assertIsNone(rest["next_offset"])
                test = await self.call(client, "read_source_file", path=rest["files"][0])
                self.assertIn("allowed(3, 3)", test["text"])
                first = await self.call(client, "read_source_file", path="limit.ts")
                self.assertEqual(first["first_line"], 1)
                self.assertEqual(first["sha256"], hashlib.sha256(original).hexdigest())
                self.assertEqual(first["next_offset"], 8192)
                args = dict(path="limit.ts", offset=first["next_offset"], expected_sha256=first["sha256"])
                last = await self.call(client, "read_source_file", **args)
                self.assertEqual(last["first_line"], 5)
                self.assertIsNone(last["next_offset"])
                combined = first["text"] + last["text"]
                self.assertNotIn("fixture-secret", combined)
                self.assertNotIn("fixture-password", combined)
                self.assertEqual(combined.splitlines()[5], lines[5])
                source.write_text(lines[5].replace("n < limit", "n <= limit"))
                self.assertTrue((await client.call_tool("read_source_file", args)).isError)
                self.assertIn("n <= limit", (await self.call(client, "read_source_file", path="limit.ts"))["text"])
                for invalid in ({"offset": -1}, {"offset": 1}, {"offset": 99999, "expected_sha256": first["sha256"]}):
                    self.assertTrue((await client.call_tool("read_source_file", {"path": "limit.ts", **invalid})).isError)
                for invalid in ({"offset": -1}, {"limit": 0}, {"limit": 101}):
                    self.assertTrue((await client.call_tool("list_source_files", invalid)).isError)

    async def test_code_auditor_scope_and_revocation(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            workspace = home / "checkout"
            workspace.mkdir()
            outside = home / "outside.py"
            outside.write_text("private data outside the project")
            for folder in ("src", ".hidden", "node_modules"):
                (workspace / folder).mkdir()
                (workspace / folder / "sample.py").write_text("value = 1")
            (workspace / "link.py").symlink_to(outside)
            (workspace / "hard.py").hardlink_to(outside)
            (workspace / "large.py").write_bytes(b"#" * (256 * 1024 + 1))
            (workspace / "binary.py").write_bytes(b"\0")
            (workspace / "encoding.py").write_bytes(b"\xff")
            (workspace / ".env").write_text("fixture")
            grant = issue_grant(home / "grant.json", "--workspace", workspace, "--output", home / "reports")
            async with connect_grant(grant) as client:
                files = await self.call(client, "list_source_files")
                self.assertEqual(files["files"], ["binary.py", "encoding.py", "src/sample.py"])
                self.assertTrue(files["coverage_gaps"])
                for path in ("../outside.py", str(outside), ".hidden/sample.py", "node_modules/sample.py",
                             ".env", "link.py", "hard.py", "large.py", "binary.py", "encoding.py"):
                    self.assertTrue((await client.call_tool("read_source_file", {"path": path})).isError, path)
                source = workspace / "src/sample.py"
                self.assertEqual((await self.call(client, "read_source_file", path="src/sample.py"))["text"], "value = 1")
                source.unlink()
                source.hardlink_to(outside)
                self.assertTrue((await client.call_tool("read_source_file", {"path": "src/sample.py"})).isError)
                (workspace / "src").rename(home / "moved")
                (workspace / "src").symlink_to(home / "moved", target_is_directory=True)
                self.assertTrue((await client.call_tool("read_source_file", {"path": "src/sample.py"})).isError)
                grant.unlink()
                self.assertTrue((await client.call_tool("list_source_files")).isError)
                self.assertTrue((await client.call_tool("read_source_file", {"path": "binary.py"})).isError)
                with self.assertRaises(McpError):
                    await client.get_prompt("code_auditor")

    async def test_offline_package_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            workspace = home / "checkout"
            workspace.mkdir()
            lock = {"lockfileVersion": 3, "packages": {
                "": {"version": "1.0.0"}, "node_modules/@org/lib": {"version": "2.0.0"},
                "node_modules/a/node_modules/@org/lib": {"version": "2.0.0"},
                "node_modules/alias": {"name": "original", "version": "1.0.0-beta.1"},
                "node_modules/local": {"link": True}, "packages/local": {"version": "0.1.0"}}}
            (workspace / "package-lock.json").write_text(json.dumps(lock))
            (workspace / "legacy").mkdir()
            (workspace / "legacy/package-lock.json").write_text('{"lockfileVersion":1}')
            grant = issue_grant(home / "grant.json", "--workspace", workspace, "--output", home / "reports")
            async with connect_grant(grant) as client:
                first = await self.call(client, "dependency_inventory", limit=1)
                self.assertEqual(first["total"], 2)
                self.assertEqual(first["manifests_read"], 1)
                self.assertEqual(first["packages"], [{"name": "@org/lib", "version": "2.0.0", "manifest": "package-lock.json"}])
                last = await self.call(client, "dependency_inventory", offset=first["next_offset"])
                self.assertEqual(last["packages"][0]["name"], "original")
                self.assertIsNone(last["next_offset"])
                self.assertIn("unsupported npm lockfile format (1)", last["coverage_gaps"])
                self.assertIn("unresolved or unsupported package entries (2)", last["coverage_gaps"])
                grant.unlink()
                self.assertTrue((await client.call_tool("dependency_inventory")).isError)

    async def test_graph_tools_require_preparation_and_an_active_grant(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            workspace = home / "project"
            workspace.mkdir()
            (workspace / "cart.py").write_text("def checkout(): return 0")
            grant = issue_grant(home / "grant", "--workspace", workspace, "--output", home / "out")
            async with connect_grant(grant) as client:
                operations = (("read_code_graph_source", {"path": "cart.py"}),
                              ("query_code_graph", {"relation": "search", "symbol": "checkout"}))
                for name, args in operations:
                    result = await client.call_tool(name, args)
                    self.assertTrue(result.isError)
                    self.assertIn("prepare_code_graph", result.content[0].text)
                grant.unlink()
                for name, args in (*operations, ("prepare_code_graph", {})):
                    self.assertTrue((await client.call_tool(name, args)).isError)

    @unittest.skipUnless(os.environ.get("METTLE_TEST_CODEGRAPH_INSTALL") == "1", "downloads the pinned CodeGraph runtime")
    async def test_real_codegraph_cold_install_and_offline_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            workspace = home / "checkout"
            workspace.mkdir()
            source = workspace / "prices.py"
            source.write_text("def total(n):\n    return n * 2\n")
            (workspace / "cart.py").write_text("from prices import total\n\ndef checkout(n):\n    return total(n)\n")
            (workspace / ".hidden.py").write_text("def private_marker(): pass")
            (workspace / "link.py").symlink_to(home / "outside.py")
            (home / "outside.py").write_text("def outside_marker(): pass")
            (workspace / "hardlink.py").hardlink_to(home / "outside.py")
            grant = issue_grant(home / "grant", "--workspace", workspace, "--output", home / "out")
            env = {"HOME": str(home), "PATH": os.defpath}
            for run in (1, 2):
                if run == 2:
                    env.update({"HTTPS_PROXY": "http://127.0.0.1:1", "NO_PROXY": ""})
                async with connect_grant(grant, env=env) as client:
                    ready = await self.call(client, "prepare_code_graph")
                    while ready["status"] == "preparing":
                        ready = await self.call(client, "prepare_code_graph")
                    self.assertEqual(ready["indexed_files"], 2)
                    self.assertTrue(ready["coverage_gaps"])
                    self.assertFalse((workspace / ".codegraph").exists())
                    self.assertEqual(len(list((home / ".local/share/mettle/codegraph").glob("*/bin/codegraph"))), 1)
                    results = await self.call(client, "query_code_graph", relation="search", symbol="total")
                    match = next(m for m in results["matches"] if m["name"] == "total")
                    proof = await self.call(client, "read_code_graph_source", path=match["path"], expected_sha256=match["sha256"])
                    self.assertEqual(proof["text"], source.read_text())
                    for direction, symbol, owner, expected in (("callers", "total", "prices.py", "checkout"),
                                                               ("callees", "checkout", "cart.py", "total")):
                        page = await self.call(client, "query_code_graph", relation=direction, symbol=symbol, file=owner)
                        self.assertIn(expected, [m["name"] for m in page["matches"]])
                        if direction == "callers":
                            caller = next(m for m in page["matches"] if m["name"] == expected)
                            self.assertIn(4, caller["call_lines"])
                    wrong_file = await self.call(client, "query_code_graph", relation="callers", symbol="total", file="cart.py")
                    self.assertFalse(wrong_file["matches"])
                    for hidden in (".hidden.py", "hardlink.py", "link.py", "../outside.py"):
                        self.assertTrue((await client.call_tool("read_code_graph_source", {"path": hidden})).isError)
                    if run == 1:
                        source.write_text("def total(n):\n    return n * 3\n")
                        stale = await client.call_tool("read_code_graph_source", {"path": "prices.py"})
                        self.assertTrue(stale.isError)
                        self.assertIn("Reconnect", stale.content[0].text)
                    else:
                        grant.unlink()
                        self.assertTrue((await client.call_tool("prepare_code_graph")).isError)
            empty = home / "empty"
            empty.mkdir()
            grant = issue_grant(home / "empty-grant", "--workspace", empty, "--output", home / "out")
            async with connect_grant(grant, env=env) as client:
                ready = await self.call(client, "prepare_code_graph")
                while ready["status"] == "preparing":
                    ready = await self.call(client, "prepare_code_graph")
                self.assertEqual(ready["indexed_files"], 0)
                self.assertIn("no eligible source files copied (1)", ready["coverage_gaps"])

    async def test_shared_output_keeps_workspaces_separate(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve()
            first, second = home / "one", home / "two"
            first.mkdir()
            second.mkdir()
            (first / "client.py").write_text("import requests\nrequests.get(url, timeout=5, verify=False)\n")
            (first / "broken.py").write_text("if:\n")
            (first / "package.json").write_text("{ broken")
            output = home / "reports"
            first_grant = issue_grant(home / "first.json", "--workspace", first,
                                      "--output", output, "--project", "shared")
            second_grant = issue_grant(home / "second.json", "--workspace", second,
                                       "--output", output, "--project", "shared")
            async with connect_grant(first_grant) as client:
                result = await self.call(client, "run_audit")
                self.assertEqual(result["findings"], 3)
                status = await self.call(client, "review_status")
                self.assertEqual(len(status["blocking_findings"]), 3)
                self.assertTrue(any("syntax errors" in gap for gap in status["coverage_issues"]))
            async with connect_grant(second_grant) as client:
                self.assertTrue((await client.call_tool("list_findings")).isError)
                result = await self.call(client, "run_audit")
                self.assertEqual(result["findings"], 0)
                self.assertFalse(result["coverage_complete"])
