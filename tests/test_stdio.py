"""Exercise the public server through its normal client transport."""
from contextlib import asynccontextmanager
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "examples" / "reports"
SUMMARY = "mettle://review/summary"


@asynccontextmanager
async def connect(report, baseline=None, *policy):
    args = [str(ROOT / "mcp_server.py"), "--report", str(report), *policy]
    if baseline:
        args.extend(["--baseline", str(baseline)])
    settings = StdioServerParameters(command=sys.executable, args=args)
    async with stdio_client(settings) as streams, ClientSession(*streams) as client:
        await client.initialize()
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
            result = subprocess.run([sys.executable, str(ROOT / "mcp_server.py"), "--report",
                                     str(Path(directory) / "missing.json")],
                                    input="", capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertIn("--report:", result.stderr)
