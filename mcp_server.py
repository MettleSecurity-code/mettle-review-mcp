"""Operator-authorized local audit and review over stdio."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from typing_extensions import Literal, NotRequired, TypedDict

from access import Grant, identity, report_path
from audit_workspace import AuditWorkspace
from code_graph import CodeGraphSession
from modernization_tools import register as register_modernization
from report_values import CONFIDENCES, SEVERITIES, redact, sanitize
from report_reader import ReportReader, open_report
from review_data import review


class Finding(TypedDict):
    id: str
    title: str
    fingerprint: str
    confidence: str
    severity: str
    status: str


class FindingsPage(TypedDict):
    total: int
    findings: list[Finding]


class EvidenceCount(TypedDict):
    id: str
    evidence_count: int


# FastMCP reads top-level field hints directly. Python 3.10 retains NotRequired wrappers there.
class EvidencePage(EvidenceCount, total=False):
    sha256: str | None
    text: str | None
    next_offset: int | None


class ReviewPolicy(TypedDict):
    severity: str
    confidence: str
    require_complete: bool


class Coverage(TypedDict):
    complete: bool
    counts: dict[str, int]
    issues: list[str]
    unresolved_references: NotRequired[int]


class CheckProfileChanges(TypedDict):
    added: list[str]
    removed: list[str]


class FindingChange(TypedDict):
    before: str
    after: str


class AuditComparison(TypedDict):
    product: str
    scope_matches: bool
    check_profile_changes: CheckProfileChanges | None
    new: list[str]
    still_present: list[str]
    not_observed: list[str]
    changed: list[FindingChange]
    limitation: str


class ComparisonResult(TypedDict):
    baseline_available: bool
    comparison: AuditComparison | None


class ReviewStatus(TypedDict):
    product: str
    passed: bool
    blocking_findings: list[str]
    coverage: Coverage
    coverage_issues: list[str]
    reasons: list[str]
    policy: ReviewPolicy


class ReviewSummary(ReviewStatus):
    comparison: AuditComparison | None


class AuditPlan(TypedDict):
    project: str
    checks: dict[str, str]
    max_candidate_files: int
    max_bytes_per_file: int
    max_total_source_bytes: int
    excluded_directory_names: list[str]
    hidden_entries_excluded: bool


class AuditInventory(TypedDict):
    project: str
    counts: dict[str, int]
    coverage_gaps: list[str]


class SourceFiles(TypedDict):
    project: str
    files: list[str]
    total: int
    next_offset: int | None
    coverage_gaps: list[str]


class SourcePage(TypedDict):
    path: str
    sha256: str
    first_line: int
    text: str
    next_offset: int | None


class GraphPreparation(TypedDict):
    status: Literal["preparing", "ready"]
    version: str
    copied_files: int | None
    indexed_files: int | None
    coverage_gaps: list[str]


class GraphLocation(TypedDict):
    name: str
    kind: str
    path: str
    line: int
    sha256: str
    call_lines: list[int]


class GraphQuery(TypedDict):
    matches: list[GraphLocation]
    definitions: list[GraphLocation]
    ambiguous: bool
    limit_reached: bool


class Dependency(TypedDict):
    name: str
    version: str
    manifest: str


class DependencyPage(TypedDict):
    packages: list[Dependency]
    manifests_read: int
    total: int
    next_offset: int | None
    coverage_gaps: list[str]


class AuditResult(TypedDict):
    audit_id: str
    report: str
    markdown: str
    findings: int
    coverage_complete: bool
    passed: bool


class AuditCheckResult(TypedDict):
    id: str
    name: str
    files_checked: int
    status: str
    evidence: list[dict[str, str]]
    finding_ids: list[str]


class AuditChecks(TypedDict):
    checks: list[AuditCheckResult]
    coverage: Coverage


class AuthorizedMCP(FastMCP):
    def __init__(self, grant):
        self.grant = grant
        super().__init__("MettleSecurity review")

    async def list_tools(self):
        self.grant.check()
        return await super().list_tools()

    async def list_resources(self):
        self.grant.check()
        return await super().list_resources()

    async def list_resource_templates(self):
        self.grant.check()
        return await super().list_resource_templates()

    async def list_prompts(self):
        self.grant.check()
        return await super().list_prompts()


def server_for(policy: ReviewPolicy, grant: Grant, current: ReportReader | None,
               baseline: ReportReader | None, audit: AuditWorkspace | None, lifetime: ExitStack):
    server = AuthorizedMCP(grant)
    read_only = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)

    def select_current(stack) -> ReportReader:
        grant.check()
        return audit.open_current(stack) if audit is not None else current

    def snapshot() -> ReviewSummary:
        with ExitStack() as stack:
            report = select_current(stack).load(verify_evidence=True)
        base = baseline.load() if baseline is not None else None
        summary = review(report, base, **policy)
        coverage = summary["coverage"]
        fields = ("complete", "counts", "issues", "unresolved_references")
        summary["coverage"] = {key: coverage[key] for key in fields if key in coverage}
        summary["policy"] = policy
        return sanitize(summary)

    @server.tool(annotations=read_only, structured_output=True)
    def list_findings(offset: int = 0, limit: int = 50) -> FindingsPage:
        """List findings in the configured report, with stable IDs and review status."""
        with ExitStack() as stack:
            reader = select_current(stack)
            if offset < 0 or not 1 <= limit <= 100:
                raise ValueError("Expected a nonnegative offset and a limit of 1–100")
            rows = reader.load()["findings"]
        findings = [
            {"id": row["id"], "title": redact(row["title"]), "fingerprint": row["fingerprint"],
             "confidence": row["confidence"], "severity": row["severity"], "status": row["status"]}
            for row in rows[offset:offset + limit]
        ]
        return {"total": len(rows), "findings": findings}

    @server.tool(annotations=read_only, structured_output=True)
    def finding_evidence(finding_id: str, index: int = 0, offset: int = 0) -> EvidencePage:
        """Read a page of hash-verified sanitized evidence for a finding in the selected report."""
        with ExitStack() as stack:
            reader = select_current(stack)
            return evidence_page(reader, finding_id, index, offset)

    def evidence_page(reader, finding_id, index, offset) -> EvidencePage:
        report = reader.load()
        item = next((f for f in report["findings"] if f["id"] == finding_id), None)
        if not item or index < 0 or offset < 0:
            raise ValueError("Invalid finding, evidence index or offset")
        refs = item.get("evidence", [])
        if not refs and index == 0 and offset == 0:
            return {"id": finding_id, "evidence_count": 0, "sha256": None, "text": None, "next_offset": None}
        if index >= len(refs):
            raise ValueError("Evidence index is outside this finding")
        data = reader.evidence_text(refs[index])
        if offset > len(data):
            raise ValueError("Evidence offset is outside this file")
        end = offset + 8192
        return {"id": finding_id, "evidence_count": len(refs), "sha256": refs[index]["sha256"],
                "text": data[offset:end], "next_offset": end if end < len(data) else None}

    @server.tool(annotations=read_only, structured_output=True)
    def review_status() -> ReviewStatus:
        """Return the policy in effect, its decision, blockers and coverage gaps."""
        summary = snapshot()
        return {k: v for k, v in summary.items() if k != "comparison"}

    @server.tool(annotations=read_only, structured_output=True)
    def compare_audits() -> ComparisonResult:
        """Compare the configured baseline and current audit."""
        summary = snapshot()
        return {"baseline_available": summary["comparison"] is not None, "comparison": summary["comparison"]}

    @server.resource("mettle://review/summary", mime_type="application/json")
    def summary_resource() -> str:
        """Current gate decision and baseline comparison."""
        return json.dumps(snapshot(), ensure_ascii=False)

    if audit is not None:
        register_modernization(server, audit)
        graph = CodeGraphSession(audit)
        lifetime.callback(graph.close)

        @server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False,
                                                 idempotentHint=True, openWorldHint=True), structured_output=True)
        def prepare_code_graph() -> GraphPreparation:
            """Prepare Code Auditor: install the pinned CLI if needed and index eligible workspace files. Poll until ready."""
            return graph.prepare()

        @server.tool(annotations=read_only, structured_output=True)
        def query_code_graph(relation: Literal["search", "callers", "callees"], symbol: str,
                             file: str | None = None, limit: int = 20) -> GraphQuery:
            """Search the prepared graph or follow callers/callees. Use a file to disambiguate a relationship."""
            return graph.query(relation, symbol, file, limit)

        @server.tool(annotations=read_only, structured_output=True)
        def read_code_graph_source(path: str, offset: int = 0, expected_sha256: str | None = None) -> SourcePage:
            """Read redacted source only while its bytes match the prepared graph snapshot."""
            return graph.source(path, offset, expected_sha256)

        @server.tool(annotations=read_only, structured_output=True)
        def audit_plan() -> AuditPlan:
            """Describe the operator-selected project's fixed local check plan."""
            grant.check()
            return audit.plan()

        @server.tool(annotations=read_only, structured_output=True)
        def audit_inventory() -> AuditInventory:
            """Count eligible local artifacts and summarize inventory gaps."""
            grant.check()
            return audit.inventory()

        @server.tool(annotations=read_only, structured_output=True)
        def list_source_files(offset: int = 0, limit: int = 50) -> SourceFiles:
            """List eligible source and test paths in this session's authorized workspace inventory."""
            grant.check()
            return audit.list_source_files(offset, limit)

        @server.tool(annotations=read_only, structured_output=True)
        def dependency_inventory(offset: int = 0, limit: int = 50) -> DependencyPage:
            """List package names and resolved versions from local npm v2/v3 lockfiles."""
            grant.check()
            if offset < 0 or not 1 <= limit <= 100:
                raise ValueError("Expected a nonnegative offset and a limit of 1–100")
            packages, manifests, gaps = audit.package_catalog
            end = offset + limit
            grant.check()
            return {"packages": packages[offset:end], "manifests_read": manifests, "total": len(packages),
                    "next_offset": end if end < len(packages) else None, "coverage_gaps": gaps}

        @server.tool(annotations=read_only, structured_output=True)
        def read_source_file(path: str, offset: int = 0, expected_sha256: str | None = None) -> SourcePage:
            """Read a redacted source page. Continue with next_offset and the previous page's SHA-256."""
            grant.check()
            return audit.read_source_file(path, offset, expected_sha256)

        @server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False,
                                                 idempotentHint=False, openWorldHint=False),
                     structured_output=True)
        def run_audit() -> AuditResult:
            """Run the local static checks and write a new JSON, Markdown and evidence bundle."""
            grant.check()
            base = baseline.load() if baseline is not None else None
            return audit.run(policy, base)

        @server.tool(annotations=read_only, structured_output=True)
        def list_audit_checks() -> AuditChecks:
            """Read executed check names, results and coverage from the latest audit."""
            with ExitStack() as stack:
                report = select_current(stack).load(verify_evidence=True)
            return {"checks": report["checks"], "coverage": report["coverage"]}

        @server.prompt(name="security_auditor")
        def security_auditor() -> str:
            """Guide the connected agent through a local security audit."""
            grant.check()
            return ("Read audit_plan and audit_inventory. Call run_audit once. Use list_audit_checks, "
                    "list_findings and finding_evidence to explain observations, manual verification "
                    "needs and coverage gaps. Report the JSON and Markdown artifact paths. When asked "
                    "to trace a finding through source, poll prepare_code_graph until ready, then use "
                    "query_code_graph and read_code_graph_source to verify its callers and impact.")

        @server.prompt(name="code_auditor")
        def code_auditor() -> str:
            """Trace correctness bugs through authorized source and tests and report evidence by severity."""
            grant.check()
            agent = Path(__file__).with_name("agents") / "code-auditor.md"
            return agent.read_text(encoding="utf-8").split("\n---\n", 1)[1].strip()

    @server.prompt(name="review_auditor")
    def review_auditor() -> str:
        """Guide the connected agent through an evidence-backed review."""
        grant.check()
        return ("Call review_status, list_findings and compare_audits. Cite verified captures from "
                "finding_evidence, explain coverage gaps and report why the review passed or failed.")

    return server


def open_selected_report(stack: ExitStack, selection: dict, option: str) -> ReportReader:
    try:
        reader = stack.enter_context(open_report(selection['path']))
        if identity(os.fstat(reader.root_fd)) != selection['directory_id']:
            raise ValueError("Report directory no longer matches the operator grant")
        reader.load()
    except (OSError, RuntimeError):
        raise ValueError(f"{option}: report directory unavailable") from None
    except ValueError as error:
        raise ValueError(f"{option}: {error}") from None
    return reader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--grant", required=True, help="Private grant issued by access.py")
    parser.add_argument("--report")
    parser.add_argument("--baseline")
    parser.add_argument("--run-audit", action="store_true", help="Run the authorized audit and print its result")
    parser.add_argument("--severity", choices=SEVERITIES, default="high")
    parser.add_argument("--confidence", choices=CONFIDENCES, default="probable")
    coverage = parser.add_mutually_exclusive_group()
    coverage.add_argument("--require-complete", action="store_true", help="Require complete coverage (default)")
    coverage.add_argument("--allow-incomplete", action="store_false", dest="require_complete",
                          help="Allow incomplete coverage when no finding meets the policy threshold")
    parser.set_defaults(require_complete=True)
    args = parser.parse_args()
    policy: ReviewPolicy = {"severity": args.severity, "confidence": args.confidence,
                            "require_complete": args.require_complete}
    with ExitStack() as stack:
        try:
            grant = Grant(args.grant)
            scope = grant.data
            if args.report and str(report_path(args.report)) != scope.get('current', {}).get('path'):
                raise ValueError("--report does not match the operator grant")
            if args.baseline and str(report_path(args.baseline)) != (scope.get('baseline') or {}).get('path'):
                raise ValueError("--baseline does not match the operator grant")
            current = open_selected_report(stack, scope['current'], "--report") if scope['mode'] == 'review' else None
            baseline = open_selected_report(stack, scope['baseline'], "--baseline") if scope['baseline'] else None
            audit = AuditWorkspace(stack, grant) if scope['mode'] == 'audit' else None
            if args.run_audit:
                if audit is None:
                    raise ValueError("--run-audit requires an audit grant")
                grant.check()
                print(json.dumps(audit.run(policy, baseline.load() if baseline is not None else None)))
                return
        except (KeyError, TypeError, OSError, ValueError) as error:
            parser.exit(1, f"Mettle MCP: {error}\n")
        server_for(policy, grant, current, baseline, audit, stack).run(transport="stdio")


if __name__ == "__main__":
    main()
