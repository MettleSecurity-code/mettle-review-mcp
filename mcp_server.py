"""Read-only stdio MCP server for one explicitly selected local report."""
import argparse
from contextlib import ExitStack
import json

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from typing_extensions import NotRequired, TypedDict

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


class EvidencePage(TypedDict):
    id: str
    evidence_count: int
    sha256: NotRequired[str | None]
    text: NotRequired[str | None]
    next_offset: NotRequired[int | None]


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


def server_for(policy: ReviewPolicy, current: ReportReader, baseline: ReportReader | None):
    server = FastMCP("MettleSecurity review")
    read_only = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)

    def snapshot() -> ReviewSummary:
        report = current.load(verify_evidence=True)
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
        if offset < 0 or not 1 <= limit <= 100:
            raise ValueError("Expected a nonnegative offset and a limit of 1–100")
        rows = current.load()["findings"]
        findings = [
            {"id": row["id"], "title": redact(row["title"]), "fingerprint": row["fingerprint"],
             "confidence": row["confidence"], "severity": row["severity"], "status": row["status"]}
            for row in rows[offset:offset + limit]
        ]
        return {"total": len(rows), "findings": findings}

    @server.tool(annotations=read_only, structured_output=True)
    def finding_evidence(finding_id: str, index: int = 0, offset: int = 0) -> EvidencePage:
        """Read a page of hash-verified sanitized evidence for a finding in the selected report."""
        report = current.load()
        item = next((f for f in report["findings"] if f["id"] == finding_id), None)
        if not item or index < 0 or offset < 0:
            raise ValueError("Invalid finding, evidence index or offset")
        refs = item.get("evidence", [])
        if not refs and index == 0 and offset == 0:
            return {"id": finding_id, "evidence_count": 0}
        if index >= len(refs):
            raise ValueError("Evidence index is outside this finding")
        data = current.evidence_text(refs[index])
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

    return server


def open_selected_report(stack: ExitStack, path: str, option: str) -> ReportReader:
    try:
        reader = stack.enter_context(open_report(path))
        reader.load()
    except (OSError, RuntimeError):
        raise ValueError(f"{option}: report directory unavailable") from None
    except ValueError as error:
        raise ValueError(f"{option}: {error}") from None
    return reader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True)
    parser.add_argument("--baseline")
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
            current = open_selected_report(stack, args.report, "--report")
            baseline = open_selected_report(stack, args.baseline, "--baseline") if args.baseline is not None else None
        except ValueError as error:
            parser.exit(1, f"Mettle MCP: {error}\n")
        server_for(policy, current, baseline).run(transport="stdio")


if __name__ == "__main__":
    main()
