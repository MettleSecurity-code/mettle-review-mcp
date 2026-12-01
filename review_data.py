"""Shared read-only projections of versioned audit reports."""
from collections import defaultdict
import hashlib
import json

from report_values import CONFIDENCES, SEVERITIES


def digest(*parts):
    return hashlib.sha256(json.dumps(parts, ensure_ascii=False, separators=(",", ":"),
                                     sort_keys=True).encode()).hexdigest()


def scope_key(report):
    scope = dict(report["scope"])
    if report.get("project") and scope.get("source_root"):
        scope["source_root"] = report["project"]
    for field in ("allowed", "excluded", "resources", "actions"):
        scope[field] = sorted(scope.get(field, []), key=lambda v: json.dumps(v, sort_keys=True))
    return digest(report.get("project"), report.get("environment"), scope)


def compare_reports(before, after):
    left = {f["fingerprint"]: f for f in before["findings"]}
    right = {f["fingerprint"]: f for f in after["findings"]}
    matches = [(left[k], right[k]) for k in sorted(left.keys() & right.keys())]
    # Older manually recorded findings used the title in their fingerprint.
    # Only match an unambiguous semantic location across the entire pair of reports.
    def anchors(items):
        groups = defaultdict(list)
        for f in items:
            if f.get("cwe") and not f.get("source") and not f.get("tracking_id"):
                groups[(f["cwe"], f.get("file"), f["endpoint"])].append(f)
        return groups
    old, new = anchors(left.values()), anchors(right.values())
    for key in old.keys() & new.keys():
        a, b = old[key], new[key]
        if len(a) == len(b) == 1 and a[0]["fingerprint"] not in right and b[0]["fingerprint"] not in left:
            matches.append((a[0], b[0]))
    old_ids = {a["id"] for a, _ in matches}
    new_ids = {b["id"] for _, b in matches}
    fields = ("severity", "confidence", "status", "description", "impact", "remediation", "title")
    profile = None
    if "checks" in before and "checks" in after:
        old_checks = {c["id"] for c in before["checks"]}
        new_checks = {c["id"] for c in after["checks"]}
        profile = {"added": sorted(new_checks - old_checks), "removed": sorted(old_checks - new_checks)}
    return {"product": "mettlesecurity", "scope_matches": scope_key(before) == scope_key(after),
            "check_profile_changes": profile,
            "new": [f["id"] for f in right.values() if f["id"] not in new_ids],
            "still_present": sorted(new_ids),
            "not_observed": [f["id"] for f in left.values() if f["id"] not in old_ids],
            "changed": [{"before": a["id"], "after": b["id"]} for a, b in sorted(matches, key=lambda p: p[1]["id"])
                        if any(a.get(k) != b.get(k) for k in fields)],
            "limitation": "Not observed does not mean remediated; compare matching scope and controls."}


def decision(findings, coverage, severity="high", require_complete=False, confidence="confirmed"):
    blocking = [f["id"] for f in findings if f["status"] == "open"
                and CONFIDENCES.index(f["confidence"]) <= CONFIDENCES.index(confidence)
                and SEVERITIES.index(f["severity"]) <= SEVERITIES.index(severity)]
    issues = list(coverage["issues"])
    if require_complete and not coverage["complete"] and not issues:
        issues.append("No completed, nonempty check plan")
    return {"product": "mettlesecurity", "passed": not blocking and not (
        require_complete and (not coverage["complete"] or issues)),
        "blocking_findings": blocking, "coverage": coverage, "coverage_issues": issues}


def review(report, baseline=None, severity="high", require_complete=False, confidence="confirmed"):
    coverage = report.get("coverage", {"complete": False, "counts": {},
                          "issues": ["Legacy report has no structured coverage", *report.get("coverage_gaps", [])]})
    result = decision(report["findings"], coverage, severity, require_complete, confidence)
    result["comparison"] = compare_reports(baseline, report) if baseline is not None else None
    result["reasons"] = []
    if result["comparison"] and not result["comparison"]["scope_matches"]:
        result["passed"] = False
        result["reasons"].append("Baseline scope or environment differs")
    if result["blocking_findings"]:
        result["reasons"].append(f"Open findings meet the {severity} severity and {confidence} confidence thresholds")
    if require_complete and (not coverage["complete"] or result["coverage_issues"]):
        result["reasons"].append("Insufficient coverage")
    return result
