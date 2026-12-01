"""Read exported audit reports and their evidence from an operator-selected directory."""
from collections import Counter
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from report_values import CHECK_STATUSES, CONFIDENCES, MAX_BYTES, SEVERITIES, STATUSES, fail, redact

_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_REFERENCE = re.compile(r"evidence/(?P<owner>MS-[0-9]+|C-[0-9a-f]+)-[0-9]+\.txt")
_DIGEST = re.compile(r"[0-9a-f]{64}")


@contextmanager
def _directory(name, parent_fd=None):
    try:
        fd = os.open(name, _DIRECTORY, dir_fd=parent_fd)
    except OSError:
        raise ValueError("Report or evidence directory unavailable") from None
    try:
        yield fd
    finally:
        os.close(fd)


def _read_file(parent_fd, name, limit, *, reject_hardlinks=False):
    # The size/type checks and the read must refer to the same opened object.
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_size > limit
                    or (reject_hardlinks and info.st_nlink != 1)):
                raise ValueError("Expected a regular audit file within the size limit")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(limit + 1)
        finally:
            os.close(fd)
    except OSError:
        raise ValueError("Report or evidence file unavailable") from None
    if len(data) > limit:
        raise ValueError("Audit file exceeds the size limit")
    return data


def _reference(entry, owner=None):
    if not isinstance(entry, dict):
        raise ValueError("Invalid evidence reference")
    name, sha = entry.get("file"), entry.get("sha256")
    match = _REFERENCE.fullmatch(name) if isinstance(name, str) else None
    if (not match or (owner is not None and match["owner"] != owner)
            or not isinstance(sha, str) or not _DIGEST.fullmatch(sha)):
        raise ValueError("Invalid evidence reference or owner")
    return name.split("/")[1]


def _evidence(root_fd, entry):
    filename = _reference(entry)
    with _directory("evidence", root_fd) as evidence_fd:
        data = _read_file(evidence_fd, filename, MAX_BYTES)
    if not data or hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise ValueError("Evidence integrity check failed")
    return data


def _validate_refs(item):
    refs = item.get("evidence", [])
    if not isinstance(refs, list):
        raise ValueError("Invalid evidence list")
    names = {_reference(ref, item["id"]) for ref in refs}
    if len(names) != len(refs):
        raise ValueError("Duplicate evidence reference")
    return refs


def verify_local_evidence(directory, rows):
    with _directory(Path(directory).resolve(strict=True)) as root_fd:
        for row in rows:
            for entry in _validate_refs(row):
                _evidence(root_fd, entry)


def _strings(value):
    return isinstance(value, list) and all(isinstance(entry, str) for entry in value)


def _validate(report):
    if (not isinstance(report, dict) or report.get("product") != "mettlesecurity"
            or report.get("schema_version") != "1.0" or not isinstance(report.get("scope"), dict)
            or not isinstance(report.get("findings"), list) or not _strings(report.get("coverage_gaps", []))):
        raise ValueError("Expected a MettleSecurity schema 1.0 report")
    scope = report["scope"]
    if (not all(_strings(scope.get(key, [])) for key in ("actions", "resources"))
            or not all(isinstance(scope.get(key, []), list) and all(
                isinstance(target, dict) and all(isinstance(target.get(k), str) for k in ("origin", "path"))
                for target in scope.get(key, [])) for key in ("allowed", "excluded"))):
        raise ValueError("Invalid report scope")
    ids, fingerprints = set(), set()
    for item in report["findings"]:
        if (not isinstance(item, dict) or not isinstance(item.get("id"), str)
                or not re.fullmatch(r"MS-[0-9]+", item["id"]) or item["id"] in ids
                or not isinstance(item.get("fingerprint"), str) or not _DIGEST.fullmatch(item["fingerprint"])
                or item["fingerprint"] in fingerprints or item.get("severity") not in SEVERITIES
                or item.get("confidence") not in CONFIDENCES or item.get("status") not in STATUSES
                or not all(isinstance(item.get(k), str) for k in ("title", "endpoint", "description", "impact", "remediation"))
                or any(item.get(k) is not None and not isinstance(item[k], str) for k in ("file", "cwe"))):
            raise ValueError("Invalid or duplicate finding in report")
        if not _validate_refs(item) and item["confidence"] == "confirmed":
            raise ValueError("Confirmed finding has no evidence")
        ids.add(item["id"])
        fingerprints.add(item["fingerprint"])
    checks = report.get("checks", [])
    if not isinstance(checks, list):
        raise ValueError("Invalid check list")
    check_ids, counts = set(), Counter()
    for check in checks:
        if (not isinstance(check, dict) or not isinstance(check.get("id"), str)
                or not re.fullmatch(r"C-[0-9a-f]+", check["id"]) or check["id"] in check_ids
                or check.get("status") not in CHECK_STATUSES or not _strings(check.get("finding_ids", []))):
            raise ValueError("Invalid or duplicate check in report")
        refs = _validate_refs(check)
        linked = check.get("finding_ids", [])
        if (any(identifier not in ids for identifier in linked)
                or (check["status"] == "finding" and not linked)
                or (check["status"] in ("passed", "finding") and not refs)):
            raise ValueError("Completed check has missing evidence or finding references")
        counts[check["status"]] += 1
        check_ids.add(check["id"])
    if "coverage" not in report:
        return  # v0.3 exports have no structured coverage
    coverage = report["coverage"]
    if (not isinstance(coverage, dict) or type(coverage.get("complete")) is not bool
            or not _strings(coverage.get("issues")) or not isinstance(coverage.get("counts"), dict)
            or type(coverage.get("unresolved_references")) is not int or coverage["unresolved_references"] < 0):
        raise ValueError("Invalid coverage summary")
    totals = coverage["counts"]
    if any(s not in CHECK_STATUSES or type(n) is not int or n < 0 for s, n in totals.items()):
        raise ValueError("Invalid coverage counts")
    if Counter(totals) != counts:
        raise ValueError("Coverage counts disagree with the recorded checks")
    if coverage["complete"] and not coverage["issues"] and (report.get("coverage_gaps") or any(
            f["status"] == "open" and f["confidence"] != "confirmed" for f in report["findings"])):
        raise ValueError("Coverage summary omits outstanding review issues")
    if coverage["complete"] and (not counts or coverage["unresolved_references"]
                                 or any(s not in ("passed", "finding") for s in counts)):
        raise ValueError("Complete coverage requires completed checks")


class ReportReader:
    def __init__(self, root_fd, name):
        self.root_fd = root_fd
        self.name = name

    def load(self, *, verify_evidence=False):
        raw = _read_file(self.root_fd, self.name, 8 * MAX_BYTES)
        try:
            report = json.loads(raw, parse_constant=lambda _: fail("Invalid number in report"))
        except (UnicodeError, ValueError, RecursionError):
            raise ValueError("Invalid report JSON") from None
        _validate(report)
        if verify_evidence:
            for row in report["findings"] + report.get("checks", []):
                for entry in row.get("evidence", []):
                    _evidence(self.root_fd, entry)
        return report

    def evidence_text(self, entry):
        return redact(_evidence(self.root_fd, entry).decode("utf-8"))


@contextmanager
def open_report(path):
    path = Path(path)
    with _directory(path.parent.resolve(strict=True)) as root_fd:
        yield ReportReader(root_fd, path.name)


def load_report(path, *, verify_evidence=False):
    with open_report(path) as reader:
        return reader.load(verify_evidence=verify_evidence)


def checked_text(directory, entry):
    with _directory(Path(directory).resolve(strict=True)) as root_fd:
        return redact(_evidence(root_fd, entry).decode("utf-8"))
