# Server reference

## Launch options

| Argument | Behavior |
| --- | --- |
| `--report PATH` | Required. Path to the current MettleSecurity schema 1.0 report. |
| `--baseline PATH` | Optional. Select an earlier report for comparison. |
| `--severity LEVEL` | Minimum blocking severity. In descending order the levels are `critical`, `high`, `medium`, `low`, `info`. Default `high`. |
| `--confidence LEVEL` | Minimum blocking confidence. Levels are `confirmed`, `probable`, `unconfirmed`. Default `probable`. |
| `--require-complete` | Default. Fail the decision for incomplete coverage or outstanding coverage issues. |
| `--allow-incomplete` | Evaluate the findings without blocking on coverage. Coverage gaps are still returned. |

An open finding blocks when it meets both thresholds. The server returns the effective policy with each decision. A mismatch between baseline and current scope or environment also blocks the review. A check-profile change is reported separately.

## Calls

All four tools advertise read-only annotations and an output schema. Successful calls provide structured content. Clients can also read the JSON in the text result.

| Tool | Arguments | Fields to use |
| --- | --- | --- |
| `list_findings` | `offset` defaults to 0. `limit` defaults to 50, range 1–100. | `total` and `findings`. Each row includes `id`, `fingerprint`, `title`, `severity`, `confidence` and `status`. |
| `finding_evidence` | Required `finding_id`. Zero-based `index` and character `offset` default to 0. | `evidence_count`, `text`, `sha256` and `next_offset`. Pages contain up to 8,192 redacted characters. An empty evidence list returns only the ID and count. |
| `review_status` | None | `policy`, `passed`, `blocking_findings`, `coverage`, `coverage_issues` and `reasons`. |
| `compare_audits` | None | `baseline_available` and `comparison`. With no baseline these are `false` and `null`. |

`mettle://review/summary` is an `application/json` resource with the status fields and `comparison`. Comparisons return `scope_matches`, `check_profile_changes`, `new`, `still_present`, `changed` and `not_observed`. Findings are matched by fingerprint, with a fallback for unambiguous older manual findings. Check the recorded scope and coverage when interpreting a disappearance.

## Report and evidence layout

```text
proposed/
  report.json
  evidence/
    MS-001-01.txt
    MS-002-01.txt
    C-88ce0056580d-01.txt
```

The [proposed report](../examples/reports/proposed/report.json) is a complete working example. Its top-level fields include `product` (`mettlesecurity`), `schema_version` (`1.0`), `scope` and `findings`. The `checks` array records the work performed. `coverage` records check counts, outstanding references and issues. Older schema 1.0 exports without structured coverage can be read and return incomplete coverage under the default policy.

Each evidence reference names a capture owned by its finding or check and includes a lowercase SHA-256 digest of the original bytes. The reader limits reports to 16 MiB and individual captures to 2 MiB. Evidence must be a nonempty regular file. Evidence text is decoded as UTF-8 and common credential patterns are redacted before display. The digest still describes the original bytes.

The server checks the selected capture for `finding_evidence` and all referenced current captures for a decision, comparison or summary. It reads baseline metadata for comparisons. A matching digest shows that the bytes match the selected report. Trust in the report's producer is a separate requirement.
