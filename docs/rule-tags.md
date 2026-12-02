# Optional rule tags

Tags describe a rule for discovery and reviewed package selection. They do not change
matching, severity, notifications, response authority, deployment scope or telemetry
readiness. All categories are optional. Older rules without tags remain valid.

```json
{
  "tags": {
    "cloud": ["aws"],
    "service": ["rds", "s3"],
    "tactic": ["TA0009"],
    "other": ["data-leakage", "export", "Finance / PII"]
  }
}
```

- `cloud`: lowercase provider slugs, for example aws, azure, gcp, huawei.
- `service`: lowercase monitored service slugs. A rule can span services; a cross-source
  correlation includes each monitored service. CloudTrail is not automatically added
  to every rule merely because it transports the event.
- `tactic`: MITRE Enterprise tactic IDs. Display names come from the vocabulary;
  tags classify a behavior relevant to investigation, not proof an attacker was present.
- `other`: free-form author-defined text, including spaces. Treat it as plain text in
  rendering; never as HTML, a selector, or a deployment instruction.

Contract: optional object with only these four keys; up to 16 unique trimmed strings
per category, 1–64 characters without control characters. Cloud/service values are
lowercase slugs. Tactic IDs must be in the checked vocabulary. Missing keys, `{}`,
and empty arrays are valid. Source content must be canonical: null, unknown categories, scalar values and duplicate
values (including case-only duplicates) are rejected by catalog lint. The API may
trim and normalize case and deduplicate equivalent inputs before saving. API tactic
validation accepts TAxxxx identifiers for forward compatibility; the catalog and
picker use the reviewed known vocabulary. `scripts/rule_tags.py` validates this content contract. Run it with the taxonomy tests
as a CI check; `scripts/enable-rule-tag-ci.patch` contains the workflow wiring.
The current publishing credential cannot modify workflows, so this patch must be
applied through a credential with GitHub workflow permission. It is not active CI yet.

Filters use OR within a category, AND between categories. Example: service rds OR
dynamodb AND other data-leakage selects database leakage investigation candidates.
No filters means all authorized candidates, including untagged. An explicit Untagged
view identifies candidates with no nonempty tag categories. Free-form other values
use case-insensitive exact matches; display spelling is preserved. Filtering never widens tenant or owner access.
Pagination must preserve filter state and must not imply a filtered page is the total.

Packages freeze exact rule versions and their dependency closure after review. New
matching rules do not automatically join a release, and tag edits create a new version;
existing published versions remain historical. Selection must revalidate access,
version/hash and dependency pins before release preparation.

## Catalog mapping review — 2026-12-02

All 35 runtime detections (001–035) have cloud/service/other metadata. Fixture-only
root test files and reference lists are not runtime detections and are not retagged.
Reference lists retain their existing independent `labels` contract. Per-rule content
versions are incremented to reflect metadata edits; detection conditions and operational
settings are unchanged. Prior immutable Library imports must not be rewritten in place.

MITRE vocabulary checked against the current official Cloud matrix:
https://attack.mitre.org/matrices/enterprise/cloud/ . TA0005 is currently Stealth;
TA0112 is Defense Impairment. The taxonomy is a dated snapshot, not a claim to
permanently track upstream. Future vocabulary updates need review.

| Rules | Tactic classification / rationale |
| --- | --- |
| 001, 003 | TA0001: console use is relevant to valid-account initial access; MFA absence/root alone does not establish compromise |
| 004–007 | TA0003: additional credentials, accounts and roles are persistence mechanisms; ordinary provisioning remains legitimate |
| 008 | TA0002, TA0003: Lambda code changes can establish serverless execution/persistence |
| 009, 010, 029 | TA0004: administrative policy grants/elevation, including correlated compromise evidence |
| 012–015, 022 | TA0112: monitoring/security-tool disruption, not merely hiding activity |
| 016, 017, 020, 023, 030 | TA0006: secret/parameter credential access and login/credential harvesting patterns |
| 031, 032 | TA0010: snapshot restore sharing is an access-transfer mechanism relevant to T1537; sharing is not proof of a copy or malicious recipient |
| 033–035 | TA0009: database export/reads are collection/staging opportunities; destination ownership or completed exfiltration is not established |
| 002, 011, 018, 019, 021, 024–028 | No forced tactic: generic privileged activity, network exposure, broad attribute changes or mixed finding families do not justify one static tactic |

Data leakage discovery uses `other: data-leakage` on 018, 019, 026 and 031–035. A tactic
filter alone is not a complete data leakage coverage measure. RDS selects 019 and
031–033; DynamoDB selects 034–035; combining RDS with data-leakage still includes
019, whose broad logic and response action must be reviewed before adoption.

T1537 reference: https://attack.mitre.org/techniques/T1537/ . Database collection
reference: https://attack.mitre.org/techniques/T1213/006/ . No ATT&CK technique tags
are added; the requested tactic field stores tactic IDs only.

## Observed validation

On 2026-12-02, five repository taxonomy tests passed, plus the existing database
fixture suite (six tests total). Catalog annotations were also checked against the
Principal Engineer's Core candidate in `opencdr-core-rule-tags-20261202.TKfXk8`:
all 35 documents passed its rule schema, normalized tags were identical to catalog
values, and its real filter selected exactly 019/031/032/033 for RDS AND data-leakage
(case-insensitive other). Untagged rules passed an empty filter and did not match an
AWS-tag filter. These are offline domain checks, not deployed API/UI verification.
