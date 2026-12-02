# Database leakage investigation pack

Version 1. Opt-in content: all five rules ship disabled, with empty response_actions.
This pack detects exposure and access/export requests, not confirmed theft. It adds
no AWS infrastructure, telemetry connectors, response implementations or deployment changes.

| ID | Behavior | Severity / notifications when enabled | Required fields beyond source/API/success |
| --- | --- | --- | --- |
| 031_rds_snapshot_public_restore | Successful public restore permission grant, DB or cluster snapshot | HIGH / yes | requestParameters.attributeName=restore, valuesToAdd containing all |
| 032_rds_snapshot_account_sharing | Successful restore grant to explicit 12-digit account recipients | MEDIUM / no | attributeName=restore, recipient array valuesToAdd |
| 033_rds_export_requested | Successful StartExportTask request | MEDIUM / no | sourceArn, s3BucketName |
| 034_dynamodb_export_requested | Successful ExportTableToPointInTime request | MEDIUM / no | tableArn, s3Bucket |
| 035_dynamodb_scan_observed | Successful Scan of a named table by identified actor | LOW / no | tableName, actor.arn |

Each rule is versioned, has a stable ID, description and analyst playbook. Export
rules deliberately retain approved exports as review signals until the operator
adds scoped exclusions; neither destination ownership nor authorization can be
inferred from a bucket name. Rule 032 deliberately records all explicit recipient
sharing. The engine has no per-array-element approved-account comparison in this
pack. Do not suppress an entire valuesToAdd array because ONE recipient is trusted.

## Prerequisites and adoption

1. Verify CloudTrail management events reach Core in every relevant account/region.
   The inspected Core serverless.yml and regional forwarding template include RDS
   but not aws.dynamodb. DynamoDB needs collector/forwarder changes outside this
   content repository. Test actual receipt before marking coverage ready.
2. For Scan, explicitly enable CloudTrail DynamoDB table DATA events for selected
   sensitive table ARNs, and verify their end-to-end delivery/normalization. Data
   logging has additional cost. Management event ingestion does not imply read coverage.
3. Scope Scan via an added `in` condition on
   `raw_event.detail.requestParameters.tableName`; distinguish approved ETL, backup,
   scheduled reconciliation and parallel scans by principal AND table.
4. For exports, add destination exclusions using exact bucket names/prefixes and
   approved principals together. Missing bucket ownership is unknown. For sharing,
   review every recipient against organization/account inventory.
5. Enable in a lab, confirm retained evidence, then promote exact reviewed versions
   through your existing release workflow. No automatic response is armed here.

Existing 019_rds_snapshot_public overlaps rule 031 for DB snapshots. Upstream 019
also matches attribute changes broadly and includes a response action. Do not enable
both blindly. Review/deactivate that older policy when adopting 031 as its more
precise detection-only replacement; this PR leaves existing rules unchanged.

## Analyst evidence and response

Signals retain actor ARN/account, source IP/user agent, cloud account/region, API,
CloudTrail event ID and complete raw EventBridge event. Raw detail retains original
eventTime, request ID, snapshot/table identifiers, recipient array, export task ARN
or identifier and destination parameters when AWS supplied them. Signal timestamp
is processing time; use raw eventTime for the underlying action. A missing field is
not inferred. Check current resource permissions/task status as a separate read.

Public sharing: review current permissions, sensitivity and legitimate DR workflows;
consider removing unintended restore grants. Exports: inspect completion and S3
access before cancelling jobs or removing access. Read signals: confirm workload
purpose and session before restricting access. Revoking a role, cancelling a backup
or changing DB access can disrupt production and is a separate response decision.

## Correlation, deduplication and boundaries

These are single-event signals: no time window, order dependency, statistical
baseline, byte/row count or correlated alert is claimed. Expected latency is the
CloudTrail/EventBridge/processor delivery latency, with best-effort delivery and no
fixed SLA. Missing source/API/required fields and failed calls do not match.
Repeated events can match repeatedly at the domain evaluator; this pack adds no
durable deduplication. Consumers should use account + region + CloudTrail eventID
for event deduplication, retaining the original evidence. Cross-account snapshot
copy activity can be outside source-account visibility.

Deferred specifications requiring more telemetry/engineering:
- Scan/Query/BatchGetItem burst: count unique calls by account + region + session +
  table in a measured window, exclude approved workloads, and handle late/retried
  events. Call count is not bytes returned. No guessed threshold is shipped.
- Permission change followed by export: requires identity/resource linkage and an
  ordered sequence; existing threshold-count correlation alone does not prove it.
- RDS SQL dumps or bulk SELECT: requires supported DB audit/Activity Streams logs,
  engine-specific normalization and validation. AWS control-plane logs do not
  provide general SQL access visibility.
- Completed export followed by unapproved S3 access: needs task completion evidence,
  bucket ownership enrichment and S3 data events; successful request is insufficient.

## Validation

Use a real Core checkout (requires its `regex` dependency), no AWS credentials:

```sh
OPENCDR_ENGINE_ROOT=/absolute/path/to/opencdr-internal python -m unittest discover -s tests -v
```

The suite uses the actual Core parser, schema validator and signal generator. All
rules are enabled only in memory for positive cases, then checked disabled. Cases
cover positives, service/API mismatches, failures, missing request fields, permission
removals, DB/cluster variants, mixed recipients, repeated/delayed events and evidence
identity. Fixtures are Python objects so recursive JSON loaders cannot mistake them
for runtime rules. It verifies signal evidence, not production alert persistence,
notifications, ingestion, deduplication or real AWS effects. No rule claims tested
runtime coverage until those checks are performed in the intended deployment.

## AWS references

- https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBSnapshotAttribute.html
- https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBClusterSnapshotAttribute.html
- https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_StartExportTask.html
- https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ExportTableToPointInTime.html
- https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/logging-using-cloudtrail.html
- https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/DBActivityStreams.html

### Observed local run — 2026-12-02

Core checkout commit: `1b82f240d67787bdd773270742e0aef3c6313b47`.
Isolated Python 3.14 environment with `regex==2026.11.30`.
`OPENCDR_ENGINE_ROOT=... /private/tmp/opencdr-db-rules-venv/bin/python -m unittest discover -s tests -v`:
one parameterized test covering all five rules and their variants, **OK**.
The repository CI validation script extracted from `.github/workflows/ci.yml`:
**All 42 rule/list documents passed validation**. `git diff --check`: passed.
These are observed offline results, not live deployment validation.
