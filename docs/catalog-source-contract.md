# Pinned source catalog contract v1

`python3 scripts/export_catalog.py --commit FULL_COMMIT_SHA` writes one JSON
descriptor to stdout. It reads committed Git blobs, not the working tree. The
approved origin is https://github.com/dbnz-io/opencdr-detection-rules; branch names,
abbreviated SHAs and arbitrary repository URLs are rejected. No network, import,
AWS write, or deployment is performed by the exporter.

Top-level fields:

- `schema_version`: `1.0.0`.
- `repository`: the approved repository URL above.
- `commit`: exact lowercase 40-character Git commit SHA.
- `entries`: all regular JSON documents under cloudtrail/, guardduty/,
  correlation/ and lists/, sorted by exact path. Root test stubs are excluded.
- `catalog_sha256`: SHA-256 of the other top-level fields, encoded as UTF-8 JSON
  with sorted object keys, compact separators, and unescaped Unicode.

Each entry contains:

- `kind`: signal, correlation or list.
- `runtime_id`: the document's rule_id or list_id; unique within kind.
- `path`: the exact repository path.
- `upstream_sha256`: SHA-256 of the ORIGINAL Git blob bytes, before JSON decoding.
- `document`: the complete decoded source document. No projection through the
  control-plane draft schema is permitted. Normalized Core paths, raw paths,
  operators, tags, response mappings, enabled and notify values remain intact.
- `dependency_review.references`: explicit list references and positive exact
  signal rule_id references, as `{kind, runtime_id}` objects.
- `dependency_review.dynamic_signal_selection`: unresolved correlation selectors.
  Generic category/actor predicates cannot be converted into guessed dependencies.
  Review the real signal coverage before packaging; do not claim a closed dependency
  set merely because all referenced literal IDs were found.

A source document's `version`, when present, is source metadata. It is not the
customer owner's immutable Library version assigned during import. Retain and
show both identities separately. Runtime revisions are a third identity and must
be read from the target before preparing an application proposal.

## Consumer requirements

The descriptor is discovery evidence, not authority to execute a rule. A backend
must bind it to the approved repository and exact commit, verify actual raw source
bytes and upstream hash, and reject altered/stale entries. Do not trust an uploaded
`document` or descriptor checksum as proof the bytes came from that repository.
Never fetch a URL supplied in a rule description or tag.

Import uses the original Core document as inert versioned content; preserving an
`enabled:true` or response mapping in the artifact must not activate it. Runtime
enable/notify/response effects require their own explicit reviewed plan and current
engine permissions. Source authoring metadata and pinned hashes must survive import,
validation, compilation and release review.

Validate with the destination engine's actual contract, not only catalog identity
checks. Resolve lists and correlations by exact owner Library version/hash pins.
For multi-part imports/releases, keep per-item/per-part receipts: no cross-part
atomicity is implied. Exact request retry uses the same ID/body; an uncertain
outcome must be reconciled before any replacement request.

The current catalog at bcdd16525a27e687ed5c6f481aa6f9604fc3eecf contains 42 entries:
29 signals, 6 correlations and 7 lists. All 35 detection documents are tagged.
021's category-based correlation has dynamic signal selection and is marked as
such. A selected subset can require different dependencies than the complete set.

## Validation

`python3 -m unittest discover -s tests -p test_catalog_export.py -v` runs seven
offline tests using temporary Git repositories. They cover raw source preservation,
response mappings, unchanged committed bytes despite a dirty tree, deterministic
hashes, explicit and unresolved dependencies, root-stub exclusion, full commit/origin
validation, symlink rejection, duplicate IDs/JSON keys and document size limits.

The generated descriptor is deliberately not committed as a `.json` file: current
recursive runtime rule loaders would otherwise attempt to ingest it as a rule.
