# Formats and extension contract

## Source observation API

`scan(workspace: str, project: str, files: list[str]) -> dict` accepts an explicitly authorized absolute workspace and relative project/file paths. Invalid manifests/boundaries raise `BoundaryError` with a fixed code. Per-file exclusions or read failures make `complete` false; processing can continue within the remaining read budget. No file contents or names are returned. API callers must catch `BoundaryError` and retain only its fixed code; do not forward diagnostic stack traces or argument values.

`bastionglass.scan.v1` contains: suite version, UTC observation time, scope, coverage declarations, runtime observations, manifest fingerprint, per-file records, total bytes read, completeness, candidate finding count and the constant `security_verdict: not_provided`.

A file record contains its **manifest index**, status, and either a fixed rejection reason or SHA-256/byte count/findings. Indices can be mapped locally to the caller's ordered manifest; do not publish that mapping without review. The fingerprint binds project-relative identity and the ordered file list, not a machine identity or absolute workspace. Identical project names/content on different machines can have matching fingerprints.

`complete` covers requested file observations, not complete vulnerability coverage. `candidate_findings` counts matching rule categories across files, not proven vulnerabilities or affected lines. Each category's `matches` caps at 1,000; `matches_capped` declares truncation. File hashing uses SHA-256; this is integrity comparison, not authentication.

Successful reads require both stable descriptor metadata and a byte count equal to the initial file size. An unexpected early EOF returns `incomplete_file_read`, omits the partial hash/findings, and retains consumed bytes in the total read budget. Ordinary short chunks are allowed when their accumulated length reaches the expected size. This consistency check is not an atomic snapshot or protection against every concurrent modification.

## Baseline comparison

`compare_baseline(report, approved_baseline)` requires a baseline object with exactly `manifest_sha256` and `hashes` (ordered SHA-256 strings, one per manifest file). This is an in-memory API, not a loader or trust store. Only pass a report produced by the suite and a separately reviewed baseline. Mismatched/incomplete scopes return `not_comparable`; altered content returns changed indices. The function never writes, signs, approves, creates or updates a baseline.

## Synthetic traffic schema

Top-level exact keys:

```json
{"schema":"bastionglass.traffic.v1","source":"synthetic","events":[]}
```

Each event has exactly:

- `direction`: `in` or `out`
- `transport`: `tls`, `plaintext` or `unknown`
- `destination_policy`: `approved`, `unapproved` or `unknown`
- `bytes`: integer 0..1,073,741,824, not a boolean

No endpoint strings or content fields are accepted. All events are explicitly synthetic. The summary returns aggregate byte/event counts and sets `live_traffic_observed` and `payloads_inspected` to false. A synthetic TLS label does not demonstrate a real handshake, certificate validation or encryption.

Malformed UTF-8/JSON, duplicate keys, nonfinite constants, oversized/deep inputs, extra fields, wrong enums and wrong numeric types are rejected with `invalid_traffic_fixture`. Rejected values are never echoed. There is no XML, archive or packet parser.

## Extension rules

- Keep changes versioned. Incompatible input/output changes require a new schema identifier and migration tests.
- New rules must be deterministic, bounded, reviewable and have benign positive/negative fixtures. Never add a rule that executes the content it inspects.
- Each new data source requires an explicit permission/data-retention design. Do not silently turn the synthetic adapter into a live collector.
- Never place arbitrary input, source text, credential values, URLs, headers or OS error strings into reports.
- An inventory method must not import inspected project code, execute package hooks or shell out to arbitrary commands.
- Changing a default from read-only to mutation, network capture or reporting is a new capability requiring separate owner authorization and a new threat review.

## Dated OpenSSL advisory review

The 2026-12-01 rule reviews **only upstream OpenSSL 3.5** against the 3.5.10 fix named by the November–December 2026 advisories (10, 17 and 24 Nov, plus 1 Dec), cited from the [official 2026-12-01 advisory](https://openssl-library.org/news/secadv/20261201.txt). Thirteen Low-severity issues are fixed in 3.5.10 for the 3.5 series: the twelve from the three November advisories (10 Nov: CVE-2026-88822 QUIC uninitialized stack bytes, CVE-2026-88823 AES-GCM-SIV AAD forgery, CVE-2026-95691 retransmitted QUIC CRYPTO frame use-after-free, CVE-2026-95692 AES-GCM-SIV IV-length out-of-bounds read, CVE-2026-107496 CMS_encrypt() infinite loop; 17 Nov: CVE-2026-35190, CVE-2026-107493, CVE-2026-124709; 24 Nov: CVE-2026-84786 DANE-client NULL dereference, CVE-2026-107494 QUIC connection-ID queue DoS, CVE-2026-121482 CRL-checking CPU DoS, CVE-2026-84785 QUIC fragment-reassembly memory DoS) plus the one new Low issue in the 1 Dec advisory (AES-SIV silently ignoring AAD supplied after the plaintext, CVE-2026-120666). The 1 Dec advisory's three Moderate issues (CVE-2026-120665, CVE-2026-120667, CVE-2026-123780) are 4.x-only and do not affect 3.5, so the highest severity fixed for 3.5 remains Low. OpenSSL 3.5.10 was released 1 Dec 2026 — verified against the primary source, not an aggregator — so the observation carries `upstream_fixed_version_status: "released 2026-12-01"`. The 3.0 fix for the AES-SIV issue is 3.0.24 (premium support customers); other series are deliberately not evaluated by this rule. This supersedes the September CVE-2026-35189 / 3.5.9 rule; the affected code is outside the FIPS module boundary. Other affected upstream series exist but are deliberately not evaluated by this rule.

`openssl_advisory_observation` returns a dated version-review observation, never a proven vulnerability or infection. The runtime source is Python's linked `ssl` library, **not** the `openssl` command-line executable. No command, certificate parsing, network connection, package inspection or exploit is performed. Vendor backports and application exposure remain `unknown`, even when the upstream version is below the fixed boundary.

G70 adds static `pending_advisory` metadata to every OpenSSL record, including unknown inputs. Its `sources` map groups six Low issues by advisory URL. As of `checked_on` 2026-12-30, `announced_fixed_version` 3.5.11 has `release_status` `announced_release_unverified`. The scheduled date cannot promote a release. Even a linked string reporting 3.5.11 proves no release. This watch neither resets snapshot freshness nor changes CLI exits. Read it alongside `status`, which compares only the thirteen issues above. **3.5.10 does not address the six later upstream issues.** See the [vendor review](MAINTENANCE.md#g70-rotating-audit-and-research).

Upstream 3.5 versions below 3.5.10 yield `patch_status_review_required`; 3.5.10+ yield only `no_older_version_flag_for_this_rule`. Other series yield `unknown_series_not_covered`. Missing, vendor-suffixed, prerelease or unparseable version text yields `unknown_unparseable_version`. Parsing is bounded; the raw text is never emitted. `runtime.openssl` now contains a normalized numeric version or `unknown`, rather than the raw library description. Consumers must not depend on the former raw formatting.

The existing CLI returns 1 for a patch-review flag. Unknown statuses remain explicit in JSON and do not independently alter the existing exit-code policy; exit 0 is not an assurance of safety. No host upgrade, automatic remediation or external reporting is enabled. This snapshot requires later human/source review; it is not a live advisory feed.

## Dated SQLite advisory review

The 2026-11-28 rule reviews **only upstream SQLite 3.x** against the 3.54.0 fix named by the October 2026 disclosures (30 Oct 2026) and the 24 Nov 2026 distribution advisories, cited from the [Fedora 43 update notice](https://lwn.net/Articles/1109389/), which lists the full CVE set. The ten library issues are CVE-2026-119371 (stack exhaustion via deeply nested CTEs), CVE-2026-119372 (use-after-free in FTS3 `fts3BestSnippet`), CVE-2026-119373 (heap overflow in FTS5), CVE-2026-119374 (code execution via corrupted FTS5 index), CVE-2026-119375 (information disclosure via undersized WAL page size), CVE-2026-119376 (stack exhaustion via chained COLLATE operators), CVE-2026-119377 (authorization bypass via USING clause in JOINs), CVE-2026-119378 (use-after-free in the R-Tree extension), CVE-2026-119379 (code execution via crafted session changesets) and CVE-2026-119591 (stack exhaustion via VALUES clause with WITH/UNION ALL). Upstream 3.54.1 was released 27 Nov 2026; the 3.54.2 patch cycle had begun the same day.

`sqlite_advisory_observation` returns a dated version-review observation, never a proven vulnerability or infection. The runtime source is the library version linked into Python's `sqlite3` module (`sqlite_version_info`), **not** the `sqlite3` command-line executable and never an opened database. No command, database file, network connection, package inspection or exploit is performed. Vendor backports and application exposure remain `unknown`, even when the upstream version is below the fixed boundary.

CVE-2026-119586 (arbitrary command execution via the CLI shell `.recover` command, which emits attacker-planted dot-commands from database content) is **not** part of this rule: it affects the shell through 3.54.1, and a library version observation cannot assess the shell. It is carried as an explicit `cli_shell_note` stating that the upstream shell fix version was unverified on the evidence date, so a 3.54.0 library is never misread as clearing it.

Upstream 3.x versions below 3.54.0 yield `patch_status_review_required`; 3.54.0+ yield only `no_older_version_flag_for_this_rule`. Other major series yield `unknown_series_not_covered`. Missing, wrongly typed, wrongly sized, negative or oversized version tuples yield `unknown_unparseable_version`. Parsing is bounded; no raw version text is accepted or emitted. `runtime.sqlite` contains a normalized numeric version or `unknown`. Consumers must not depend on any other formatting.

## G73 observation boundary

The [remote-name study](G73-STUDY.md) leaves the fifteen source rules,
G37 correlations and report schemas unchanged. No response headers are
available to source inspection. Findings remain candidates requiring review.

## G74 observation boundary

The remote-name index is local to one matcher invocation. Original download
offsets and non-overlap semantics are preserved. All fifteen source rules,
report fields, candidate classifications, G37 pair counting and input
limits remain unchanged.
