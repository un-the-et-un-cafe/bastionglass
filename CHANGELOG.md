# Changelog

Versions are tagged in git (Jakob's standing rule, 27 Nov 2026): **v0.1.0** = the original release state (4ca0a1f); **v0.1.1** = the hardened state after G1 (boundary), G2 (advisory freshness) and G3 (shell-script coverage); **v0.1.2** = the refreshed advisory snapshot after G4 (below). The in-code VERSION follows the tag.

## Unreleased advisory snapshot refresh (G4) — 2026-11-27

- Re-audited all three snapshot components against current vendor sources; evidence date is now 2026-11-27 on every advisory (snapshot current until 11 Jan 2027 under the 45-day rule).
- Python 3.12.16 confirmed still the newest 3.12 release (25 Oct 2026, python.org; no newer 3.12 release as of 27 Nov 2026); fixed version unchanged.
- Expat fixed version moves 2.9.0 → 2.10.0: libexpat 2.10.0 (released 2 Nov 2026, oss-security announcement) fixes four vulnerabilities — CVE-2026-113351, CVE-2026-115506, CVE-2026-117610, CVE-2026-118370. The Expat advisory source now points at that announcement instead of the Python release page. A 2.9.0 install now correctly requires patch-status review.
- OpenSSL 3.5 fixed version moves 3.5.9 → 3.5.10: the November 2026 advisories (10, 17 and 24 Nov) all name 3.5.10 as the 3.5-series fix; the cited 24 Nov advisory covers CVE-2026-84786, CVE-2026-107494, CVE-2026-121482 and CVE-2026-84785 (all Low severity). The 3.5.10 release is scheduled for 1 Dec 2026 — announced, not yet released on the evidence date — so the observation carries an explicit `upstream_fixed_version_status`. A 3.5.9 install now correctly requires patch-status review. The September CVE-2026-35189 rule is superseded, not deleted silently: it is replaced by the November set in the code, contract and maintenance docs.
- Vendor backports and application exposure remain `unknown` unless evidenced; no capability claims beyond what the tests demonstrate.
- Add three regression tests (evidence dates + new 45-day window, Expat 2.10.0 boundary, November advisory set + malformed 3.5.10 string) and update the tests that pinned the old evidence dates and fixed versions. Suite: 68 tests.
- No network access, writes, enforcement or new permissions; observation only.

## Unreleased shell-script scan coverage — 2026-11-27

- Allow `.sh` and `.bash` source files in the explicit manifest, so agent runner scripts can be covered by the manifest-bound hash baseline and the existing heuristic rules instead of an out-of-band plain hash watch.
- Add five regression tests per the Phase-1 gate: clean `.sh` and `.bash` scans, heuristic detection on shell content, malformed-content rejection, and the per-file size cap. Suite: 65 tests.
- Add docs/MILESTONES.md: the living development tracker (continuous development, same-commit updates, phase gates from docs/ROADMAP.md govern).
- No network access, writes, enforcement or new permissions; observation only.

## Unreleased advisory snapshot freshness — 2026-11-27

- Advisory observations now carry `snapshot_freshness`: an audited snapshot is `advisory_snapshot_current` for 45 days after its evidence date, then reports `advisory_snapshot_stale` (or `advisory_snapshot_date_unknown`); a stale snapshot requires review (CLI exit 1) instead of silently pinning old audited versions.
- Python/Expat series outside the audited set now report `unknown_series_not_covered`, consistent with OpenSSL, instead of implying no version flag.
- Add three regression tests (freshness window boundaries, freshness presence on every advisory, stale-snapshot exit code).
- No network access, writes, new file scope or permissions.

## Unreleased home workspace boundary refinement — 2026-11-26

- Permit an explicitly named workspace at least one level below a home root (for example /home/<user>/workspace); /home, a bare home root, system roots and any dot-component path remain rejected.
- Factor workspace path validation into the pure function `workspace_parts`; component-by-component `O_NOFOLLOW` opens, error codes and exit codes are unchanged.
- Add three regression tests covering accepted home workspaces, home-root and dot-component rejection, and malformed and oversized paths.
- No recursion, network access, writes, new file scope or permissions.

## Unreleased linked OpenSSL advisory review — 2026-10-31

- Add a bounded, dated CVE-2026-35189 upstream 3.5 review, with explicit unknown exposure/backports and uncovered versions.
- Normalize Python-linked OpenSSL version output; never echo raw vendor/private suffixes or substitute a CLI observation.
- Add eight synthetic regression tests. No runtime upgrade, network access, dependency or automatic report.

## Unreleased read-completeness hardening — 2026-10-30

- Reject unexpected early EOF instead of reporting a truncated prefix as a complete file observation.
- Preserve the read budget for rejected partial reads; do not return their hashes or findings.
- Add four regression tests for immediate/partial EOF, normal short chunks and empty files.
- No new file scope, permissions, network access or automatic response.

## 0.1.0 candidate — 2026-10-30

Initial bounded source observation suite, explicit path and resource boundaries, redacted heuristic findings, dated runtime patch-review observations, manifest-bound hash comparison and synthetic traffic-metadata validation. No live traffic monitoring, autonomous updates, automatic reports, remediation or security guarantee.

## Unreleased documentation clarification

- Distinguish current prototype limits from intended comprehensive defense capabilities.
- Add phased detection, enforcement, network visibility and response roadmap with privacy, permission and measurable validation gates.
- No executable changes or newly enabled capabilities.
