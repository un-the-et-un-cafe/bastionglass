# Reviewed maintenance and compatibility

## Change process

1. Identify a concrete Dot/runtime capability change or official advisory, recording source, date, affected versions, known mitigations and unknowns.
2. Reassess data access, privileges and trust boundaries before designing a check.
3. Add bounded benign fixtures and regression tests; never run a container escape or real malicious payload merely to test this suite.
4. Implement the smallest change. Keep dependencies at zero where practical. Any future dependency needs official provenance, pinning, license review and its own patch process.
5. Conduct independent review and run all existing tests. Recheck redaction and failure paths.
6. Save a verified owner-controlled checkpoint. Adopt only after applicable approvals; rollback to the prior reviewed version if needed.
7. Retire stale advisory assumptions explicitly. Never silently mark a component patched because a version string is newer or a command is absent.

No unattended rule download, generated-code execution, model-driven patching, automatic baseline acceptance or automatic privilege escalation is implemented. Daily research can propose changes; it does not authorize deploying them. Owner pause/stop takes precedence over recovery or scheduled checks.

The [capability roadmap](ROADMAP.md) describes broader future integrations. Each phase must extend this matrix and the threat model before adoption; reviewed evolution is not unrestricted self-modification.

## Compatibility matrix

| Surface | v0 evidence | Required future check |
|---|---|---|
| POSIX descriptor-relative filesystem | Tested in the current workspace — re-verified 28 Nov 2026 (G11): full suite green on this VM, including boundary/race tests | Repeat boundary/race tests after runtime changes |
| Python 3.12+ standard library | Verified 28 Nov 2026 (G11): full suite passes on Python 3.12.3 on this VM (see verification record below); the earlier claim of a newer patch release was wrong for this VM and is removed | Confirm provider backports or a patched environment before untrusted processing |
| Windows filesystem | Not supported by this implementation | Separate handle/reparse-point design and tests; do not weaken checks for compatibility |
| Host kernel/container runtime | Unknown; not inspected | Provider confirmation, not absence of a CLI binary |
| Dot tool/connector requests | Not observed | Provider-supported, authorized telemetry contract |
| Live network payloads | Not observed or captured | Separate privacy/security/legal review and supported capture mechanism |
| Browser TLS/session state | Not inspected | Do not extract cookies or install interception certificates |
| Remote API billing/credits | Not inspected | Separate authorized accounting source |

## Verification record (G11 — 28 Nov 2026)

Runtime observed on this VM at verification time: Python 3.12.3, Expat 2.6.1, SQLite 3.45.1, OpenSSL 3.0.13. Full suite: **122 tests passed** on Python 3.12.3 (`python3 -m unittest discover -s tests`, including seven new compatibility-matrix tests (G11), five new environment-exfiltration rule tests (G13), three new corpus-v3 tests (G14) and five new corpus read-path parity tests (G15)). Corpus evaluations on this runtime: v1 20/20, v2 27/27 and v3 37/37 expectations match, per-rule and overall precision/recall 1.0.

- Python 3.12.3, Expat 2.6.1 and SQLite 3.45.1 all predate their upstream fixed versions (3.12.16, 2.10.0, 3.54.0), so the tool's runtime observation correctly flags each `patch_status_review_required` — the matrix no longer implies a patched runtime.
- The VM links OpenSSL 3.0.13, a series outside the covered 3.5 rule, so the advisory observation correctly reports `unknown_series_not_covered` for it — an honest coverage statement, not a patch verdict. The 3.5-series rule (fixed version 3.5.10, release due 1 Dec 2026) is unaffected.
- The other matrix rows were re-checked, not re-measured: Windows remains unsupported, the host kernel/container runtime remains uninspected, Dot tool/connector requests, live network payloads, browser TLS/session state and remote API billing remain unobserved — no new evidence changes those rows, and none is claimed.

Audit finding (28 Nov 2026, G11 rotating pass — compatibility / advisory freshness): Python 3.12.16 (released 25 Oct 2026) is still the newest 3.12 release, re-checked against the python.org changelog and endoflife.date on 28 Nov 2026 — no new upstream 3.12 release since G4, so no snapshot change is needed; distro advisories since then (AlmaLinux ALSA-2026:98615, 16 Nov 2026; SUSE python312 update) are downstream backports and do not change the upstream boundary. OpenSSL 3.5.10 is still scheduled for release 1 Dec 2026 (1300–1700 UTC); that release remains the G12 trigger. A second staleness source was found and fixed in this run: `docs/ROADMAP.md` still named the current executable v0.1.6 after G10 had already made it v0.1.7 — version lines in docs now have a consistency test (G11) so a missed bump fails the suite instead of going stale silently.

Audit finding (30 Nov 2026, G14 rotating pass — test coverage): all eight rules now have corpus fixtures (v3 defines the G13 env-exfiltration rule's per-rule rates, previously null in v1/v2) and a row in the `docs/AUDIT.md` rule-to-test map; no rule lacks direct tests (96 tests in `test_bastionglass.py`, plus 7 adapter-design, 4 G8-proposal and 7 G11-matrix tests). One staleness item found and fixed in this run: the v2 schema-mismatch test treated a `bastionglass.corpus.v3` manifest as rejected, which would have failed the suite the moment v3 landed — the case is replaced by dedicated v3 mismatch cases, the same staleness class G11/G13 fixed for version lines and rule counts. No vulnerability found. OpenSSL 3.5.10 re-checked 30 Nov 2026: still scheduled 1 Dec 2026 (1300–1700 UTC), G12 trigger unchanged; no snapshot change.

Audit finding (30 Nov 2026, G15 rotating pass — advisory freshness / doc consistency): OpenSSL 3.5.10 still scheduled 1 Dec 2026 (1300–1700 UTC); G12 trigger unchanged, no snapshot change. No new upstream Python 3.12 release since 3.12.16 (25 Oct 2026). Doc version lines re-checked: README's v0.1.0 references are intentional scope labels, not stale versions; the G11 verification record's suite count is updated 117 → 122 for the five new G15 tests, so the count-consistency test passes. No vulnerability found.

Audit finding (28 Nov 2026, G13 rotating pass — code paths): the scan/read/inspect/evaluate paths were re-walked end to end — descriptor-relative opens with `O_NOFOLLOW`, regular-file + single-link checks, before/after `fstat` comparison, per-file and total size accounting, strict UTF-8 rejection, fixed-code errors that never echo untrusted values, and the no-network/no-subprocess invariant (stdlib imports only) all still hold; no vulnerability found. Two staleness items fixed in this run: README.md still said "seven" heuristic rules and "two" patch-review rules after G9/G6 had made it eight rules and four advisories, and `docs/THREAT_MODEL.md` pinned the rule count ("at most seven rule entries") — the count is now de-counted ("at most one entry per rule") so a new rule cannot silently stale it again, same class as the G11 version-line fix. One hardening item queued as G15: `_read_bounded_plain` (corpus reads) does not enforce the single-link (`st_nlink == 1`) or before/after `fstat` change checks that `read_source` applies to scanned project files — acceptable for operator-supplied measurement data, but the parity gap is real and should be closed. OpenSSL 3.5.10 re-checked 28 Nov 2026: still scheduled 1 Dec 2026 (1300–1700 UTC), G12 trigger unchanged.

## Advisory snapshot

The curated rules were re-audited 2026-11-27 (G4) against current vendor sources; SQLite was added 2026-11-28 (G6):

- Python: 3.12.16 is still the newest 3.12 release (released 25 Oct 2026, source-only security release): https://www.python.org/downloads/release/python-31216/ — it discusses compromised-CA distrust (CVE-2026-115557), archive-filter fixes and Expat 2.9.0.
- Expat: 2.10.0 is the current fixed version (released 2 Nov 2026, maintainer announcement): https://seclists.org/oss-sec/2026/q4/469 — it fixes CVE-2026-113351, CVE-2026-115506, CVE-2026-117610 and CVE-2026-118370. A 2.9.0 install now requires patch-status review.
- OpenSSL 3.5: 3.5.10 is the announced fixed version (November 2026 advisories; release scheduled 1 Dec 2026, not yet released on the evidence date): https://openssl-library.org/news/secadv/20261124.txt — the cited advisory covers CVE-2026-84786, CVE-2026-107494, CVE-2026-121482 and CVE-2026-84785. A 3.5.9 install now requires patch-status review.
- SQLite 3.x (added 2026-11-28, G6): 3.54.0 is the upstream fixed version for the October 2026 library CVE batch (disclosed 30 Oct 2026; distro advisories 24 Nov 2026): https://lwn.net/Articles/1109389/ — ten library CVEs (CVE-2026-119371–119379, CVE-2026-119591). CVE-2026-119586 is a CLI-shell `.recover` issue (shell affected through 3.54.1) and is recorded separately, not cleared by the 3.54.0 library boundary. A SQLite below 3.54.0 now requires patch-status review.

The scanner flags an older observed Python 3.12, Expat 2.x, OpenSSL 3.5 or SQLite 3.x version for **patch-status review**. It does not establish exploitability, absence of vendor backports, or compromise. Other Python series are outside this snapshot. Runtime source dates are emitted in each advisory record. The snapshot does not update itself; maintainers must review official releases before relying on it later.

Audit finding (27 Nov 2026): the 45-day freshness window is a staleness backstop, not a currency guarantee — the pre-G4 snapshot was still "current" by the calendar while its Expat and OpenSSL fixed versions were already superseded upstream. A new upstream security release for a covered component triggers a snapshot refresh on its own, before the calendar deadline does.

Audit finding (28 Nov 2026, G6 rotating pass — test coverage / advisory freshness): the snapshot is now mixed-date (SQLite evidence 2026-11-28; the G4 trio 2026-11-27), so each advisory's 45-day freshness is computed from its own evidence date and there is no single snapshot staleness deadline (G4 trio stale 12 Jan 2027; SQLite stale 13 Jan 2027). Two existing tests implicitly assumed a uniform snapshot — one pinned a single evidence date for every advisory, one read the OpenSSL advisory by list position — and were generalized (per-component dates; lookup by component) as part of G6. No new imports beyond stdlib `sqlite3` (version tuple only; no database is opened), and the no-network/no-subprocess invariant still holds (test-enforced).

Audit finding (28 Nov 2026, G9 rotating pass — advisory freshness): a second OpenSSL advisory dated 17 Nov 2026 (https://openssl-library.org/news/secadv/20261117.txt) names three more Low fixes — CVE-2026-35190 (TLS 1.3 key-share out-of-bounds read), CVE-2026-107493 (PEM use-after-free), CVE-2026-124709 (QUIC memory retention) — all also fixed in 3.5.10, so the G4 rule boundary is unchanged and no code change was needed. The 3.5.10 release is scheduled for 1 Dec 2026 (1300–1700 UTC); per the standing rule, that release triggers a snapshot refresh on its own (G12), before the 12 Jan 2027 calendar deadline.

A version update can break project compatibility. Prefer a provider-patched runtime or a reviewed isolated project environment. Never overwrite a managed platform interpreter as an incidental scanner action. Rebuild pinned environments and rerun project tests plus a clean restore before adoption; required downtime is unknown until measured.
