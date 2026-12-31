# G100 — Future advisory evidence dates

31 Dec 2026 · Phase 1 · v0.1.95 · Observation only

## Offline research and rotating audit

Recent reports summarized in [G99](G99-STUDY.md) describe repository
settings and worktree metadata influencing agent trust decisions. The
lesson for advisory reporting is to identify the evidence behind each
claim. A local date comparison can establish only apparent age. This
review used local records and prior knowledge without network access or
vendor revalidation.

The audit traced Python, Expat, OpenSSL and SQLite through
`runtime_observation`, scan output and CLI review. All four ship
8 December 2026 evidence, aged 23 days on 31 December. Before G100,
`_snapshot_freshness("2026-12-08", today=date(2026, 12, 7))` returned
`advisory_snapshot_current`. Only the upper age limit was checked.
The CLI also overlooked unknown dates when deciding whether to request
review. The older stale-exit test left SQLite dependent on the host,
so a SQLite patch flag could mask a broken freshness check.

## Decision and checks

Each component now supplies its date once for display and comparison.
Reject non-string and wrong-length values before parsing and require
a calendar date that round-trips as YYYY-MM-DD. A date ahead of the
local UTC clock leaves freshness unknown. Either the evidence or the
clock could be wrong. The existing unknown label covers both cases.

| UTC observation | Age in days | Freshness suffix | Exit with otherwise clean report |
|---|---:|---|---:|
| 7 Dec 2026 | −1 | date_unknown | 1 |
| 8 Dec 2026 | 0 | current | 0 |
| 22 Jan 2027 | 45 | current | 0 |
| 23 Jan 2027 | 46 | stale | 1 |

Run `python3 -m unittest discover -s tests -p test_g100.py` to reproduce.
Five tests exercise all four runtime rows with controlled UTC dates,
compare patch fields under skew, inject malformed evidence, and check
that a million-character suffix never reaches the parser. The CLI test
uses a synthetic complete scan with version flags cleared and varies
only the last row's freshness. Exit 1 signals review. Scanning still
completes and emits the report.

A separate CLI check scanned a temporary file containing only `pass`
at each table date. With Python 3.12.16, Expat 2.11.0, OpenSSL 3.5.10
and SQLite 3.55.0 simulated, all four reports were complete and all
version flags stayed clear. The exits matched the table.

The clock remains unverified. Skew that leaves an apparent age inside
the window can pass unnoticed. Patch thresholds, coverage, backport
uncertainty, permissions and installed baselines are unchanged. No live
feed, time service, blocking or interception was added.

G12 and G20 still assert current freshness using the real clock. With
unchanged evidence these tests will fail after 22 January even if stale
reporting works correctly. G101 queues that test coverage issue.

## Full verification

All 518 tests passed in 326.527 seconds with
`python3 -m unittest discover -s tests`. An earlier run failed only
the three version assertions still pinned to 0.1.94. The G8 test
update changes its milestone reference only. Adoption remains pending.
