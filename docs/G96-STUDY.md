# G96 — Execution literal grouping

31 Dec 2026 · Phase 1 · v0.1.91 · Observation only

## Measurements

Compare G95 with a temporary version of _execution_literals using
collections.defaultdict(list) and indexed append at every grouping
level. Keep commonprefix, insertion order, escaping, singleton handling
and the depth-32 stop identical. Use CPython 3.12.3 and PYTHONHASHSEED=0.

Generate names as in tests/test_g96.py, extending the range for G25.
Shared names start at shared00000. Divergent names encode the index
as three base-62 digits, least significant first. Emit one curl -o
line per name and pad with # to 262,144 bytes. For G37 use the full
4,096-name union and a second file running sh on the last name.
For G25 use 12,000 names and replace the end of the padding with a
newline and the same execution line. The file byte cap applies here,
not the cross-file name cap. Compare variants within rows since name
lengths and padding differ.

Instrument a separate eager run on each input. Sum target counts at
grouping nodes for defaults constructed and subtract the sum of group
counts for defaults discarded. Each new key retains its first list.
Lazy grouping creates only those retained lists. A shared prefix can
be removed in one slice, so its length alone does not predict counts.

| Path and shape | Defaults | Discarded | Builder peak bytes eager / lazy | Builder ms eager / lazy | Caller ms eager / lazy |
|---|---:|---:|---:|---:|---:|
| G37 shared | 16,288 | 11,737 | 292055 / 294639 | 22.30 / 21.76 | 103.90 / 113.03 |
| G37 divergent | 8,696 | 4,286 | 85157 / 86069 | 16.53 / 18.76 | 104.26 / 105.94 |
| G25 shared | 60,000 | 46,666 | 1278864 / 1281968 | 83.43 / 72.73 | 428.30 / 440.15 |
| G25 divergent | 36,000 | 20,094 | 246373 / 238101 | 76.17 / 79.96 | 452.58 / 474.82 |

Measure median process CPU over seven calls after warming each variant,
eager first. Builder timings use names in generator order. Trace one
separate build with tracemalloc retaining the pattern string. Caller
timings include actual target collection and sorting, warm regex cache
and report generation in the G37 correlator or inspect_source for G25.
They exclude workspace I/O. Tests overlapped some samples. These are
host-specific CPU and Python allocation observations. Discarded lists
can be reused immediately and their count does not measure peak RSS.

## Decision and verification

Keep the eager grouping. Removing unused defaults did not consistently
improve caller CPU or reduce traced peak. Both builders emitted identical
pattern text for each ordered input. Both variants returned identical
reports, one pair for each G37 case and one candidate match for each
G25 case. These synthetic inputs do not measure production workloads.

Five tests in tests/test_g96.py pin first-seen branch order and the
empty branch, longer and fallback root offsets after Unicode text,
near misses and malformed paths, all three same-file reports at the
byte limit, and both correlations with local suppression at the union
limit. They also check rejection one byte or one distinct target over.
Only VERSION changed in the executable. Frozen corpora, benign fixtures
and installed baselines are untouched.
All 498 tests passed with `python3 -m unittest discover -s tests` on
a standalone rerun after updating the maintenance count. The first run
overlapped benchmarking and also exceeded the G48 two-second timing
threshold (3.01 seconds). No timing assertion was changed.

## Research and rotating audit

Anthropic's [worktree trust advisory](https://github.com/anthropics/claude-code/security/advisories/GHSA-q5hj-mxqh-vv77)
describes repository metadata misdirecting a trust decision before
hook execution. VS Code's [Workspace Trust guidance](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust)
documents restrictions on agents, tasks and terminals in unfamiliar
workspaces. A matched name cannot establish workspace trust, filesystem
identity or actual execution. This study adds no detection for that
advisory, network access, telemetry or enforcement.

The four runtime snapshots are dated 8 Dec 2026, 23 days into the
45-day window. This age check does not revalidate releases or backports.
G76/G77 already compare factored and flat matching. G96 isolates group
order and resource boundaries across G25/G29/G41 and G37/G43.
All five use the same recursive builder. Parent frames retain suffix
lists while processing descendants. G97 should measure live suffix
storage across nested and shallow inputs before changing representation.
