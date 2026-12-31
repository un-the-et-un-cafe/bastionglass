# G95 — Execution span buckets

31 Dec 2026 · Phase 1 · v0.1.90 · Observation only

## Measurements

On CPython 3.12.3 with PYTHONHASHSEED=0, compare G94 with a temporary
variant using collections.defaultdict(list) and indexed append in
_merge_later_executions (G25/G41) and the G29 remote-name merge.
Leave command lookups as get so misses never create buckets.

Use tests/test_g95.py sample with one or 4,096 names from r0000 up.
Emit one command per name, then 4,096 executions cycling in order.
Right-pad with spaces to 262,144 bytes. Scan 16 identical files
(4,194,304 bytes) with test_g81.scan. Compare within rows because
the number and length of source commands vary.

In a separate instrumented pass count keys and sum bucket lengths.
Each matcher indexed 4,096 spans in one or 4,096 buckets. Eager
setdefault builds a list per span and keeps one per key. For one
target that discards 4,095 lists per file or 65,520 per scan.
At 56 bytes per empty list by sys.getsizeof this represents 229,320
and 3,669,120 cumulative bytes respectively. All-distinct files
discard zero lists. Lazy creation discards zero in either case.
These counts describe object construction. Storage can be reused
immediately and the ordered spans remain live in both variants.

Prebuild inputs, warm each matcher once and take median process CPU
over seven calls collecting match regs. Trace a separate matcher call
with tracemalloc, retaining its result. Measure process CPU once per
scan including temporary workspace setup and cleanup. Run eager first
in the same process, allowing regex cache reuse.

| Rule and targets | Peak bytes eager | Peak bytes lazy | File ms eager | File ms lazy | Scan ms eager | Scan ms lazy |
|---|---:|---:|---:|---:|---:|---:|
| G25 one | 381360 | 381488 | 25.63 | 24.94 | 3155.68 | 3177.72 |
| G25 4,096 | 1809212 | 1813652 | 39.89 | 40.98 | 3527.88 | 3657.06 |
| G29 one | 381052 | 381125 | 25.18 | 24.16 | 3199.66 | 3268.92 |
| G29 4,096 | 2038140 | 2045420 | 59.29 | 61.84 | 4575.49 | 4602.77 |
| G41 one | 381531 | 381612 | 43.34 | 41.54 | 3224.99 | 3297.94 |
| G41 4,096 | 2140517 | 2144478 | 88.06 | 103.06 | 4461.61 | 4821.38 |

## Decision and verification

Keep the G94 indexes. Avoiding short-lived lists did not consistently
reduce scan CPU. With 4,096 different names the lazy dictionary must
create every list anyway. Small differences can reflect allocator,
cache and shared-host effects. Other tests overlapped part of the
benchmark. These process CPU samples and Python allocation peaks
do not establish wall-time or RSS guarantees.

Both variants returned identical group offsets and scan reports
apart from observed_at. Each scan had 16 candidate findings.
All commands precede all executions so the first pair spans the
remaining commands. These scans exercise local suppression, not
large cross-file result sets.

Five tests in tests/test_g95.py cover stale spans, earliest qualifying
execution, skipping intervening commands, resumption, near misses,
incomplete paths, exact file and scan limits and one extra byte.
Only VERSION changed in the executable. Frozen corpora, benign
fixtures and installed baselines are untouched.
All 493 tests passed with `python3 -m unittest discover -s tests`.

## Research and rotating audit

Anthropic documented [repository settings affecting workspace trust](https://github.com/anthropics/claude-code/security/advisories/GHSA-mmgp-wc2j-qcv7)
and [symlinks redirecting later writes outside a workspace](https://github.com/anthropics/claude-code/security/advisories/GHSA-vp62-r36r-9xqp).
A source name and later execution text establish neither effective
permissions nor filesystem identity. This study detects neither issue.
It adds no telemetry, network access, enforcement or trust boundary.

All four runtime evidence dates are 8 Dec 2026, 23 days into the
45-day freshness window on the study date. This checks snapshot age
only. Upstream fixes and vendor backports were not reassessed.
Existing G74/G75 tests compare ordered merges with earlier searches.
G95 adds a common repeated and distinct workload across all three
matchers. The separate _execution_literals prefix grouping also
builds a default list per suffix. G96 will measure this recursion
where branch order and shorter-root fallback matter.
