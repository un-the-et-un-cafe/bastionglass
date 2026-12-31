# G98 — Execution common-prefix scans

31 Dec 2026 · Phase 1 · v0.1.93 · Observation only

## Measurements

On CPython 3.12.3 with PYTHONHASHSEED=0, compare G97 with a local
variant that takes the same lexicographic minimum and maximum, sets
end to start, advances while end is below the minimum string's length
and both characters agree, then escapes lo[start:end]. If the maximum
ends first after equal characters it would sort first, so the minimum's
length bounds the loop. Group order and terminal cases stay unchanged.

In a separate traversal sum start once per nonterminal node. Each
character before start is already known equal and is compared again
by the commonprefix loop. This excludes the work inside min and max,
which still compare full strings, and excludes singleton and depth-32
leaves. The variant skips all counted comparisons. It also changes
loop overhead and avoids slicing out the full prefix.

Use test_g98.targets in generation order (equal lengths), with 48 p
characters before or after four reversed decimal digits. Emit one
curl -o line per name. For G25 pad 4,200 lines with # and append a
newline, sh on the last name and a final newline to total 262,144
bytes. For G37 pad 4,096 lines to that byte limit and put the same
execution in file two. Time the builder alone and inspect_source or
the download correlator including collection, sorting and reporting.

| Case | Repeated comparisons | Builder ms A | Caller ms A | Builder ms B | Caller ms B |
|---|---:|---:|---:|---:|---:|
| G25 shared | 55,380 | 14.20 / 10.07 | 153.69 / 144.81 | 12.98 / 9.12 | 166.86 / 155.46 |
| G25 divergent | 2,100 | 15.62 / 13.03 | 157.95 / 172.00 | 11.44 / 9.81 | 138.69 / 137.28 |
| G37 shared | 55,380 | 14.42 / 9.77 | 54.41 / 44.38 | 13.42 / 8.95 | 45.14 / 41.71 |
| G37 divergent | 2,100 | 14.18 / 15.19 | 41.97 / 40.32 | 11.74 / 10.16 | 41.60 / 40.10 |

Each cell gives G97 / offset median process CPU over ten paired trials
after one warmup per variant, alternating which runs first. A and B
are separate processes that partially overlapped. Equality checks
ran outside timing. Regex caches were warm. These synthetic results
exclude I/O and cold compilation and do not predict workspace latency.

## Decision and verification

Keep G97. Shared builds improved by about 29–33%, but divergent G25
caller CPU rose about 9% in A and fell about 1% in B. The divergent
G37 builder also changed direction. The evidence does not support a
consistent benefit across shapes. Both variants emitted identical
pattern text and reports in every case, with one G25 match or G37 pair.

Five tests in tests/test_g98.py check escaped branch order, the depth
stop with a consumed prefix, shorter archive fallback with a Unicode
character before the capture and exact report rows, malformed and
near-miss paths at the file cap, and local suppression for both unions.
They include one byte and one name over the respective limits.

All 508 tests passed in 424.318 seconds with
`python3 -m unittest discover -s tests`. An earlier run with stale
test expectations overlapped this run. G76 checked all v1–v20
mismatch lists against flat matching and all 64 benign fixtures.
Only b04 had a finding (one split download), with no cross-file
correlations. The only executable change from G97 is VERSION.
Frozen fixtures and installed baselines are unchanged.

## Research and rotating audit

Anthropic documented [repository settings affecting the trust prompt](https://github.com/anthropics/claude-code/security/advisories/GHSA-mmgp-wc2j-qcv7)
and [worktree metadata redirecting a trust check](https://github.com/advisories/GHSA-q5hj-mxqh-vv77).
Both illustrate why workspace-controlled strings deserve scrutiny
before any command runs. A lexical match establishes neither execution
nor trust. No advisory detector, network access or enforcement is added.

Threat-model review traced workspace names through G25/G29/G41 and
G37/G43. The same 4,096 names require 249,856 input bytes in either
G37 shape, yet divergent names leave a long literal in each branch.
The [threat model](THREAT_MODEL.md) already covers regex retention.
[G80](G80-STUDY.md) excludes temporary compiler storage from its size
figures. G99 should isolate cold compiler peak from builder allocations
and retained pattern bytes. This is a measurement gap, with no claim
of exhaustion or change to cache lifetime.
