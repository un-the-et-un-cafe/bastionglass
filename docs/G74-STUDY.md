# G74 — Remote-name merge cost

30 Dec 2026 · Phase 1 · v0.1.69 · **Adopted for G29/G56**

## Workload and measurement

Repeat the ASCII line `wget https://x/a` N times, then one
`wget https://x/b`, then N lines of `sh b`. Include every final LF.
Both names are collected. Only the B download qualifies, at character
span [17N, 17N + 16). A file with no executions misses the expensive case.

Instrumented v0.1.68 immediately before slicing to sum remaining lengths
and inside the suffix loop to count name comparisons. The first three rows
are observed. The last old row is calculated from N(N+1) and N²+1.
New counts are dictionary operations from the loop structure, one insertion
attempt per execution and one lookup per eligible download.

| N | Bytes | Old references copied | Old comparisons | New dictionary operations |
|---:|---:|---:|---:|---:|
| 512 | 11,281 | 262,656 | 262,145 | 1,025 |
| 1,024 | 22,545 | 1,049,600 | 1,048,577 | 2,049 |
| 2,048 | 45,073 | 4,196,352 | 4,194,305 | 4,097 |
| 11,914 | 262,125 | 141,955,310 | 141,943,397 | 23,829 |

Run `python3 -m unittest discover -s tests -p test_g74.py` for the
real matcher at all four sizes and a separate instrumented hash/equality
budget on the same name distribution. Splitting before the first launch
gives G37 one distinct pair at each size. G37 shares parsing and execution
syntax but uses per-file sets, with no ordered suffix merge.

## Equivalence and limits

The regexes and ordered downloads are unchanged. Reversing each name's
execution spans puts its earliest event last. Download ends increase,
so popping starts strictly before the download end discards only events
already ineligible for every remaining download. The surviving tail is
exactly the first same-name event in the old suffix. Yielding the original
download preserves offsets. Resuming at that event's end skips exactly
the same intervening downloads, including repeated names.

Each span is stored once, reversed once and popped at most once.
Expected merge work is O(D + E) for D downloads and E executions under
ordinary dictionary costs, with O(E) auxiliary storage. This excludes
name hashing by length, regex construction and matching, and other rules.
No claim of linear whole-scan time or lower peak memory.

Compared the old and new ordered spans and findings on all 256 four-line
combinations in the test alphabet plus targeted controls. Before/after
serialized mismatch records were identical for v1–v20 (sets listed in
[Validation](VALIDATION.md), G68). All 64 benign finding lists agreed,
with only b04 firing its existing explicit-output candidate. Both whole-set
correlation reports stayed empty. Manifest hashes agreed.

## Threat model and research

[StepSecurity's December fork analysis](https://www.stepsecurity.io/blog/trojanpony-fake-ai-agent-skill-forks-analysis)
documents persistent copies of untrusted skill content. The stress input
is synthetic. No observed campaign is attributed to this performance case.
Only transient offsets are indexed. Candidate semantics and the G73
limitations on instruction text and saved names remain unchanged.
