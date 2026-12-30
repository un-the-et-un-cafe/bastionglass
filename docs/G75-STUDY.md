# G75 — Explicit-output and archive merge costs

30 Dec 2026 · Phase 1 · v0.1.70

## Measurement before adoption

For G25 repeat `curl -o a https://x/a` N times, then one
`curl -o b https://x/b`, then N copies of `sh b`. For G41 use
`unzip a.zip`, `unzip b.zip` and `sh b/x` respectively. Every line
ends in LF. The single B command puts B in the execution regex.
Without it, the launches would never reach the merge.

In v0.1.69, added the remaining execution count before each slice
and counted each equality (G25) or set membership test (G41) inside
the loop. Both matchers gave the first three rows. The last two old
rows are projections at the largest N fitting this shape. Each of N
misses copies and searches N entries. The final hit copies N and
checks one. New counts follow from N index insertions and N+1 lookups.

| Matcher | N | Bytes | Old references copied | Old target checks | New dictionary operations |
|---|---:|---:|---:|---:|---:|
| G25 / G41 | 512 | 13,846 / 9,740 | 262,656 | 262,145 | 1,025 |
| G25 / G41 | 1,024 | 27,670 / 19,468 | 1,049,600 | 1,048,577 | 2,049 |
| G25 / G41 | 2,048 | 55,318 / 38,924 | 4,196,352 | 4,194,305 | 4,097 |
| G25 projected | 9,708 | 262,138 | 94,254,972 | 94,245,265 | 19,417 |
| G41 projected | 13,796 | 262,136 | 190,343,412 | 190,329,617 | 27,593 |

## Review and decision

Adopted a shared transient execution index. The original regexes still
choose exact names and longest matching roots. A usable explicit directory
takes precedence over the archive stem, a normalized empty directory falls
back to the stem, and invalid directories yield no root. The index uses
only the root captured by the regex, including for nested roots.

G25 compares full download spans. G41 compares the inner cmd span,
excluding the leading separator, and yields the original full match.
Offsets are character positions. Each reversed list exposes its earliest
remaining execution. A start strictly before the command end can be
discarded forever because command ends increase. The earliest surviving
span across eligible targets therefore gives the same first hit and
resume position. Commands starting before that execution ends are skipped.

For D accepted commands (one target each today) and E executions, each
span is stored and reversed once and popped at most once. Expected merge
work is O(D + E) under ordinary dictionary costs, with O(E) index entries.
This excludes variable-length key costs, regex compilation and matching.
No peak-memory reduction or whole-scan runtime guarantee follows.

## Rotating audit and verification

The 256 KiB file, 128 file and 4 MiB total limits bound input. The
1,000-match display cap still counts every match. Cross-file limits
(4,096 names or roots and 1,000 correlations) do not constrain these
same-file loops. No ceiling, reporting field or permission changed.

Run `python3 -m unittest discover -s tests -p test_g75.py`. The tests
compare ordered match registers and findings with the prior suffix logic
on 256 four-line sequences per matcher plus targeted controls. They run
the real near-limit shapes and separately bound hash/equality calls.
Serialized pre-change and post-change v1–v20 mismatch lists agreed
exactly with the [G68 record](VALIDATION.md). All 64 benign finding
lists agreed, including b04's one existing G25 candidate. Both whole-set
correlation lists were empty.

The two-target workload leaves regex construction and failed matching
with many distinct, shared-prefix targets unmeasured. G76 queues that
review. [GitHub's minimatch advisory](https://github.com/advisories/GHSA-3ppc-4f35-3m26)
documents expensive failed glob matches with repeated wildcards.
That separate backtracking mechanism motivates testing misses. These
synthetic cases demonstrate repeated Python suffix work only.
