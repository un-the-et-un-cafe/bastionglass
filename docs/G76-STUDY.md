# G76 — Same-file execution regex costs

30 Dec 2026 · Phase 1 · v0.1.71 · **Adopted for G25, G29/G56 and G41**

## Workload and measurement

Run `python3 -m unittest discover -s tests -p test_g76.py`.
For i from 0 through N−1 append the reversed four decimal digits of i
(zero pad before reversing) to `shared`. Emit N lines of `curl -o NAME`,
`wget https://x/NAME` or `unzip NAME.zip`, then N lines of
`sh shared0000z` (append `/x` for archives). Include each LF.
Reversal spreads the first differing digit across ten choices.
The extra z defeats the delimiter or required slash even for shared0000.

Each real matcher submitted **one** execution pattern to re.compile per
file, before and after. Counts below are measured pattern characters
(G25 and G29, add 30 for G41). Input bytes are 34N, 41N and 38N
respectively. Last columns count logical literal choices at the N failed
shell targets, excluding command recognition and other positions.

| N | Flat chars | Factored chars | Flat choices | Factored ceiling |
|---:|---:|---:|---:|---:|
| 512 | 5,833 | 2,297 | 262,144 | 20,480 |
| 1,024 | 11,465 | 3,905 | 1,048,576 | 40,960 |
| 2,048 | 22,729 | 9,857 | 4,194,304 | 81,920 |
| 4,096 | 45,257 | 13,953 | 16,777,216 | 163,840 |

The flat expression has N distinct four-digit alternatives after the
common prefix. Every miss exhausts them. These are structural counts,
not engine instruction counters or timings. The new expression branches
on at most four digits with at most ten siblings each. Only one sibling
can advance at each level, even when the final boundary fails. The cap
test walks the emitted alternatives, verifies distinct initials and sums
widths along the most expensive path. Padding the largest complete batches
to 262,144 bytes gives G25/G29/G41 respectively 7,710/6,393/6,898 misses
and at most 308,400/255,720/275,920 choices. No match is returned.

## Decision and limits

Keep the existing regex around the literals. Strip each common prefix
once per group and partition remaining suffixes by initial character,
preserving longest-first input order within groups. Only prefixes can
compete. Empty suffixes come last, so a shorter root can still win when
a longer root leaves an invalid child. Noncapturing groups preserve
registers. Escaping stays literal. Download parsing, shell alternatives,
merge order, resume offsets and reporting are unchanged.

Construction was already linear in emitted flat literal length on this
family. Factoring adds grouping and temporary suffix copies, bounded by
32 partition levels before reverting to flat literals to limit parser
recursion. Deeply branching inputs can still incur repeated flat searches.
Nested archive roots can retry the child expression. No general linear
time, peak memory or whole-file latency guarantee follows.

## Verification and rotating audit

Five tests compare against the previous flat builder, including ordered
registers and findings across intervening commands, literal punctuation,
invalid names and nested roots. All v1–v20 mismatch lists and 64 benign
finding lists agreed. Only b04 had its existing G25 candidate. Both
whole-set correlation lists remained empty.

The coverage audit found G37 and G43 exercise 4,096 targets and rejection
above that limit, but their separate flat expressions lack repeated-miss
work budgets across files. G77 queues measurement. No cross-file change.

[Microsoft's OpenClaw analysis](https://www.microsoft.com/en-us/security/blog/2026/02/19/running-openclaw-safely-identity-isolation-runtime-risk/)
describes recurring ingestion of attacker-influenced content and shell
access. This motivates bounding local analysis of untrusted text. The
workload is synthetic and makes no claim about observed exploitation.
