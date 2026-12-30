# G77 — Cross-file execution regex costs

30 Dec 2026 · Phase 1 · v0.1.72 · **Adopted for G37 and G43**

## Workload and measurement

Run `python3 -m unittest discover -s tests -p test_g77.py`.
The test wraps the real execution compiler and iterator. Both versions
submit one union pattern per nonempty target set and scan each file once,
including the source. The multiplier is inside failed matches.

In one file emit N lines of `curl -o NAME` or `unzip NAME.zip`, using
`shared` followed by the reversed zero-padded four digits of 0 through
N−1. In each of 64 other files repeat `sh shared0000z` (append `/x`
for G43) N/64 times. Include every LF. The z defeats the boundary or
slash. Measured pattern lengths below are for G37. Add 30 for G43.

| N | Flat chars | Factored chars | Flat choices | Factored ceiling |
|---:|---:|---:|---:|---:|
| 512 | 5,833 | 2,297 | 262,144 | 20,480 |
| 1,024 | 11,465 | 3,905 | 1,048,576 | 40,960 |
| 2,048 | 22,729 | 9,857 | 4,194,304 | 81,920 |
| 4,096 | 45,257 | 13,953 | 16,777,216 | 163,840 |

Each miss exhausts N flat alternatives. With factoring only one digit
can advance per level, at most ten choices at each of four levels.
These structural counts cover literal choices at the specified shell
positions only. They exclude command recognition, other positions,
compilation and engine optimizations.

## Simultaneous limits

Pad the 4,096-target source to 262,144 bytes. Fill 126 files of 31,206
bytes and one of 204 bytes with as many complete miss lines as fit.
Use # padding throughout. This reaches 128 files and 4,194,304 bytes.
The new test walks the emitted digit branches, checks distinct initials
and sums widths on the widest path. Both scans returned zero matches.

| Rule | Misses | Flat choices (projected) | Factored ceiling |
|---|---:|---:|---:|
| G37 | 262,093 | 1,073,532,928 | 10,483,720 |
| G43 | 231,222 | 947,085,312 | 9,248,880 |

## Decision and verification

Reuse G76's escaped literal builder at the two union sites. Different
initials cannot compete. Longest-first order within a prefix still allows
fallback to a shorter root when the longer one leaves an invalid child.
Noncapturing groups preserve registers. Shell recognition, finditer
non-overlap, same-file suppression, distinct pair counts and sorted
(source, execution) truncation stay intact.

The flat reference and factored runs compare ordered character spans,
captures and full reports, including 64 sources and 64 execution files,
repeated names, nested roots, punctuation and a capped report. The G76
frozen test now also substitutes flat unions in both correlators. It
compares v1–v20 mismatch records and 64 benign finding lists. Only b04
has its existing G25 finding and both benign correlation lists are empty.

The ceiling applies to this miss family. Depth 32 falls back to flat
alternatives, nested roots may retry child matching and grouping uses
temporary strings. No universal runtime or memory bound follows.

## Rotating code-path audit and research

Both correlators accumulate sets for every file pair before sorting
and slicing to 1,000 reports. G78 queues measurement of dense successful
joins and retained entries. No change to that path or data collection.

[StepSecurity's TrojanPony follow-up](https://www.stepsecurity.io/blog/trojanpony-fake-ai-agent-skill-forks-analysis)
found persistent copies of malicious skills. [OpenClaw's installer advisory](https://github.com/openclaw/openclaw/security/advisories/GHSA-77hf-7fqf-f227)
describes missing archive size checks on one extraction path. These
motivate consistent resource checks across untrusted workspace inputs.
Neither report establishes exploitation of this synthetic regex workload.
