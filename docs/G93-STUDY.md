# G93 — Extraction command spans

31 Dec 2026 · Phase 1 · v0.1.88 · Observation only

## Measurements

On CPython 3.12.3 wrap each ASCII command below in `"x;" + command + "|"`.
Each large file is exactly 262,144 bytes. Unlike [G92](G92-STUDY.md),
the command is a proper substring, so group extraction copies it.

- List mode uses `"unzip -l " + "a" * 262132`.
- Full traversal uses `"unzip aa " + '"ab" ' * 52426 + "ab"`.
- The short control uses `'unzip "Kit.zip"'`.

Prebuild the text and command match. Compare passing `match.group("cmd")`
with passing the source and `*match.span("cmd")`, including argument
preparation in both measurements. Warm once, trace one call retaining
its result with tracemalloc, then measure median process CPU per call
over seven paired timeit batches, G92 first, eight calls per batch
(5,000 for the control).

| Embedded command | Peak bytes G92 | Peak bytes G93 | CPU µs G92 | CPU µs G93 |
|---|---:|---:|---:|---:|
| List mode | 265,020 | 2,866 | 18.59 | 5.82 |
| Full traversal | 264,824 | 2,670 | 75,570 | 76,272 |
| Short control | 2,539 | 2,483 | 7.12 | 7.11 |

Use tests/test_g81.py's scan helper with 16 copies of each large
encoded input in distinct files totaling 4,194,304 bytes. Include
workspace setup and cleanup. Run G92 first, counting parser calls
during one process CPU run and tracing a separate run without the counter.

| Scan input | Peak bytes G92 | Peak bytes G93 | CPU s G92 | CPU s G93 |
|---|---:|---:|---:|---:|
| List mode | 8,677,716 | 8,413,807 | 1.39 | 1.48 |
| Full traversal | 8,670,394 | 8,409,530 | 6.27 | 5.49 |

Each large group spans [2, 262143) and measures 262,182 bytes with
sys.getsizeof. Across G41 and G43, 32 calls per scan previously copied
8,389,824 cumulative bytes of command strings. G93 avoids those copies.
This sum excludes allocator overhead. Peaks measure traced Python
allocations excluding prebuilt inputs. RSS was not measured.

## Decision and verification

Adopt bounded iteration for the lower large-command peaks. List-mode
scan CPU rose about 6% despite the faster isolated parser. Full traversal
cost about 1% more parser CPU even though scan CPU fell in this run.
Single scans on a shared host cannot establish a general speedup.
Whole-file matches can already reuse the source string. Individual
words still allocate, and full traversal still visits every word.

The compiled Unicode word pattern takes character offsets in the
original text. Both passes use the named command bounds, excluding
prefixes and separators. G41 still merges the original matches.
Five tests in tests/test_g93.py cover Unicode offsets and resumption,
separators, missing operands, local suppression and split reports,
and both passes at the scan limit plus one byte over the file limit.
G89–G92 instrumentation forwards the bounds.

Compared with the G92 parser at the same version, frozen v1–v20
mismatch lists agreed exactly, including 15 existing v20 mismatches.
Both synthetic scans and the sorted 64 benign .sh/.py fixtures gave
equal reports excluding observed_at, including one existing benign finding.
All 483 tests passed with `python3 -m unittest discover -s tests`.

## Research and rotating audit

[Anthropic's worktree trust advisory](https://github.com/anthropics/claude-code/security/advisories/GHSA-q5hj-mxqh-vv77)
describes repository metadata bypassing trust confirmation and allowing
project hooks to run. Treat workspace text as untrusted. This change
does not evaluate trust metadata or detect that issue. No execution,
network access, archive access, enforcement or new permissions were added.

The code and coverage review found that G41's merge and G43's execution
set extract a root string per execution even for repeated roots. The
command benchmarks do not measure that cost. G94 queues a study of
repeated execution roots and the trade-off against distinct roots.
