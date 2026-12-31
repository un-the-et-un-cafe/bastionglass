# G92 — Extraction split tails

31 Dec 2026 · Phase 1 · v0.1.87 · Observation only

## Measurements

Repeat [G91](G91-STUDY.md) on CPython 3.12.3. Prebuild these ASCII
commands in row order. Each large command is exactly 262,144 bytes.

- Many unused words use `"unzip -l " + '"ab" ' * 52427`.
- One unused word uses `'unzip -l "' + 'a' * 262133 + '"'`.
- Full traversal uses `"unzip aa " + '"ab" ' * 52427`.
- The short control uses `'unzip "Kit.zip"'`.

Warm each parser once. Trace one call retaining its result and read
tracemalloc.get_traced_memory()[1]. Separately take the median CPU
per call from seven paired timeit batches, G91 first, using
time.process_time with eight calls per batch (5,000 for the control).

| Parser input | Peak bytes G91 | Peak bytes G92 | CPU µs G91 | CPU µs G92 |
|---|---:|---:|---:|---:|
| Many unused | 2,805,096 | 2,838 | 3,273 | 9.72 |
| One unused | 263,033 | 2,838 | 300 | 6.07 |
| Full traversal | 2,804,707 | 2,642 | 41,860 | 54,471 |
| Short control | 1,664 | 2,483 | 4.37 | 6.43 |

Swap only _extraction_roots in the same scanner. Pass 16 copies of
each encoded command to tests/test_g81.py's scan helper as distinct
files totaling 4,194,304 bytes. Measure one process CPU run counting
parser calls and a separate traced run without the counter, G91 first.
These measurements include temporary workspace setup and cleanup.

| Scan input | Peak bytes G91 | Peak bytes G92 | CPU s G91 | CPU s G92 |
|---|---:|---:|---:|---:|
| Many unused | 11,420,831 | 8,413,924 | 2.17 | 2.19 |
| One unused | 8,670,316 | 8,408,609 | 1.38 | 1.18 |
| Full traversal | 11,222,744 | 8,412,306 | 4.83 | 5.00 |

Each scan reached the parser 32 times across G41 and G43. For list
mode sum sys.getsizeof over command.split()[2:] outside timing.
G91 allocated 52,427 × 45 = 2,359,215 bytes of unused raw strings per
call (1,677,664 words and 75,494,880 bytes per scan). The single tail
cost 262,176 bytes per call or 8,389,632 per scan. G92 requests neither
tail. These cumulative sizes exclude lists and allocator overhead.
Full traversal still visits all 52,429 words. Peaks are traced Python
allocations and exclude prebuilt inputs. RSS was not measured.

## Decision and verification

Adopt incremental iteration for the lower peak on all three large
shapes. Parser CPU rose about 30% on full traversal and 47% on the
short control, which also used more memory. Per-word regex matches
and iterator setup cost work. The shared host and single scan timings
limit inference. There is no general scan speedup claim.

Unicode `\S+` yields one raw word at a time. Quotes never group words.
Only the first argument can be bare tar mode. A missing operand leaves
a previous value intact, while a stripped empty word occupies its slot.
Ignored unzip operands consume one raw word. List, pipe and zipinfo
stop immediately. After -- only a missing archive can take one word.

Five tests in tests/test_g92.py cover Unicode boundaries, consumed flags,
malformed and missing values, suppression, split reports and word counts
in both passes at the scan limit plus rejection one byte over the file
limit. G86 now rejects eager splitting. G89–G91 instrument the iterator
to retain their option, slice and unused-tail checks.
All 478 tests passed with `python3 -m unittest discover -s tests`.

Repeating G91's 41,472 four-word comparisons gave identical root sets.
Frozen v1–v20 mismatch lists agreed exactly, including 15 existing v20
mismatches. All three synthetic scans and the sorted 64 benign .sh/.py
fixtures produced equal reports excluding observed_at, including both
correlation blocks and the one existing benign finding.

## Research and rotating audit

The [March 2026 Claude Code advisory](https://github.com/advisories/GHSA-mmgp-wc2j-qcv7)
describes repository settings influencing trust before confirmation.
Treat workspace text as untrusted even during observation. This parser
neither interprets agent settings nor detects that issue. No permissions,
network access, archive access, execution or enforcement were added.

The code-path audit found that both passes still call match.group("cmd")
before parsing. An embedded command can therefore copy a long tail even
when the iterator stops early. The whole-file shapes above do not isolate
that cost. G93 queues a comparison with bounded iteration over source spans.
