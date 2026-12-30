# G90 — Inline extraction option values

30 Dec 2026 · Phase 1 · v0.1.85 · Observation only

## Measurements before and after adoption

On CPython 3.12.3, prebuild each ASCII command as
`prefix + "a" * (262144 - len(prefix + tail)) + tail` without a newline.
Use `unzip --file=` or `unzip --directory=` as the prefix. Tails start
with one space except for the final basename control. Warm each parser
once, start tracemalloc, retain one _extraction_roots result, read
get_traced_memory()[1] and stop tracing.

| Option | Tail | Value characters | Parser peak bytes v0.1.84 | v0.1.85 | Discarded slice bytes per scan before → after |
|---|---|---:|---:|---:|---:|
| file | ` -f Kit.tar` | 262,120 | 524,602 | 263,699 | 8,389,152 → 0 |
| directory | ` -d Kit` | 262,119 | 524,601 | 263,655 | 8,389,120 → 0 |
| file | ` -l` | 262,128 | 525,002 | 262,833 | 8,389,408 → 0 |
| directory | ` -l` | 262,123 | 524,997 | 262,833 | 8,389,248 → 0 |
| file | `/Kit.tar` | 262,131 | 525,791 | 525,791 | 0 → 0 |

Swap parsers in the same scanner and scan 16 copies under distinct
names with tests/test_g81.py's scan helper (4,194,304 bytes). For each
shape both complete reports agreed excluding observed_at. Each run
passed the exact command to the parser 32 times across G41 and G43.
Multiply sys.getsizeof of the discarded ASCII value (length plus 41
bytes here) by 32. These totals count successive copies. They give
neither whole-scan peak nor RSS. The control still slices the selected
value once per call. Splitting and quote stripping still run in full.

Separately time seven pairs of 32 calls with timeit and time.process_time,
old first in each pair. Median CPU microseconds per call in table order
were 689 → 319, 389 → 323, 868 → 364, 359 → 356 and 841 → 796.
For `unzip --file=Kit.zip` (5,000 calls per batch) the median rose from
3.88 to 4.20 µs. The shared runtime was noisy and wall times varied
in both directions. The decision rests on discarded allocations alone.

## Decision and verification

Adopt two start offsets. Each inline assignment keeps the stripped token
and its prefix length, so even an empty value occupies the slot for
positional, grouped tar f and -- decisions. Those branches only assign
when the archive is absent, with offset zero. Bare tar mode precedes all
inline options. Explicit separate replacements and grouped unzip d reset
the relevant offset only when they consume a value. Thus even arguments
spelled like inline options stay literal. Missing operands leave prior
values intact. No decision before normalization reads the value itself.

List-mode exits and non-extracting tar need neither slice. Normalize
the selected directory first. An invalid or substantive directory
settles the result, while an empty normalized directory falls back to
the archive. At either point slicing uses the original prefix length.

Five tests in tests/test_g90.py exercise those branches, local and split
reports, forbidden discarded slices in both passes at the scan limit
and rejection one byte over the file limit.

A separate differential run compared 62,208 commands. Append four
space-separated words with repetition to each of `tar -x`, `tar` and
`unzip`, using `--file= --file=A.tar --directory= --directory=out
--directory=../x -f -C -xd -xf -l -- B.zip`. All root sets agreed.
Swapping parsers also reproduced every evaluate_corpus mismatch list
for v1–v20, including 15 existing v20 mismatches. Reports for all 64
sorted benign fixtures agreed excluding observed_at, including one
local finding and both correlation blocks.

## Research and rotating audit

[VS Code 1.141](https://code.visualstudio.com/updates/v1_141) describes
filesystem and network limits for supported agent operations.
[The December node-tar advisory](https://advisories.gitlab.com/npm/tar/CVE-2026-161993/)
illustrates how repeated path processing can cost disproportionate CPU.
BastionGlass only observes command text here. It opens no archives,
executes no commands and makes no claim to detect that vulnerability.

The parser strips every split word before checking unzip modes.
`"unzip -l " + '"ab" ' * 52427` fills a file. The 52,427 unused stripped
strings sum to 2,254,361 bytes by sys.getsizeof on this runtime. G91
queues a comparison with on-demand stripping. G90 leaves that loop alone.
