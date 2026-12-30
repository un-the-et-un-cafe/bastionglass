# G86 — Extraction command tokenization

30 Dec 2026 · Phase 1 · v0.1.81 · Observation only

## Measurements before and after adoption

On CPython 3.12.3 build two ASCII commands without a final newline.

- List mode uses `("unzip -l " + "a " * 131067).ljust(262144)`.
- Quoted operands use `"unzip aa " + '"bb" ' * 52427`.

Wrap _extraction_roots to count calls. Each shape at MAX_FILE_BYTES
produced one call in inspect_source. Scanning 16 copies under distinct
names at MAX_TOTAL_BYTES (4,194,304 bytes) produced 32 calls, once per
file for G41 and again for G43. List mode returns no roots on the first
option. The quoted case visits every operand and returns aa.

Measure the split list and the old stripped comprehension separately
with sys.getsizeof. The split iterator kept the first list live as the
second filled. Each now needs only the split list. Scan totals below
multiply the removed list size by 32 and exclude strings, allocator
overhead outside the list and any other scanner work.

| Command | Tokens per file | Split list bytes | Removed list bytes per file | Cumulative removed list bytes per scan |
|---|---:|---:|---:|---:|
| List mode | 131,069 | 1,142,712 | 1,140,568 | 36,498,176 |
| Quoted operands | 52,429 | 445,176 | 444,376 | 14,220,032 |

Warm each parser once with the prebuilt command. Start tracemalloc,
call the parser once, read get_traced_memory()[1] and stop tracing.
Separately time 32 calls with timeit and time.process_time.

| Command | v0.1.80 peak bytes | v0.1.81 peak bytes | Old CPU s | New CPU s |
|---|---:|---:|---:|---:|
| List mode | 2,283,401 | 1,143,229 | 0.199 | 0.308 |
| Quoted operands | 5,503,193 | 2,804,627 | 1.283 | 1.151 |

Replacing quoted words also releases references to their original
strings incrementally. The indexed loop cost more CPU on dense list
mode. These single parser measurements establish neither typical
speedup nor whole-scan peak memory. The scan totals are cumulative.

## Decision and verification

Adopt in-place stripping for the measured peak reduction. Python's
argument-free split still creates a private list. Replacing one entry
cannot change its length or the next word. Every entry receives the
same strip operation, including words that become empty. Quoting still
does not group words. The entire list is ready before the first parser
branch, so option consumption and early returns remain unchanged.

Run `python3 -m unittest discover -s tests -p test_g86.py`. Five tests
cover Unicode whitespace, mixed quotes, malformed and missing operands,
option order, list modes, offsets, suppression, list reuse and file and
scan boundaries. G84 retains ordered and capped report checks.

Swapping the saved v0.1.80 parser into the current scanner produced
identical file results and scan reports for both shapes after excluding
observed_at. Comparing the two versions also gave identical v1–v20
mismatch lists, 64 benign finding lists and both benign correlation
lists. Only b04 fired once (G25), with no pairs.

## Research and rotating audit

Offline review of VS Code Workspace Trust guidance recorded in G82
and OpenClaw advisory GHSA-h89v-j3x9-8wqj recorded in G83 connects
untrusted repository tasks with resource limits on derived work.
Even inert list-mode text incurs tokenization before rejection.
Advisory freshness was not checked online. No command from a fixture
ran, no archive was opened and the observation boundary is unchanged.

The code-path audit found that _archive_stem keeps only the basename
from rsplit("/", 1), which can also copy a long discarded prefix.
G87 queues measurement of that cost. Basename handling is unchanged.
