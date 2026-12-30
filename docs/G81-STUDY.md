# G81 — Same-file retention on rejected unions

30 Dec 2026 · Phase 1 · v0.1.76 · Observation only

## Measurements on v0.1.75

Run each row separately through scan on CPython 3.12.3 with empty,
temporarily substituted re._cache and re._cache2 dictionaries. Use
successive five-digit lowercase hex targets from 00000, one LF-terminated
command per target. Run G25 (`curl -o NAME`), G29
(`curl -O https://example.invalid/NAME`) and G41 (`unzip NAME.zip`)
separately. No execution lines, findings or pairs. G25 and G29 gave
identical measurements in separate scans.

| Targets per file | Same-file patterns | Target bytes | G25 or G29 chars / string bytes / compiled bytes | G41 chars / string bytes / compiled bytes | Extra union patterns |
|---|---:|---:|---:|---:|---:|
| 2048 + 2048 | 2 | 20,480 | 9,966 / 10,048 / 18,128 | 10,026 / 10,108 / 18,376 | 1 |
| 2048 + 2049 | 2 | 20,485 | 9,975 / 10,057 / 18,192 | 10,035 / 10,117 / 18,440 | 0 |
| 4097 | 1 | 20,485 | 9,768 / 9,809 / 16,520 | 9,798 / 9,839 / 16,644 | 0 |
| 2048 + 2048 + 2048 | 3 | 30,720 | 14,949 / 15,072 / 27,192 | 15,039 / 15,162 / 27,564 | 0 |

Wrap re.compile and record only lengths and shallow sys.getsizeof values
for pattern text and compiled objects with a name or root capture.
Record entry into each correlation block to separate local submissions
from union work. At capacity the additional G37 pattern measured
9,759 / 9,800 / 16,456 and G43 measured 9,789 / 9,830 / 16,580
in the same units. Above capacity only the applicable block refused.
All files remained observed and neither block was partial.

After scan returned and gc.collect() ran, every distinct execution
pattern was still in the combined caches. Count equal pattern text once
across caches. Replay `sh NAME` or `sh NAME/x` lines against the cached
local patterns and compare captured targets including multiplicity.
All targets survived, including the final 2,047 beyond the first excess
in the last row. Target bytes count represented ASCII payload once,
excluding URL prefixes and archive suffixes. They are not additional
allocations to add to object sizes. Factoring changes the representation.
These are small synthetic samples, excluding cache overhead, temporary
storage, allocator residue and caller references. No RSS bound, expiry
time, secure erasure or portability of private cache details is implied.

## Audit and decision

Manifest checks precede reads. File and cumulative byte budgets apply
before inspection, and malformed text fails before matching. Each
applicable matcher collects commands and compiles its distinct local
targets before either correlation starts. The 1,000 match display limit
comes after counting. Both correlators validate their entire observed
input independently before collecting targets. G79 stops insertion on
the first excess before union compilation. Accepted unions run execution
matching and local suppression before the ordered row cap applies.

A no-execution file can therefore incur compilation with no reported
match. Overflow alone cannot justify skipping this work. In each of the
three single-file overflow controls, append execution of 01000, insert
an invalid UTF-8 file at index 1 and supply an independent source and
execution at 2 and 3. The local rule reported one match on the excess
target. Both blocks showed partial coverage [0, 2, 3]. Only the overflowing
block returned invalid_correlation. The other reported one uncapped pair
from 2 to 3. No rule, ordering or cache change. G80's shared-cache
cautions still apply. Duplicate commands can also occupy local lists
before target deduplication. Measure that separately in G82.

## Verification and context

Run `python3 -m unittest discover -s tests -p test_g81.py` for the
scan controls and cache replay (private cache checks on CPython 3.12).
The full suite covers G75–G78 offsets, ordering, counts, suppression
and truncation plus G79 validation precedence and independent failures.
The v1–v20 mismatch lists, all 64 benign finding lists and both
benign correlation reports were identical before and after the VERSION edit.
Only b04 fired once. Both correlation lists were empty.

[VS Code agent security guidance](https://code.visualstudio.com/docs/agents/run/security)
warns that workspace MCP configurations can start after project trust
without another prompt. This motivates reviewing what persists across
workspace boundaries. It provides no evidence of cache access by an
agent or of an exploit here. No new permissions or baseline changes.
