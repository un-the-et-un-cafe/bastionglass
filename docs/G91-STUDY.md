# G91 — Extraction quote stripping

30 Dec 2026 · Phase 1 · v0.1.86 · Observation only

## Measurements before and after adoption

On CPython 3.12.3 prebuild three 262,144-byte ASCII commands without
newlines and one short control. Use the following expressions in row order.

- Many unused words use `"unzip -l " + '"ab" ' * 52427`.
- One unused word uses `'unzip -l "' + 'a' * 262133 + '"'`.
- Full traversal uses `"unzip aa " + '"ab" ' * 52427`.
- The short control uses `'unzip "Kit.zip"'`.

Warm each _extraction_roots once, start tracemalloc, retain one result,
read get_traced_memory()[1] and stop tracing. Separately measure seven
paired timeit batches, old first, with time.process_time and eight calls
per batch (5,000 for the short control). CPU figures are medians per call.

| Input | Peak bytes v0.1.85 | Peak bytes v0.1.86 | CPU µs before | CPU µs after |
|---|---:|---:|---:|---:|
| Many unused | 2,804,627 | 2,805,096 | 7,192 | 2,177 |
| One unused | 525,007 | 263,033 | 386 | 360 |
| Full traversal | 2,804,627 | 2,804,707 | 37,112 | 43,167 |
| Short control | 1,514 | 1,664 | 4.20 | 4.30 |

Swap parsers in the same scanner using tests/test_g81.py's scan helper
with 16 distinct files per large shape (4,194,304 bytes). Each complete
scan passed the exact command 32 times across G41 and G43. Reports
agreed excluding observed_at.

Count only unused stripped strings after list mode. With sys.getsizeof
the old parser produced 52,427 × 43 = 2,254,361 bytes per call for
the short words, or 72,139,552 bytes per scan. The single long word
cost 262,133 + 41 = 262,174 bytes per call or 8,389,568 per scan.
Both costs fall to zero. These are cumulative object sizes, excluding
allocator overhead, raw words and lists. They do not measure RSS or
scan peak. The old parser replaced raw words as it went, so many small
copies never doubled the live set. The split still dominates that peak.

## Decision and verification

Adopt on-demand stripping for the measured allocation savings. Full
traversal took about 16% more CPU in this run. The helper adds work
per visited word and the shared runtime is noisy. No general speedup
is inferred.

Keep str.split() and replace each accessed word in that same list.
Whitespace still splits inside quotes. Empty words after stripping
still occupy slots. Only the first tar argument can be bare mode.
Separate operands and the first archive after -- are stripped as
literals. Ignored unzip include/exclude arguments advance the index
without inspection. List, pipe and zipinfo modes stop immediately.

Five tests in tests/test_g91.py cover those decisions, malformed words,
local suppression, split reports and untouched tails in both passes
at the scan limit, plus rejection one byte over the file limit.
The G86 list inspection now expects quoted tail words to stay raw.
Its report and boundary assertions remain in place.
The full suite passed all 473 tests with `python3 -m unittest discover -s tests`.

A differential check appended four space-separated words with repetition
to each of `"tar"` and `'unzip'` (including the quotes), drawing from
`'xf' '-xf' '-C' '-f' '-qd' '-i' '-l' '--' '--file=' 'A.zip' '' 'B`.
All 41,472 root sets agreed. Both parsers produced identical mismatch
lists for frozen corpora v1–v20, including 15 existing v20 mismatches.
The 64 sorted benign fixtures produced identical reports excluding
observed_at, including one local finding and both correlation blocks.

## Research and rotating audit

[VS Code's agent sandbox guide](https://code.visualstudio.com/docs/agents/run/agent-sandboxing)
describes restricting terminal file access and network destinations
and granting narrow path exceptions. Even read-only observation of
untrusted workspace text needs resource bounds. This change adds no
permissions, command execution, archive access, network calls or enforcement.

The test coverage audit found that G86 checked eager mutation after
a quoted list flag. It did not distinguish skipped work from identical
output. G91 guards against stripping unused tails. Raw split allocation
remains uncovered by that guard. The first row still builds 52,429
words before reading the flag. G92 queues measurement of incremental
tokenization, including the cost when all words are needed.
