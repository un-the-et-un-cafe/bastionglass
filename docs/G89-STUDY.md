# G89 — Extraction short options

30 Dec 2026 · Phase 1 · v0.1.84 · Observation only

## Measurements before and after adoption

On CPython 3.12.3 prebuild two ASCII commands without newlines, each
262,144 bytes. For tar use `"tar -x" + "a" * 262129 + "f Kit.tar"`.
For unzip use `"unzip -l" + "a" * 262136`. The first selects Kit with
the final option letter. The second rejects on the first letter.

Warm each _extraction_roots implementation once per input. Start
tracemalloc, retain one result, read get_traced_memory()[1] and stop.
Separately measure sys.getsizeof on the old option token's [1:] slice.

| Input | Slice characters | Old slice bytes per call | Parser peak bytes before | Parser peak bytes after |
|---|---:|---:|---:|---:|
| tar | 262,131 | 262,172 | 525,831 | 263,659 |
| unzip | 262,137 | 262,178 | 524,955 | 262,793 |

For each input, scan 16 separate copies using tests/test_g81.py's scan
helper, filling MAX_TOTAL_BYTES (4,194,304). Swap the v0.1.83 parser
and candidate into the same scanner, counting calls and checking each
command against the input. Both complete scans per input made 32 calls
(G41 and G43). Reports agreed after removing observed_at.

One slice per call times 32 gives 8,389,504 cumulative bytes for tar
and 8,389,696 for unzip, including string headers. Indexed searches
create zero option-letter slices. The split tokens still allocate.
Cumulative sizes are distinct from peak live storage. These synthetic
inputs establish no whole-scan peak, RSS or speed benefit. Method calls
may cost more on short tokens.

## Decision and verification

Adopt token.find(letter, 1) != -1. For every searched single character
this tests exactly whether it occurs in token[1:], including for Unicode
tokens. No found offset is used. The alphabetic guard, bare tar mode,
exact options, long options and -- stop retain their earlier precedence.
Tar sets extraction on x before testing f, which consumes a following
argument only with no archive yet in the grouped branch. Unzip rejects
l, p or Z before d, x or i can consume an argument. Only d sets the
directory there. Both any calls retain their short-circuit order.

Five tests in tests/test_g89.py cover those decisions, missing arguments,
invalid roots, local and split reports, and both passes at the scan
limit. Instrumented short tokens reject slices and record search starts.
An extra byte triggers the existing file limit.

A separate differential check found identical roots on 28,410 commands.
Enumerate groups of length one through four over xfCt for tar and
lpZdxi for unzip, with repetition. Before the group insert nothing,
A.tar or -d out. After it append nothing, -l Kit.zip, B.zip -C out,
-- A.tar or -f B.tar, separating words with spaces.

Swapping parsers reproduced the same evaluate_corpus mismatch lists
for v1–v20, including 15 existing v20 mismatches. Reports for the 64
sorted benign fixtures matched excluding observed_at, including one
local finding and both correlation blocks.

## Research and rotating audit

[VS Code 1.141 release notes](https://code.visualstudio.com/updates/v1_141)
describe filesystem and network restrictions for supported agent
operations, including locally launched servers. Processing workspace
text still consumes scanner resources even without executing commands.

The adjacent --file= and --directory= branches eagerly copy values.
For example, `"unzip --file=" + "a" * 262128 + " -l"` fills one file
and copies 262,128 characters before list mode discards the archive.
G90 queues measurement of deferred slicing, including overwritten
values and the cost of tracking them. Long options are unchanged here.
