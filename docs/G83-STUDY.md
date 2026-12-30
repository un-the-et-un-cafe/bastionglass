# G83 — Archive root storage

30 Dec 2026 · Phase 1 · v0.1.78 · Observation only

## Measurements before and after adoption

Run CPython 3.12.3 separately on v0.1.77 and v0.1.78. Repeat complete
ASCII units with LF and space-pad to MAX_FILE_BYTES (262,144). Use
`unzip aa` alone, the same line followed by `sh aa/x`, or a block of
4,096 lines of `unzip a -d lib/NNNN` with decimal suffixes 0000–4095.
Three whole blocks fit. For each shape run inspect_source once and
scan 16 identical files with different names (MAX_TOTAL_BYTES,
4,194,304). Measure each invocation at entry to _merge_later_executions
with target group root, before consuming executions.

| Shape | Commands/file | Commands/scan | Set bytes/file | Tuple bytes/file | Old total/file | New total/file | Old scan sum | New scan sum |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Alone | 29,127 | 466,032 | 6,291,432 | 1,398,096 | 13,382,765 | 8,489,429 | 214,124,240 | 135,830,864 |
| Paired | 15,420 | 246,720 | 3,330,720 | 740,160 | 7,091,052 | 4,500,492 | 113,456,832 | 72,007,872 |
| 4,096 directories | 12,288 | 196,608 | 2,654,208 | 589,824 | 5,723,512 | 3,659,128 | 91,576,192 | 58,546,048 |

Sum shallow sys.getsizeof for the command list, each 56-byte row,
136-byte match, root container and each root string once by identity.
Each command retained one distinct string object (43 bytes for aa,
49 for lib/NNNN), even with repeated values. List sizes were 246,488,
136,632 and 107,896 bytes respectively. A singleton tuple takes 48
bytes here versus 216 for a set. The count of containers stays the same.
The scan sums cover successive lists. They exclude source buffers,
parser temporaries, any last parser set still in scope, the sorted
union, regexes and caches, execution index, instrumentation and
allocator overhead. These are shape-specific list costs. Peak process
memory, runtime improvement and worst-case density remain unmeasured.

## Decision and verification

Keep the parser shared with G43 unchanged. G41 converts each nonempty
set to a tuple at append time. The parser returns either no root or
one root. Conversion preserves iteration, the only operation on those
containers in both union construction and the G75 merge. Match objects,
command order and multiplicity survive. No interning or additional
lookup table is needed. The execution regex still selects the longest
viable root. With aa and aa/sub, aa/sub/x selects aa/sub while aa/sub
itself can only execute beneath aa. Earlier commands can still consume
a later launch and suppress intervening commands.

Run `python3 -m unittest discover -s tests -p test_g83.py`. Five tests
compare ordered registers and findings over 1,296 four-line sequences
with a Unicode prefix, check nested roots and resume, measure retained
rows, compare 1,000 and 1,001 matches with local suppression and a
third-file control, and reject malformed bytes before parsing. G82
checks every paired offset and total read overflow. G78 and G79 cover
correlation truncation and validation ahead of union rejection.

Serialized before/after snapshots agreed for the three single-file
results, scan file records and archive blocks, v1–v20 mismatch lists,
64 benign finding lists and both benign correlation results. Only b04
had a finding (one G25), with zero benign pairs. No rule, permission,
report schema, baseline or threat boundary changed.

## Research and rotating audit

[OpenClaw's archive resource advisory](https://github.com/openclaw/openclaw/security/advisories/GHSA-h89v-j3x9-8wqj)
describes entry and extracted-byte budgets for ZIP/TAR installation.
G41 observes command text only. Its input limit likewise leaves the
cost of derived objects worth measuring. No archive was opened or
fixture command executed.

The code-path audit found that _normalize_extraction_root slices off
each leading ./ separately. Long runs repeatedly copy the remaining
suffix before storage in both G41 and G43. G84 queues measurement and
equivalence checks for that separate step. No normalization change here.
