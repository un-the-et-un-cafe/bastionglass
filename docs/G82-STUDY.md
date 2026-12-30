# G82 — Duplicate same-file commands

30 Dec 2026 · Phase 1 · v0.1.77 · Observation only

## Measurements on v0.1.76

On CPython 3.12.3, repeat one ASCII command with LF until another
complete unit would exceed 262,144 bytes. Pad with spaces. Use
`curl -o aa` (G25), `wget https://x/aa` (G29) or `unzip aa` (G41).
For paired rows include an LF-terminated `sh aa` (G41 `sh aa/x`) in
each unit. Run each shape separately through inspect_source and scan
16 identical files under different names (4,194,304 bytes).

| Shape | Commands/file | List bytes | Match bytes | Tuple bytes | Root set bytes | Name/root bytes | Total/file | Commands/scan | Sum of file totals |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| G25 alone | 23,831 | 194,680 | 3,241,016 | 0 | 0 | 0 | 3,435,696 | 381,296 | 54,971,136 |
| G25 paired | 15,420 | 136,632 | 2,097,120 | 0 | 0 | 0 | 2,233,752 | 246,720 | 35,740,032 |
| G29 alone | 14,563 | 121,432 | 1,980,568 | 815,528 | 0 | 626,209 | 3,543,737 | 233,008 | 56,699,792 |
| G29 paired | 10,922 | 95,864 | 1,485,392 | 611,632 | 0 | 469,646 | 2,662,534 | 174,752 | 42,600,544 |
| G41 alone | 29,127 | 246,488 | 3,961,272 | 1,631,112 | 6,291,432 | 1,252,461 | 13,382,765 | 466,032 | 214,124,240 |
| G41 paired | 15,420 | 136,632 | 2,097,120 | 863,520 | 3,330,720 | 663,060 | 7,091,052 | 246,720 | 113,456,832 |

Temporarily wrap the module's sorted lookup. At the local finditer
call inspect downloads or extractions in the caller frame. The set
comprehension has finished but the entire original command list is
still live and unchanged. Sum shallow sys.getsizeof values by column.
Each row entry holds one 136-byte match sharing the decoded file.
G25 captures by span. It retains no parallel list of strings. G29
and G41 each store one 56-byte tuple and one 43-byte string per
command (distinct object identities despite equal values). G41 also
stores one 216-byte singleton set per command. Separately, each
deduplication produced one 216-byte set and a 72-byte sorted list
sharing one target (a new 43-byte capture for G25). Parser tokens and
discarded captures do not accumulate in the command list.

Scan sums describe successive lists. Only one local matcher runs at
a time. Scan keeps observed raw bytes for correlation. The table
excludes source buffers, instrumentation, transient parsing, execution
indexes, regex caches and allocator overhead. These are shape-specific
measurements, neither maximum densities nor process memory bounds.

## Counts, offsets and decision

Commands alone yielded zero matches. Paired counts equal the command
counts above. At both 262,143 and 262,144 bytes, zero-based half-open
command spans for every pair i were [17i, 17i+10), [24i, 24i+17)
and [17i, 17i+8) respectively. G41 uses the cmd capture because the
whole match can include the preceding LF. Reports show 1,000 with
matches_capped true per paired file. Two commands before one execution
select the first, then matching resumes after execution. Discarding
repeated commands by target would lose later matches.

Keep the matchers unchanged. The largest measured component specific
to G41 was the per-command root sets. Review compact storage separately
with explicit directory, stem and earliest-execution controls. No new access, rule,
baseline or threat-model change.

## Verification and context

Run `python3 -m unittest discover -s tests -p test_g82.py` for list
counts, spans, mixed full-scan suppression, one excess invalid byte
and file-size rejection before decoding. G75–G79 cover ordering,
truncation and validation precedence. The before-and-after snapshots matched for v1–v20 mismatch lists,
all 64 benign finding lists and both benign correlation reports across
the VERSION edit. Only b04 fired once and both pair lists were empty.

[VS Code Workspace Trust](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust)
documents repository-controlled tasks and how Restricted Mode limits
automatic execution. This motivates treating command text as untrusted
input. The study executes no fixture commands and establishes no
exploit or evidence of real-world frequency.
