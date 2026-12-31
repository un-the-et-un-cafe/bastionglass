# G97 — Execution literal suffix storage

31 Dec 2026 · Phase 1 · v0.1.92 · Observation only

## Measurements

Compare G96 and offset grouping on CPython 3.12.3 with PYTHONHASHSEED=0.
Use 4,096 names for G37. For G25 use 12,000 shallow or 5,500 nested
names. Shallow names prepend p to the three least-significant-first
base-62 digits in test_g96.targets(False). Nested names follow
test_g97.nested, with a chain of 32 prefixes and five decimal digits
after the longest prefix for the remaining names. Both shapes use
distinct ASCII strings. Compare variants within each row.

Emit one curl -o line per name in generation order. Pad with # to
262,144 bytes. In G25 end the padding with a newline and sh on the
last generated name, without a final newline. In G37 put that command
with a final newline in file two. Time inspect_source or the download
correlator including collection, sorting and reporting, excluding I/O.
For isolated builds use a stable decreasing-length sort.

In a separate traversal mirror G96 grouping and sum sys.getsizeof
for new suffixes down each active stack, counting all sibling lists
held by each ancestor. Take the stack with the largest byte sum.
Exclude identity slices and cached empty and one-character ASCII
strings. Descendants of completed sibling calls are no longer live.
Offset groups retain zero copied suffix strings. They still allocate
lists, keys, common prefixes, escaped fragments and terminal slices.

| Path and shape | Live copies G96 | Live bytes G96 | Builder peak bytes old / new | Caller peak bytes old / new | Builder ms old / new | Caller ms old / new |
|---|---:|---:|---:|---:|---:|---:|
| G37 shallow | 4,163 | 183,105 | 276679 / 85239 | 1008253 / 828022 | 18.36 / 21.04 | 107.27 / 101.37 |
| G37 nested | 130,513 | 8,022,442 | 9327034 / 1305936 | 10204367 / 2183269 | 103.46 / 74.35 | 181.52 / 161.80 |
| G25 shallow | 12,194 | 536,342 | 765343 / 237383 | 3438006 / 3259535 | 95.39 / 82.33 | 439.19 / 463.24 |
| G25 nested | 175,441 | 10,785,514 | 12628810 / 1844640 | 14159343 / 3375643 | 143.85 / 99.45 | 491.06 / 457.02 |

Use median process CPU for five calls after warming each variant,
G96 first, including result equality checks. Trace a separate call
with tracemalloc and retain its return value. Caller regex caches
were warm. Tests overlapped some samples. These host-specific numbers
measure Python allocations and CPU on synthetic inputs. They do not
measure RSS, cold compilation costs or typical workspace performance.

## Decision and verification

Adopt offsets for the lower nested peak. Shallow G37 builder CPU
rose about 15% and shallow G25 caller CPU rose about 5%. No general
speedup is assumed. At each node all members share the consumed
prefix, so removing it from their full common prefix yields exactly
the fragment G96 escaped. The next character or empty key still
selects groups in insertion order. At depth 32 or a singleton only
the unconsumed tails are escaped in the original order.

Both builds emitted identical pattern text and returned identical
reports in all four comparisons, with one G37 pair or one G25 match.

Five tests in tests/test_g97.py check the exact depth stop, ordered
escaped branches and original object reuse, nested archive fallback
and character offsets, malformed and near-miss input at the file cap,
and local suppression at both union caps. They check one byte and one
name over the limits. Frozen corpora, benign fixtures and installed
baselines are untouched.
All 503 tests passed in 273.151 seconds with
`python3 -m unittest discover -s tests` on a standalone rerun. The
first run overlapped benchmarking and failed only the G48 timing
check (2.80 seconds against 2.00). Its threshold is unchanged.

## Research and rotating audit

[VS Code agent sandboxing](https://code.visualstudio.com/docs/agents/run/agent-sandboxing)
describes separate file and network restrictions on terminal commands.
[Anthropic's worktree advisory](https://github.com/anthropics/claude-code/security/advisories/GHSA-q5hj-mxqh-vv77)
documents how repository metadata could misdirect a trust check before
hooks ran. Workspace text can influence both candidate names and local
resource use. A match establishes neither execution nor filesystem
identity. No advisory detection, telemetry, network call, persistent
name store or enforcement is added.

The four 8 Dec runtime evidence dates are 23 days into the 45-day
window. This checks age only. G72 retains vendor release review.
G76/G77 cover matching equivalence and G96 covers grouping order.
The shared builder in G25/G29/G41 and G37/G43 lacked a direct check
for retained string identity across levels. The new representation
still calls commonprefix on full names at each level. G98 should
measure comparisons of previously consumed characters before changing
that scan.
