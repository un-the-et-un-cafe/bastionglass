# G94 — Repeated execution roots

31 Dec 2026 · Phase 1 · v0.1.89 · Observation only

## Measurements

On CPython 3.12.3 with PYTHONHASHSEED=0, compare G93 with a temporary
variant wrapping the execution group result in sys.intern at the shared
merge and the G43 set comprehension. These inputs contain no downloads.
Use one root or 1,024 distinct roots, each `"r" + str(i).zfill(31)`
starting at zero. Emit one `unzip ROOT.zip\n` per root followed by 5,120
`sh ROOT/run\n` lines cycling through the roots in order. Right-pad with
ASCII spaces to 262,144 bytes. The distinct case has five runs per root
and more extraction commands, so compare variants within each row.

Count group results separately at both sites. Each pass produces 5,120
proper substrings of 73 bytes each by sys.getsizeof, or 373,760 bytes
per file. Across 16 files each pass produces 81,920 strings totaling
5,980,160 bytes. Both shapes therefore cost 11,960,320 cumulative bytes
across G41 and G43. Interning occurs after group extraction and cannot
avoid that allocation. These totals exclude allocator overhead.

Prebuild inputs. For G41 collect match spans from the archive matcher
on decoded text. For G43 call the archive correlator on a one-item
bytes list, including decoding and local suppression. Warm once and
take median process CPU over seven calls. For scans use test_g81.scan
with 16 identical files totaling 4,194,304 bytes, including workspace
setup and cleanup, one CPU run per variant. After timing each case,
trace one additional call with tracemalloc retaining the result. Run
G93 first in the same process, allowing regex cache reuse.

| Scope and roots | Peak bytes G93 | Peak bytes intern | CPU ms G93 | CPU ms intern |
|---|---:|---:|---:|---:|
| G41 one | 506,001 | 505,944 | 21.04 | 23.21 |
| G43 one | 266,929 | 266,929 | 20.99 | 20.76 |
| G41 1,024 | 972,034 | 899,460 | 36.75 | 38.29 |
| G43 1,024 | 534,890 | 530,989 | 26.64 | 27.53 |
| Scan one | 8,420,390 | 8,420,936 | 2,177 | 2,428 |
| Scan 1,024 | 10,424,189 | 10,424,138 | 2,306 | 2,579 |

## Decision and verification

Keep G93. The merge dictionary and execution set already retain one
key per equal root in each file. G41 needs the ordered execution spans
even when roots repeat. Interning added about 10% G41 CPU and 12% scan
CPU for one root with negligible peak change. The lower distinct G41
peak came with about 4% more CPU. Distinct scan CPU also rose about
12% with only 51 bytes saved at peak. Peak differences can include cache
and allocator effects. These shared-host samples measure Python allocations,
not RSS or a general performance guarantee. All synthetic executions
are locally sourced, so these scans do not measure retention of large
cross-file result sets.

Both variants returned equal G41 spans, G43 results and synthetic
scan reports excluding observed_at.

Five tests in tests/test_g94.py cover stale and earliest executions,
resumption, case and prefix near misses, malformed paths, suppression
across sources, distinct pair counts and the scan limit plus one byte.
Compared the saved G93 module with the shipped code at equal version.
Frozen v1–v20 mismatch lists agreed exactly, including 15 existing v20
mismatches. The sorted 64 benign .sh/.py files gave equal scan reports
excluding observed_at, including one existing candidate.
All 488 tests passed with `python3 -m unittest discover -s tests`.

## Research and rotating audit

[Anthropic's write-time symlink advisory](https://github.com/anthropics/claude-code/security/advisories/GHSA-5j29-h97v-84ch)
describes workspace changes redirecting writes after a path check.
Its [worktree trust advisory](https://github.com/anthropics/claude-code/security/advisories/GHSA-q5hj-mxqh-vv77)
describes repository metadata affecting whether project hooks run.
Matched names provide no evidence of filesystem identity or actual
execution. This study detects neither issue and adds no archive access,
network calls, permissions or enforcement.

Review of the shared G25/G41 merge and G29 index found that setdefault
constructs an empty list even on hits. The one-root G41 file discards
5,119 such defaults. G95 will measure lazy creation against distinct
targets before considering a change.
