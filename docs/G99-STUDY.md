# G99 — Execution regex compilation peak

31 Dec 2026 · Phase 1 · v0.1.94 · Observation only

## Measurements

On CPython 3.12.3, run each synthetic case once in a fresh interpreter
from the repository root. Columns after pattern length are traced bytes.

```sh
for union in False True; do
  for shared in True False; do
    PYTHONPATH=tests PYTHONHASHSEED=0 python3 -c \
      "from test_g99 import measure; print(measure($union, $shared))"
  done
done
```

| Case | Pattern chars | Builder live | Builder peak | Compiler peak | Compiler retained | Peak less retained |
|---|---:|---:|---:|---:|---:|---:|
| G25 shared | 14,203 | 90,612 | 155,786 | 923,357 | 49,821 | 873,536 |
| G25 divergent | 215,755 | 292,164 | 760,361 | 20,230,885 | 1,730,237 | 18,500,648 |
| G37 shared | 13,995 | 89,572 | 154,330 | 915,869 | 49,821 | 866,048 |
| G37 divergent | 210,555 | 286,132 | 743,929 | 19,832,773 | 1,688,221 | 18,144,552 |

Reuse G98's four reversed decimal digits with 48 p characters before
(shared) or after (divergent). G25 has 4,200 curl -o lines, # padding
and a final sh command naming the last target in exactly 262,144 bytes.
This is a byte limit. G37 has 4,096 distinct names in a similarly padded
file and the command in a second file. It reaches the union count limit
but leaves most of the 4 MiB aggregate allowance unused. Both callers
use their own collection and sorting, including equal-length ties.

The standalone helper in tests/test_g99.py clears the study process's
regex caches before scanning. Start tracemalloc at the outer literal
builder after collection and sorting. Read current and peak at entry
to re.compile, including assembly of the complete wrapper. Stop tracing
and collect garbage. Start a new trace for the real cold re.compile
call, read peak on return, then collect and read current with the
compiled object and caches still live. Check warm identity outside
tracing. Each case submitted one execution pattern and reported one
match or pair.

Compiler retained includes cache bookkeeping and measurement overhead.
It excludes the already built pattern string that the cache also keeps.
Builder live includes temporary allocations still present on entry to
the compiler. Peak less retained estimates the excess over the collected
state. It cannot identify individual temporary objects. The separate
peaks cannot be summed into a scan peak. These are single observations,
not RSS, total allocation volume, worst cases or a resource guarantee.

## Decision and verification

Divergent names leave long literals in separate branches. With equal
source sizes within each pair, compiler peak rose about 22-fold while
builder peak stayed below 761,000 bytes. [G80](G80-STUDY.md) measured
retention and excluded this temporary cost. Clearing caches after a
call would come too late to reduce that call's peak. No lower-memory
equivalent compiler or pattern change was demonstrated. Keep the
builder, matching, reports and interpreter cache behavior unchanged.

Five tests check exact file and union rows, one byte and one name over
the limits, escaped near misses, incomplete executions, local suppression
and reuse of the same compiled object across callers. The measurement
helper is opt-in so ordinary tests never purge the shared cache for G99.

All 513 tests passed in 337.064 seconds with
`python3 -m unittest discover -s tests`, including G76 frozen and
benign comparisons. An overlapping earlier run failed only the stale
508-test count in MAINTENANCE.md, corrected before the rerun.
VERSION is the only executable change. Frozen fixtures and installed
baselines are unchanged.

## Research and rotating audit

Claude Code advisories describe [repository settings affecting the trust
dialog](https://github.com/anthropics/claude-code/security/advisories/GHSA-mmgp-wc2j-qcv7)
and [worktree metadata affecting trust](https://github.com/advisories/GHSA-q5hj-mxqh-vv77).
Workspace-controlled text can influence processing before a user runs
a command. Here the measured exposure is local compilation work.
A lexical match establishes neither trust nor execution.

Advisory freshness review found all four runtime observations use
8 December evidence, 23 days old on 31 December, within the 45-day
window. This checks age only. Existing tests cover malformed dates and
days 45 and 46. With today set to 7 December 2026, _snapshot_freshness
also returned advisory_snapshot_current for 8 December 2026 because
negative ages pass the upper-bound check. A clock behind the evidence
date can therefore give misleading assurance. G100 queues that case.
No advisory data, permissions, telemetry or trust boundaries changed.
