# G78 — Dense cross-file pair costs

30 Dec 2026 · Phase 1 · v0.1.73 · **Adopted for G37 and G43**

## Measurement before adoption

Run `python3 -m unittest discover -s tests -p test_g78.py`.
For K sources followed by K execution files, use lowercase three-digit
hex names 000 through 7ff, extending only source zero through fff.
Each line is `curl -o NAME` or `unzip NAME.zip`, then in execution files
`sh NAME` or `sh NAME/x` respectively. Include LF. Fill spare bytes with
# in manifest order up to 262,144 bytes per file and 4,194,304 total.
K=64 reaches all four limits including 128 files and 4,096 targets.
The test runs this largest input through both current correlators.

In a temporary copy of v0.1.72, wrap the module's sorted call on
`pairs.items()` to record its length and sum the lengths of its value
sets before delegating. Check returned length and cap flag. Each executed
target is already distinct within a file and each source index unique
for that target. Thus every add succeeds exactly once and the membership
sum counts successful insertions. Each key creates one set, one sort
entry and one pre-slice row. Both rules gave the same counts.

| K | Old insertions retained | Old sets / sort input / rows | Returned | Capped | New nonempty intersections visited |
|---:|---:|---:|---:|:---:|---:|
| 16 | 524,288 | 256 | 256 | no | 256 |
| 32 | 2,097,152 | 1,024 | 1,000 | yes | 1,001 |
| 64 | 8,388,608 | 4,096 | 1,000 | yes | 1,001 |

Old retention is 2,048 × K² on this family. The old inner source
sorts also consumed K entries per execution target. More generally
a target sourced in S files can contribute at most S × (128 − S)
memberships after suppression. Multiplying by 4,096 gives a loose
16,777,216 ceiling ignoring byte limits. At most 128 × 127 = 16,256
directed file pairs can contribute rows.

## Decision and invariants

Keep one source set per file and the same longest-first literal union.
Equal-length distinct literals cannot both match at the same position.
The regexes, span handling and non-overlap are unchanged. Remove local
sources from each file's distinct execution captures before joining.
This suppresses a target from **every** incoming source regardless of
command order, while leaving other targets eligible. Repetitions and
multiple children under one captured root still count once.

Visit source then execution indices in ascending order. The intersection
size is exactly the old row's `pairs`. Empty intersections emit nothing.
There is no reported grand total. Exactly 1,000 rows is uncapped and
the next nonempty intersection proves overflow. No heap, pair sort or
discarded row dictionaries are needed. Manifest index remapping still
happens after correlation.

At most 1,000 rows survive, with zero retained per-pair sets and one
temporary intersection of at most 4,096 members. On accepted inputs
the disjoint source and eligible execution sets together retain at most
128 × 4,096 memberships plus the separate union and matcher temporaries.
Only the target sort remains (at most 4,096 inputs). The last table
column follows from traversal order. At K=64 each intersection holds
2,048 targets and the two file-set lists hold 264,192 memberships.

Sparse cases can trade extra work for this bound. Up to 16,384 file
combinations may be visited, including disjoint sets, with intersection
work dependent on set sizes and hashing. These counts give no peak RSS,
regex cost or whole-scan latency guarantee.

## Verification and threat-model review

The tests compare complete dense reports with the former set join,
check all 1,000 rows independently at simultaneous limits, exercise
all 16,256 possible directed successes at the join, and cover exact
cap, repeated commands, partial suppression, misses and malformed
literals. G75–G77 retain span, capture and fallback checks.
A separate run against the saved v0.1.72 module matched all v1–v20
mismatch lists and all 64 benign finding lists exactly. Only b04 had
its existing G25 finding. Both benign correlation reports stayed empty.

A workspace author can also supply many distinct sources that eventually
fail validation. Both paths collect all files' targets before rejecting
more than 4,096. G79 queues measurement of that transient cost and
error precedence. No new collection, permissions or enforcement.

[OpenClaw's installer advisory](https://github.com/openclaw/openclaw/security/advisories/GHSA-77hf-7fqf-f227)
describes a missing extraction-size guard on one skill installation path.
[Its QMD advisory](https://github.com/openclaw/openclaw/security/advisories/GHSA-f934-5rqf-xx47)
documents workspace reads beyond the intended memory paths. These
motivate checking resource limits across paths while keeping this study
on synthetic caller-supplied bytes. Neither demonstrates this workload
in the wild.
