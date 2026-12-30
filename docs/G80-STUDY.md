# G80 — Compiled execution pattern retention

30 Dec 2026 · Phase 1 · v0.1.75 · Observation only

## What survives a call

On CPython 3.12.3, G37 and G43 submit one pattern per accepted nonempty
union to `re.compile`. G25, G29 and G41 do the same per applicable file,
even with no execution. A scan can therefore submit up to 386 dynamic
patterns (3 × 128 + 2), with possible reuse. G79's 4,096 limit applies
to each cross-file union only. A rejected union adds no execution
pattern, but earlier same-file work in a scan can already be cached.

The key contains the regex string and the compiled value exposes it as
`.pattern`. The literal branches encode explicit output paths, remote
basenames without query or fragment, and extraction stems or destination
roots. Escaping and prefix factoring are reversible for these target
sets. Names can themselves be sensitive. The compiler receives neither
the surrounding source nor the execution matches. Identical pattern text
can share one object across same-file and cross-file paths. Equivalent
sets need not produce identical strings because equal-length order can vary.

The interpreter's shared `re._cache` (512 entries) and FIFO `re._cache2`
(256) hold strong references across returns and garbage collection.
There is no time expiry. Eviction, explicit clearing or interpreter exit
can end cache ownership. A FIFO hit bypasses the larger cache's recency
update. Other libraries compete for slots. These private details are
version-specific. BastionGlass has no source-keyed module dictionary,
memoizing decorator or replacement-template cache use. Global rule
objects, validators and the remaining regex calls use fixed expressions.
Per-call sets and join indexes are local. This review covers tool-owned
state and regex caching, excluding caller references, interpreter
internals such as string interning, and allocator residue.

## Repeated calls on v0.1.74

In an isolated probe, clear regex caches after import
and before each rule. For j = 0 through 512, supply one file of 4,096
LF-terminated lines, `curl -o NAME` or `unzip NAME.zip`. NAME is
`f"q{j:03x}{i:03x}"` for i = 0 through 4095. After return call
`gc.collect()`. Filter both caches for the named execution captures,
deduplicate values by identity and sum pattern lengths. No other named
patterns were compiled in these isolated loops. Count the shallow sizes
of strings and compiled objects separately with `sys.getsizeof`.

| Calls | G37 large / FIFO / unique | G37 chars | G43 large / FIFO / unique | G43 chars |
|---:|---:|---:|---:|---:|
| 1 | 1 / 1 / 1 | 9,761 | 1 / 1 / 1 | 9,791 |
| 256 | 256 / 256 / 256 | 2,498,816 | 256 / 256 / 256 | 2,506,496 |
| 257 | 257 / 256 / 257 | 2,508,577 | 257 / 255 / 257 | 2,516,287 |
| 511 | 511 / 256 / 511 | 4,987,871 | 511 / 255 / 511 | 5,003,201 |
| 512 | 512 / 256 / 512 | 4,997,632 | 511 / 256 / 511 | 5,003,201 |
| 513 | 512 / 256 / 512 | 4,997,632 | 511 / 255 / 511 | 5,003,201 |

Repeat j = 512, then reject j = 513 with 4,097 targets. The final
counts and sizes stayed unchanged. G43 also uses a fixed stem validator
that occupies a slot in the larger cache. These are separate runs, not
additive capacities.

| Rule | Distinct targets represented | Original target bytes | String bytes | Compiled bytes |
|---|---:|---:|---:|---:|
| G37 | 2,097,152 | 14,680,064 | 5,018,624 | 8,433,664 |
| G43 | 2,093,056 | 14,651,392 | 5,024,152 | 8,480,556 |

## Simultaneous limits and cost

For j = 0 and 1 pad each NAME on the right with lowercase a until
each complete line occupies 1,024 bytes. Use 32 lines per file across
128 files (4 MiB total, 4,096 targets). Count both cached patterns
after the second call. Each run began with empty caches.

| Rule | Target bytes represented | Pattern chars | Compiled bytes |
|---|---:|---:|---:|
| G37 | 8,314,880 | 8,277,058 | 66,242,736 |
| G43 | 8,298,496 | 8,260,734 | 66,111,912 |

Extrapolating only the target payload at the observed slot counts gives
2,128,609,280 and 2,120,265,728 bytes respectively. We did not fill
the caches with multi-megabyte expressions. These are workload projections,
not maxima or RSS measurements. Object sizes exclude dictionary and key
overhead, temporary compilation storage and any other references.

Time only `re.compile(p)` on the already-built last pattern string
with `time.process_time_ns()`. Take medians of 31 trials for short
targets and three for padded targets, first warm and then clearing
with `re.purge()` outside each cold interval in the probe only.
For this timing pass split both sizes over 128 files of 32 lines.
The short case used j = 0. The padded case used j = 1.

| Rule | Short hit | Short cold | Padded hit | Padded cold |
|---|---:|---:|---:|---:|
| G37 | 1,482 ns | 14.69 ms | 4,436 ns | 5.35 s |
| G43 | 1,482 ns | 14.07 ms | 1,783 ns | 5.59 s |

These local CPU samples exclude rebuilding and hashing a fresh string,
matching and reporting. They are neither end-to-end speedups nor test
thresholds.

## Decision

Keep runtime behavior unchanged. The public compiler has no per-call
cache opt-out on this runtime. Purging would discard unrelated caller
entries and cannot guarantee erasure. Private compiler entry points
would impose implementation dependencies and repeated cold compilation.
For separate trust domains prefer separate short-lived CLI processes.
G81 should measure same-file retention when cross-file validation fails.

## Audit and verification

G77 measured compile submissions and G79 measured live target sets.
Neither checked references after return. Run
`python3 -m unittest discover -s tests -p test_g80.py` for smaller
regressions with isolated cache dictionaries on CPython 3.12. Other
runtimes skip the private-cache observations. The tests check same-file
reuse across all three paths, report minimization, empty and malformed
inputs, repeated capped calls, overflow and eviction with singletons.

The pre/post suites exercise G75–G78 ordering, offsets, pair counts,
local suppression and truncation, plus G79 validation precedence and
independent partial failures in both directions. G76 compares v1–v20
mismatch lists against flat patterns and checks all 64 benign files
(only b04 fires once, both correlation lists empty). The only executable
edit is VERSION. No baseline or permission change.

Anthropic's 2026 [Zero Trust for AI agents](https://resources.anthropic.com/hubfs/Zero%20Trust%20for%20AI%20agents.pdf?hsLang=en#page=28)
discusses credential isolation and ephemeral agents. That motivates
examining state shared between workspace calls. It supplies no evidence
of exploitation or regex-cache behavior in BastionGlass.
