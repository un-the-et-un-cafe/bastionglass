# G79 — Rejected cross-file target costs

30 Dec 2026 · Phase 1 · v0.1.74

## Measurement before the change

On v0.1.73 generate successive five-digit lowercase hexadecimal targets
starting at 00000, 2,048 per file, with a short final file as needed.
Use one LF-terminated `curl -o NAME` (14 bytes) or `unzip NAME.zip`
(16 bytes) per target. At entry to `reject` or `_correlation_rows`,
a temporary Python profile hook read the caller's `len(union)` and
`sum(map(len, sources))`. Both correlators gave these exact counts.

| Targets | Files | Union entries | File-set memberships | Outcome |
|---:|---:|---:|---:|---|
| 4,096 | 2 | 4,096 | 4,096 | accepted, no rows |
| 4,097 | 3 | 4,097 | 4,097 | invalid_correlation |
| 262,144 | 128 | 262,144 | 262,144 | invalid_correlation |

The large inputs used 3,670,016 and 4,194,304 bytes respectively.
Memberships can share strings. These counts measure live set entries,
not distinct allocations, peak RSS, elapsed time or a worst-case input.

## Decision

Check each new target before inserting it into either set, after the
existing full validation pass. A union only grows, so a new target at
capacity proves rejection. Duplicates remain legal, including targets
already seen in another file. This covers explicit outputs, valid remote
names and each parsed extraction root without building a whole file set
first. Keep the execution matcher, local suppression and ordered join intact.

## Results and limits

Repeating the hook one frame above the new insertion helper on rejection
gave 4,096 union entries and 4,096 file-set memberships in **every** row
for both rules. The large cases each skipped 258,047 further targets.
Run `python3 -m unittest discover -s tests -p test_g79.py` to check
the insertion count and boundary cases. The first excess candidate can
still exist as a match or parser temporary. In general each target can
occur in 128 file sets, allowing up to 524,288 source memberships plus
the union, ignoring byte limits. All validated texts are still held.
No secure erasure or whole-process memory limit follows.

The saved v0.1.73 module and this revision agreed on all v1–v20 mismatch
lists, all 64 benign finding lists (only b04 fired once) and both empty
benign correlation reports. The before/after suites include G75–G78
checks for offsets, capture order, counts, local suppression and ordered
truncation. New controls also passed against the saved module for exact
capacity, single-file overflow and both directions of partial scan failure.
A later invalid byte or NUL still yields unsupported_encoding, an oversized
file or total yields file_limit and a non-byte entry yields invalid_correlation.
In scan, an undecodable file leaves coverage [0, 2, 3] in both blocks.
Only the overflowing rule fails. The other still reports indices 2 and 3.

## Rotating audit and grounding

Existing cap tests checked rejection but left transient collection and
combined partial failures unmeasured. The threat model now states both
limits. Accepted inputs still feed source-derived literals into Python's
regex compiler. G80 will measure cache retention across calls. No change
to permissions, reporting fields, baselines or observation scope.

OpenClaw documented [tracking key growth from varying queries](https://github.com/openclaw/openclaw/security/advisories/GHSA-wr6m-jg37-68xh)
and [missing extraction limits on a skill installer path](https://github.com/openclaw/openclaw/security/advisories/GHSA-77hf-7fqf-f227).
These motivate checking distinct-key growth and consistent limits across
branches. Neither establishes exploitation of this synthetic workload.
