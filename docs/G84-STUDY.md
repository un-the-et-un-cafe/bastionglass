# G84 — Extraction directory normalization

30 Dec 2026 · Phase 1 · v0.1.79 · Observation only

## Measurements before and after adoption

Run CPython 3.12.3 separately on v0.1.78 and v0.1.79. Construct
`b"unzip aa -d " + b"./" * 131061 + b"bb\nsh bb/x"` without a final LF.
Run inspect_source once at MAX_FILE_BYTES (262,144), then scan 16
identical files under distinct names at MAX_TOTAL_BYTES (4,194,304).
Wrap _normalize_extraction_root and sum time.process_time deltas around
the original function in each run. Each call received 262,124 characters
and returned bb. Scan made 16 local calls and 16 correlation calls.

| Input | Old slices | New slices | Old suffix characters | New suffix characters | Old CPU s | New CPU s |
|---|---:|---:|---:|---:|---:|---:|
| File | 131,061 | 1 | 17,177,116,782 | 2 | 0.361 | 0.015 |
| Scan | 4,193,952 | 32 | 549,667,737,024 | 64 | 11.445 | 0.491 |

Calculate slice volume from observed calls. For n pairs before bb,
old suffix lengths descend from 2n to 2 in steps of two, totaling
n(n+1). The new slice contains only bb. This is cumulative ASCII
payload, excluding object overhead and all other processing. The
timings are single observations of the helper only. They establish
neither peak memory nor typical end-to-end speedup.

## Decision and verification

Keep rstrip first. After k iterations the old suffix equals the
trimmed string starting at 2k, so startswith at that index makes
the same next decision. An anchored match at the stopping index
skips exactly the slash run previously removed by lstrip. Slice
once there. A Python loop for this second step slowed long slash
runs in preliminary checks. Ten direct calls on 262,122 slashes
followed by bb took 0.0140 CPU seconds with the old helper and
0.0016 with the final compiled slash match (timeit, process_time).

Neither version restarts dot removal after skipping slashes.
Thus `.//./aa` stays invalid, `././//bb//cc///` keeps the interior
double slash and `././` falls back to the archive stem. Identical
suffixes enter unchanged validation. Invalid directories still
return None and prevent fallback. No match or source text changes.

Run `python3 -m unittest discover -s tests -p test_g84.py`. Five tests
compare 9,841 strings of length 0–8 over dot, slash and a with the old
helper, check malformed and explicit paths, and compare ordered match
registers, file records and archive rows for nested roots at 1,000 and
1,001 matches with local suppression and a third-file control. They
also check slice length, full scan calls and validation before parsing.
G78/G79 retain pair truncation and union rejection coverage.

Before/after file results, scan file records and archive blocks agreed
for the measured shape (one G41 match per file, zero pairs). Frozen
v1–v20 mismatch lists, 64 benign finding lists and both benign
correlation results agreed. Only b04 fired once (G25), with no pairs.

## Research and rotating audit

Offline review of the workspace trust and OpenClaw archive resource
examples recorded in G82 and G83 highlights two separate concerns.
Repository tasks can contain untrusted commands, and an input byte
budget alone does not bound derived work to the same size. Here the
cost arises while reading inert text. No command ran and no archive
was opened. No new rule, permission, baseline or threat boundary.

The resource audit found that the parent check builds all components
with `root.split("/")` even for an early parent or an invalid path.
Both passes pay this transient cost before deduplication. G85 queues
measurement and equivalence checks. Component validation is unchanged.
