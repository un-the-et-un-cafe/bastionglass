# G87 — Archive basename storage

30 Dec 2026 · Phase 1 · v0.1.82 · Observation only

## Measurements before and after adoption

On CPython 3.12.3 build an ASCII command without a newline as
`"unzip " + "p" * (262138 - len(tail)) + tail`. Prebuild the archive
argument without the six command characters. Warm each _archive_stem
once, start tracemalloc, retain one result, read get_traced_memory()[1]
and stop tracing. Measure the old discarded string separately with
sys.getsizeof on the first element of archive.rsplit("/", 1) when a
slash is present.

| Tail | Old prefix bytes per call | Old peak bytes | New peak bytes | Old cumulative prefix bytes per scan |
|---|---:|---:|---:|---:|
| /Kit.TAR.GZ | 262,168 | 262,235 | 226 | 8,389,376 |
| / | 262,178 | 262,194 | 60 | 8,389,696 |
| Empty (slashless helper control) | 0 | 262,227 | 262,227 | — |

For each slash case wrap the helper to count calls with each version.
inspect_source at MAX_FILE_BYTES (262,144) called it once. Scanning
16 distinct files at MAX_TOTAL_BYTES (4,194,304) called it 32 times,
once per file in G41 and again in G43. Multiply prefix size by 32 for
the cumulative column. The slice creates zero prefix strings. The old
copies were temporary. Totals include Python string headers and exclude
split lists. These are synthetic helper measurements, with no estimate
of process memory, whole-scan peak or typical speed.

## Decision and verification

Adopt `archive[archive.rfind("/") + 1:]`. A missing separator gives
start zero. Otherwise the slice starts immediately after the last
slash, including at end of string for a trailing slash. This yields
the same final field for empty inputs and repeated separators too.
The original case, lowercased suffix comparison, single suffix removal
and unknown-suffix fallback are unchanged. Explicit usable directories
still take precedence, empty normalized roots fall back to the stem,
and invalid directories or empty stems still yield no root.

Run `python3 -m unittest discover -s tests -p test_g87.py`. Five tests
cover suffixes, malformed names, directory precedence, local suppression,
case-sensitive pairs, slice boundaries across both passes and file limits.

Swapping the v0.1.81 helper and candidate in the same scanner gave
identical file results and complete scan reports for both slash cases
after excluding observed_at. All v1–v20 mismatch lists matched between
versions, including 15 existing v20 mismatches. All 64 benign finding
lists and both correlation reports matched. Only b04 fired once (G25)
and neither correlation produced pairs.

## Research and rotating audit

[OpenClaw’s February 2026 advisory](https://github.com/openclaw/openclaw/security/advisories/GHSA-h89v-j3x9-8wqj)
describes entry and expanded-byte budgets for archive extraction during
install and update. The relevant lesson here is to measure derived work
as well as input bytes. BastionGlass only inspects text. It opens no
archive and runs no fixture command.

G41 keeps matches and root tuples, and G43 adds roots to per-file sets
and a bounded union. Neither needs the discarded prefix. The slashless
control still incurs a full basename lowercase copy before validation.
G88 should measure suffix-only comparison, including Unicode lowercase
expansion and original-string slicing, before considering any change.
