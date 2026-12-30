# G85 — Extraction parent-component checks

30 Dec 2026 · Phase 1 · v0.1.80 · Observation only

## Measurements before and after adoption

On CPython 3.12.3, prepend `"unzip aa -d "` to each directory below,
encode as ASCII without a final newline and run inspect_source on the
262,144-byte result. Scan 16 copies under distinct names for 4,194,304
bytes. Wrapping _normalize_extraction_root on v0.1.79 recorded one call
per file inspection and 32 per scan (G41 and G43 each visit every file).

- Terminal parent uses `"aaaa/" + "aa/" * 87375 + ".."`.
- Valid uses `"aa/" * 87377 + "b"`.

Hold one split result per shape for inspection. Count entries and
distinct object identities, then measure the list and sum its string
sizes with sys.getsizeof. All identities within each list were distinct.
The final one-character b can reuse a cached string. Scan rows multiply
these observations by calls and describe cumulative object sizes,
including reused objects. They do not measure simultaneous residency.

| Input | Lists | String references | List bytes | String bytes |
|---|---:|---:|---:|---:|
| Parent file | 1 | 87,377 | 713,272 | 3,757,213 |
| Parent scan | 32 | 2,796,064 | 22,824,704 | 120,230,816 |
| Valid file | 1 | 87,378 | 713,272 | 3,757,253 |
| Valid scan | 32 | 2,796,096 | 22,824,704 | 120,232,096 |

Isolate the old membership expression and the new four comparisons in
one-argument functions with prebuilt roots. Start tracemalloc immediately
before one call, read get_traced_memory()[1] and stop tracing. Separately
time 32 calls with timeit and time.process_time.

| Directory | Old peak bytes | New peak bytes | Old CPU s | New CPU s |
|---|---:|---:|---:|---:|
| Terminal parent | 4,470,429 | 0 | 0.20231 | 0.000016 |
| Valid | 4,470,427 | 0 | 0.14933 | 0.00795 |

Zero means no traced allocation in that probe. Both shapes eliminate
all split lists and component substrings. The suffix check short-circuits
on the terminal parent. These single observations exclude tokenization,
normalization slices and execution matching. They give no whole-scan
memory bound or typical speedup.

## Decision and verification

Adopt the list-free check. A component equal to two dots occupies the
whole root, starts it before a slash, ends it after a slash, or lies
between two slashes. These four cases exhaust split membership, even
when adjacent separators create empty components. No path is rewritten.
G84 trimming, fallback and the plain-path character check remain intact.

Run `python3 -m unittest discover -s tests -p test_g85.py`. Five tests
compare 4,096 component combinations against the split implementation,
exercise malformed input and invalid fallback, verify literal dotted
names and local suppression, guard against splitting at the file limit
and check scan limits and rejection order.

For both shapes inspect_source results agreed with v0.1.79. Swapping
the previous normalizer into the same scanner changed only observed_at
between paired scans. The v1–v20 mismatch lists, 64 benign finding
lists and both benign correlation reports agreed across versions.

## Research and rotating audit

Offline review of the VS Code Workspace Trust guidance recorded in G82
and OpenClaw archive resource advisory recorded in G83 highlights why
repository commands deserve scrutiny even as inert text. A byte cap
still permits many temporary objects. No archive was opened or command
from a fixture executed. No permission, rule or baseline change.

The code-path audit found that _extraction_roots builds a second list
of quote-stripped tokens while the command.split() list is still live.
Both passes do this before option parsing can return early. G86 queues
measurement of that separate cost. Tokenization is unchanged.
