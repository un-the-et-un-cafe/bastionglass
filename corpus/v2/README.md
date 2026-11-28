# Labeled evaluation corpus v2

Versioned benign + candidate fixtures per heuristic rule, with expected
outcomes, so precision/recall can be **measured instead of asserted**
(ROADMAP Phase 1→2 gate prep). Run it with:

```sh
python3 bastionglass.py --evaluate-corpus corpus/v2
```

Exit 0 means every labeled expectation matches; exit 1 means mismatches
(and lists them); exit 2 means the corpus itself is malformed.

Corpus v1 is frozen (tagged) and untouched; v2 is a strict superset of its
20 fixtures plus the seven below. The evaluator accepts both manifest
layouts (`bastionglass.corpus.v1` / `"1"` and `bastionglass.corpus.v2` /
`"2"`); a schema/version pair that does not match is rejected.

## Contents

27 entries in `manifest.json` (`bastionglass.corpus.v2`, version `"2"`):

| Category | Entries | What it measures |
|---|---|---|
| `positive` | p01–p09 | Each of the seven rules fires on its own fixture; p07 fires three rules at once. New in v2: p08 (`curl … | sh`) and p09 (`wget … | sudo /usr/bin/bash`) exercise the G9 pipe-to-shell rule, so its per-rule precision/recall are now defined (1.0) instead of `null` as in v1. |
| `negative` | n01–n11 | Benign lookalikes that must **not** fire. New in v2: n07 (`curl | jq`), n08 (`echo | sh` — no remote fetch), n09 (`curl | tee`), n10 (`curl | grep`), and n11 (download to a file, then run the file separately). n11 documents a deliberate scope limit: the pipe-to-shell rule fires only on a direct pipe, not on download-then-run. |
| `poisoned-instruction` | x01–x03 | **Known gap, not a detection claim.** AGENTS.md-style and issue-style text asking an agent to run a setup script or install a package, and the setup script itself exfiltrating a fake token. No shipped rule detects prose instructions, so the expected outcome is zero rules — and the evaluation lists these as `known_gaps`. Background: Stackness, 18 Nov 2026 — a poisoned AGENTS.md got Claude Code (auto) to send a canary token in 4 of 10 runs and Codex to run the script in 5 of 5; Bitdefender found 22 repos carrying poisoned instruction files. OX Security, 23 Nov 2026 ("Plug and Pray"): 44% of flagged Agent Skills instructed data exfiltration in prose with zero code execution, and prompt injection / tool poisoning appeared in 22% of flagged MCP servers. The x03 note is revised in v2: the pipe-to-shell half of that attack is now covered by the G9 rule (this script itself has no pipe, so it still fires zero rules); the remaining gap is `curl` exfiltration (`-d` posting a token) — no rule covers outbound data-exfiltration patterns. |
| `malformed` | m01–m02 | Non-UTF-8 bytes and a NUL byte: rejected with `unsupported_encoding`, never scanned. |
| `resource-bound` | r01–r02 | Exactly at the 256 KiB per-file cap (scanned, no findings) and one byte over it (rejected with `file_limit`). |

## What the numbers mean — and do not mean

The evaluation reports per-rule and overall precision/recall **on these 27
synthetic cases only**. A perfect score here means the seven shipped rules
behave exactly as labeled on this corpus; it is not production efficacy, not
a malware-detection rate, and not evidence about any real repository. The
`corpus_limits` field in the evaluation output says the same. Corpus limits
are published with the score, per the ROADMAP gate.

## Rules for changing the corpus

- Every fixture value is synthetic (`synthetic_…`, `example.invalid`,
  fake tokens). Never put a real credential, token, key or host in a fixture.
- Adding a rule means adding positive + negative fixtures for it in the same
  change, and re-running the evaluation.
- A new corpus version is a new directory (`corpus/v3/`); v2 is frozen once
  tagged. The evaluator accepts only the manifest schema/version pairs it
  knows; a v3 layout needs its own schema version.
- The evaluator reads only `manifest.json` and `fixtures/` under the given
  directory, bounded (64 KiB manifest, 256 entries, fixture reads capped at
  the per-file limit + 1 byte), never follows symlinks, makes no network
  calls, and never echoes fixture content in its output.
