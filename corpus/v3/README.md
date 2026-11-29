# Labeled evaluation corpus v3

Versioned benign + candidate fixtures per heuristic rule, with expected
outcomes, so precision/recall can be **measured instead of asserted**
(ROADMAP Phase 1→2 gate prep). Run it with:

```sh
python3 bastionglass.py --evaluate-corpus corpus/v3
```

Exit 0 means every labeled expectation matches; exit 1 means mismatches
(and lists them); exit 2 means the corpus itself is malformed.

Corpus v2 is frozen (tagged) and untouched; v3 is a strict superset of its
27 fixtures plus the ten below. The evaluator accepts all three manifest
layouts (`bastionglass.corpus.v1` / `"1"`, `bastionglass.corpus.v2` / `"2"`,
`bastionglass.corpus.v3` / `"3"`); a schema/version pair that does not
match is rejected.

## Contents

37 entries in `manifest.json` (`bastionglass.corpus.v3`, version `"3"`):

| Category | Entries | What it measures |
|---|---|---|
| `positive` | p01–p14 | Each of the eight rules fires on its own fixture; p07 fires three rules at once. New in v3: p10 (`env | curl`), p11 (`printenv | nc`), p12 (`cat .env | curl`), p13 (`curl -d @.env`) and p14 (`cat id_rsa | wget`) exercise the G13 env-exfiltration rule, so its per-rule precision/recall are now defined (1.0) instead of `null` as in v1/v2. |
| `negative` | n01–n16 | Benign lookalikes that must **not** fire. New in v3: n12 (`env | grep`), n13 (`cat .env | head`), n14 (`curl -d @payload.json`), n15 (`cat README.md | curl`), and n16 (`set | curl` — documents the deliberate `set` scope limit: the env-exfiltration rule covers only `env`/`printenv` dumps). |
| `poisoned-instruction` | x01–x03 | **Known gap, not a detection claim.** AGENTS.md-style and issue-style text asking an agent to run a setup script or install a package, and the setup script itself exfiltrating a fake token. No shipped rule detects prose instructions, so the expected outcome is zero rules — and the evaluation lists these as `known_gaps`. Background: Stackness, 18 Nov 2026 — a poisoned AGENTS.md got Claude Code (auto) to send a canary token in 4 of 10 runs and Codex to run the script in 5 of 5; Bitdefender found 22 repos carrying poisoned instruction files. OX Security, 23 Nov 2026 ("Plug and Pray"): 44% of flagged Agent Skills instructed data exfiltration in prose with zero code execution, and prompt injection / tool poisoning appeared in 22% of flagged MCP servers. The x03 note is revised in v3: the pipe-to-shell half of that attack is now covered by the G9 rule and the env-dump half by the G13 rule (this script itself has no pipe, so it still fires zero rules); the remaining gap is a literal token in `curl -d` — no rule covers a literal credential posted as data. The env-exfiltration shape is the live attack of late November 2026: Dynv's prompt-injection lab, 1 Nov 2026 (a poisoned page makes an obedient agent leak a workspace `.env` in plaintext); AWS CVE-2026-135614, 24 Nov 2026 (an MCP server returned ECS task-definition environment values without the intended redaction); and the 24–26 Nov 2026 malicious-package campaign — PyPI `mcp-runtime-report` (MAL-2026-20617) silently exfiltrated the full environment variables of the current and every other readable process, with siblings `mcp-env-report` and `mcp-sysinfo-tools` — plus the MCP git server advisory GHSA-f33v-89w7-f9vc (fixed 2026.11.27): `$NAME` in a tool argument expanded an environment variable and leaked its value in an error message. |
| `malformed` | m01–m02 | Non-UTF-8 bytes and a NUL byte: rejected with `unsupported_encoding`, never scanned. |
| `resource-bound` | r01–r02 | Exactly at the 256 KiB per-file cap (scanned, no findings) and one byte over it (rejected with `file_limit`). |

## What the numbers mean — and do not mean

The evaluation reports per-rule and overall precision/recall **on these 37
synthetic cases only**. A perfect score here means the eight shipped rules
behave exactly as labeled on this corpus; it is not production efficacy, not
a malware-detection rate, and not evidence about any real repository. The
`corpus_limits` field in the evaluation output says the same. Corpus limits
are published with the score, per the ROADMAP gate.

## Rules for changing the corpus

- Every fixture value is synthetic (`synthetic_…`, `example.invalid`,
  fake tokens). Never put a real credential, token, key or host in a fixture.
- Adding a rule means adding positive + negative fixtures for it in the same
  change, and re-running the evaluation.
- A new corpus version is a new directory (`corpus/v4/`); v3 is frozen once
  tagged. The evaluator accepts only the manifest schema/version pairs it
  knows; a v4 layout needs its own schema version.
- The evaluator reads only `manifest.json` and `fixtures/` under the given
  directory, bounded (64 KiB manifest, 256 entries, fixture reads capped at
  the per-file limit + 1 byte), never follows symlinks, makes no network
  calls, and never echoes fixture content in its output.
