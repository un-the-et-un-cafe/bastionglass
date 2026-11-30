# Labeled evaluation corpus v4

Versioned benign + candidate fixtures per heuristic rule, with expected
outcomes, so precision/recall can be **measured instead of asserted**
(ROADMAP Phase 1→2 gate prep). Run it with:

```sh
python3 bastionglass.py --evaluate-corpus corpus/v4
```

Exit 0 means every labeled expectation matches; exit 1 means mismatches
(and lists them); exit 2 means the corpus itself is malformed.

Corpus v3 is frozen (tagged) and untouched; v4 is a strict superset of its
37 fixtures plus the ten below. The evaluator accepts all four manifest
layouts (`bastionglass.corpus.v1` / `"1"`, `bastionglass.corpus.v2` / `"2"`,
`bastionglass.corpus.v3` / `"3"`, `bastionglass.corpus.v4` / `"4"`); a
schema/version pair that does not match is rejected.

## Contents

47 entries in `manifest.json` (`bastionglass.corpus.v4`, version `"4"`):

| Category | Entries | What it measures |
|---|---|---|
| `positive` | p01–p19 | Each of the nine rules fires on its own fixture; p07 fires three rules at once. New in v4: p15 (`echo … | base64 -d | sh`), p16 (`curl … | base64 -d | sudo sh` — fires the encoded-payload rule only, not the pipe-to-shell rule, whose pipe target is `base64` rather than a shell), p17 (`openssl base64 -d | /bin/bash`), p18 (`base64 --decode | zsh`) and p19 (`base64 -d file | bash`) exercise the G16 encoded-payload rule, so its per-rule precision/recall are now defined (1.0) instead of `null` as in v1/v2/v3. |
| `negative` | n01–n21 | Benign lookalikes that must **not** fire. New in v4: n17 (`echo | base64` encode only), n18 (`base64 -d` to stdout), n19 (`base64 -d | grep`), n20 (`cat script.sh | sh` — no base64 step), and n21 (`base64 -di | sh` — documents the deliberate combined-flag scope limit: the encoded-payload rule matches only `-d`/`--decode` as a standalone flag). |
| `poisoned-instruction` | x01–x03 | **Known gap, not a detection claim.** AGENTS.md-style and issue-style text asking an agent to run a setup script or install a package, and the setup script itself exfiltrating a fake token. No shipped rule detects prose instructions, so the expected outcome is zero rules — and the evaluation lists these as `known_gaps`. Background: Stackness, 18 Nov 2026 — a poisoned AGENTS.md got Claude Code (auto) to send a canary token in 4 of 10 runs and Codex to run the script in 5 of 5; Bitdefender found 22 repos carrying poisoned instruction files. OX Security, 23 Nov 2026 ("Plug and Pray"): 44% of flagged Agent Skills instructed data exfiltration in prose with zero code execution, and prompt injection / tool poisoning appeared in 22% of flagged MCP servers. The x03 note is unchanged in v4: the pipe-to-shell half of that attack is covered by the G9 rule and the env-dump half by the G13 rule (this script itself has no pipe, so it still fires zero rules); the remaining gap is a literal token in `curl -d` — no rule covers a literal credential posted as data. The encoded-payload shape is the live attack of late November 2026: Morphisec's MCP supply-chain research (a malicious npm package, `drp-compliance-sdk`, hid its URL base64-encoded and its spawn behind character-code arrays, passed SAST and human review, and fired on the MCP `tools/list` handshake before any user input) and the Microsoft `agent-framework` PyPI hijack of 17 Nov 2026 (versions 1.26.1/1.26.2 planted a `.pth` file that ran on every Python interpreter start and exfiltrated Azure/CI credentials as zlib-compressed, base64-encoded JSON to a webhook). |
| `malformed` | m01–m02 | Non-UTF-8 bytes and a NUL byte: rejected with `unsupported_encoding`, never scanned. |
| `resource-bound` | r01–r02 | Exactly at the 256 KiB per-file cap (scanned, no findings) and one byte over it (rejected with `file_limit`). |

## What the numbers mean — and do not mean

The evaluation reports per-rule and overall precision/recall **on these 47
synthetic cases only**. A perfect score here means the nine shipped rules
behave exactly as labeled on this corpus; it is not production efficacy, not
a malware-detection rate, and not evidence about any real repository. The
`corpus_limits` field in the evaluation output says the same. Corpus limits
are published with the score, per the ROADMAP gate.

## Rules for changing the corpus

- Every fixture value is synthetic (`synthetic_…`, `example.invalid`,
  fake tokens). Never put a real credential, token, key or host in a fixture.
- Adding a rule means adding positive + negative fixtures for it in the same
  change, and re-running the evaluation.
- A new corpus version is a new directory (`corpus/v5/`); v4 is frozen once
  tagged. The evaluator accepts only the manifest schema/version pairs it
  knows; a v5 layout needs its own schema version.
- The evaluator reads only `manifest.json` and `fixtures/` under the given
  directory, bounded (64 KiB manifest, 256 entries, fixture reads capped at
  the per-file limit + 1 byte), never follows symlinks, makes no network
  calls, and never echoes fixture content in its output.
