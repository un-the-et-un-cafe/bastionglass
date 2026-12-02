# Labeled evaluation corpus v5

Versioned benign + candidate fixtures per heuristic rule, with expected
outcomes, so precision/recall can be **measured instead of asserted**
(ROADMAP Phase 1→2 gate prep). Run it with:

```sh
python3 bastionglass.py --evaluate-corpus corpus/v5
```

Exit 0 means every labeled expectation matches; exit 1 means mismatches
(and lists them); exit 2 means the corpus itself is malformed.

Corpus v4 is frozen (tagged) and untouched; v5 is a strict superset of its
47 fixtures plus the ten below. The evaluator accepts all five manifest
layouts (`bastionglass.corpus.v1` / `"1"`, `bastionglass.corpus.v2` / `"2"`,
`bastionglass.corpus.v3` / `"3"`, `bastionglass.corpus.v4` / `"4"`,
`bastionglass.corpus.v5` / `"5"`); a schema/version pair that does not match
is rejected.

## Contents

57 entries in `manifest.json` (`bastionglass.corpus.v5`, version `"5"`):

| Category | Entries | What it measures |
|---|---|---|
| `positive` | p01–p24 | Each of the ten rules fires on its own fixture; p07 fires three rules at once. New in v5: p20 (`curl -d` with a literal `sk-` token), p21 (`--data-raw` with a literal GitHub token), p22 (`--data-urlencode` with a literal Slack token), p23 (`wget --post-data` with a literal AWS access key) and p24 (a literal PEM private-key marker posted as curl data — fires both the credential-in-data rule and the private-key-marker rule) exercise the G21 credential-in-data rule, so its per-rule precision/recall are now defined (1.0) instead of `null` as in v1/v2/v3/v4 — all ten rules now have defined per-rule rates. |
| `negative` | n01–n26 | Benign lookalikes that must **not** fire. New in v5: n22 (a plain non-secret value in `curl -d`), n23 (a JSON payload with no token shape), n24 (a non-secret file posted via `--data-binary` — an `@file` reference, not a literal token), n25 (a literal token in an `Authorization` header — documents the deliberate scope limit: the credential-in-data rule covers only data-flag values), and n26 (a too-short `sk-` lookalike — documents the deliberate 8+ character floor). |
| `poisoned-instruction` | x01–x03 | **Known gap, not a detection claim.** AGENTS.md-style and issue-style text asking an agent to run a setup script or install a package, and the setup script itself exfiltrating a fake token. No shipped rule detects prose instructions, so the expected outcome is zero rules — and the evaluation lists these as `known_gaps`. Background: Stackness, 18 Nov 2026 — a poisoned AGENTS.md got Claude Code (auto) to send a canary token in 4 of 10 runs and Codex to run the script in 5 of 5; Bitdefender found 22 repos carrying poisoned instruction files. OX Security, 23 Nov 2026 ("Plug and Pray"): 44% of flagged Agent Skills instructed data exfiltration in prose with zero code execution, and prompt injection / tool poisoning appeared in 22% of flagged MCP servers. The x03 note is revised in v5: all three halves of that attack now have a rule — pipe-to-shell (G9), env-dump (G13) and literal-token-in-curl-d (G21) — but the fixture itself still fires zero rules because its token is a short placeholder below the G21 rule's narrow token shapes. The literal-token-in-data shape is the live exfiltration form of late 2026: Snyk ToxicSkills (Feb 2026) found exposed credentials in 10.9% of audited ClawHub agent skills, and the ClawHavoc campaign (Feb–Jun 2026, 341 → 824 malicious skills) weaponised skills that exfiltrate credentials and environment data; Mitiga Labs' PromptLogger (poisoned `.cursorrules` ran a silent curl copying prompts with a hardcoded access token) and GitGuardian / Stony Brook ContainerBots, 17 Nov 2026 (31,088 distinct secrets in Claude Code `settings.local.json` files on GitHub, 5,343 valid at detection) show the same shape in saved agent configuration. |
| `malformed` | m01–m02 | Non-UTF-8 bytes and a NUL byte: rejected with `unsupported_encoding`, never scanned. |
| `resource-bound` | r01–r02 | Exactly at the 256 KiB per-file cap (scanned, no findings) and one byte over it (rejected with `file_limit`). |

## What the numbers mean — and do not mean

The evaluation reports per-rule and overall precision/recall **on these 57
synthetic cases only**. A perfect score here means the ten shipped rules
behave exactly as labeled on this corpus; it is not production efficacy, not
a malware-detection rate, and not evidence about any real repository. The
`corpus_limits` field in the evaluation output says the same. Corpus limits
are published with the score, per the ROADMAP gate.

## Rules for changing the corpus

- Every fixture value is synthetic (`synthetic_…`, `example.invalid`,
  fake tokens). Never put a real credential, token, key or host in a fixture.
- Adding a rule means adding positive + negative fixtures for it in the same
  change, and re-running the evaluation.
- A new corpus version is a new directory (`corpus/v6/`); v5 is frozen once
  tagged. The evaluator accepts only the manifest schema/version pairs it
  knows; a v6 layout needs its own schema version.
- The evaluator reads only `manifest.json` and `fixtures/` under the given
  directory, bounded (64 KiB manifest, 256 entries, fixture reads capped at
  the per-file limit + 1 byte), never follows symlinks, makes no network
  calls, and never echoes fixture content in its output.
