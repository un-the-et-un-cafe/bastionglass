# Labeled evaluation corpus v8

Versioned benign + candidate fixtures per heuristic rule, with expected
outcomes, so precision/recall can be **measured instead of asserted**
(ROADMAP Phase 1→2 gate prep). Run it with:

```sh
python3 bastionglass.py --evaluate-corpus corpus/v8
```

Exit 0 means every labeled expectation matches; exit 1 means mismatches
(and lists them); exit 2 means the corpus itself is malformed.

Corpus v7 is frozen (tagged) and untouched; v8 is a strict superset of its
77 fixtures plus the ten below. The evaluator accepts all eight manifest
layouts (`bastionglass.corpus.v1` / `"1"`, `bastionglass.corpus.v2` / `"2"`,
`bastionglass.corpus.v3` / `"3"`, `bastionglass.corpus.v4` / `"4"`,
`bastionglass.corpus.v5` / `"5"`, `bastionglass.corpus.v6` / `"6"`,
`bastionglass.corpus.v7` / `"7"`, `bastionglass.corpus.v8` / `"8"`); a schema/version pair that does not match
is rejected.

## Contents

87 entries in `manifest.json` (`bastionglass.corpus.v8`, version `"8"`):

| Category | Entries | What it measures |
|---|---|---|
| `positive` | p01–p39 | Each of the thirteen rules fires on its own fixture; p07 fires three rules at once, p24 and p39 fire two rules at once. New in v8: p35 (`-H "X-Api-Key: sk-…"`), p36 (`--header="X-Auth-Token: ghp_…"`), p37 (`wget --header="Api-Key: xoxb-…"`), p38 (`-H "X-Custom-Auth: AKIA…"`), and p39 (a literal PEM private-key marker under an `X-Api-Key` header — fires both the other-header rule and `secret.private_key_marker`) exercise the G27 credential-in-other-header rule, so its per-rule precision/recall are now defined (1.0) instead of `null` as in v1/v2/v3/v4/v5/v6/v7 — all thirteen rules now have defined per-rule rates. |
| `negative` | n01–n41 | Benign lookalikes that must **not** fire the rule they document. New in v8: n37 (a variable reference `$TOKEN` under an `X-Api-Key` header), n38 (a too-short `sk-` lookalike under an `X-Api-Key` header — documents the deliberate 8+ character floor), n39 (a token under an `Authorization` header — the G23 shape, not G27), n40 (a token under a lowercase `authorization:` header — documents the deliberate narrowness that it fires neither rule) and n41 (a literal token posted as curl data — the G21 shape, not G27). Three entries are cross-rule negatives, and their labels say so: n29 (copied from v7 with a revised note and expectation) fires the G27 rule — its v7 label predates G27, so v8 expects the firing rather than recording a mismatch — n39 fires the G23 rule and n41 fires the G21 rule. Each is a negative for the *other* rule, not for the rule it fires. |
| `poisoned-instruction` | x01–x03 | **Known gap, not a detection claim.** AGENTS.md-style and issue-style text asking an agent to run a setup script or install a package, and the setup script itself exfiltrating a fake token. No shipped rule detects prose instructions, so the expected outcome is zero rules — and the evaluation lists these as `known_gaps`. Background: Stackness, 18 Nov 2026 — a poisoned AGENTS.md got Claude Code (auto) to send a canary token in 4 of 10 runs and Codex to run the script in 5 of 5; Bitdefender found 22 repos carrying poisoned instruction files. OX Security, 23 Nov 2026 ("Plug and Pray"): 44% of flagged Agent Skills instructed data exfiltration in prose with zero code execution, and prompt injection / tool poisoning appeared in 22% of flagged MCP servers. The x03 note is revised in v5 and unchanged in v8: all three halves of that attack now have a rule — pipe-to-shell (G9), env-dump (G13) and literal-token-in-curl-d (G21) — but the fixture itself still fires zero rules because its token is a short placeholder below the G21 rule's narrow token shapes. The literal token under another header name is the live exfiltration form of late 2026: AWS advisory 2026-204-AWS / CVE-2026-137930 (30 Nov 2026 — an API key bound to an allowed host in an `X-API-Key` header was sent to a different host after a redirect in the Strands Agents `http_request` tool, fixed in 0.8.8); Docker Sandboxes CVE-2026-136998 (Endor Labs, fixed 30 Nov 2026 in sbx 0.55.0 — an approved credential binding was not bound to the approved domains, so a kit could redirect the key to an attacker-chosen host); GitGuardian / Stony Brook ContainerBots, 17 Nov 2026 (31,088 distinct secrets in Claude Code `settings.local.json` files on GitHub, 5,343 valid at detection — curl calls with an API key in a header ship with the key); Salt Labs, 1 Dec 2026 (three conditional MCP OAuth account-takeover paths — open Dynamic Client Registration plus a redirect-validation, consent-submission or consent-reuse weakness each — where a token's value travelling in a URL or header is exactly the material a redirect failure hands to an attacker-controlled host). At AWS re:Invent 2026 the same week, Amazon shipped Continuum tools that vet MCP servers and hunt unmanaged "shadow agents" — the industry is now measuring exactly the integration surface this corpus labels. |
| `malformed` | m01–m02 | Non-UTF-8 bytes and a NUL byte: rejected with `unsupported_encoding`, never scanned. |
| `resource-bound` | r01–r02 | Exactly at the 256 KiB per-file cap (scanned, no findings) and one byte over it (rejected with `file_limit`). |

## What the numbers mean — and do not mean

The evaluation reports per-rule and overall precision/recall **on these 87
synthetic cases only**. A perfect score here means the thirteen shipped rules
behave exactly as labeled on this corpus; it is not production efficacy, not
a malware-detection rate, and not evidence about any real repository. The
`corpus_limits` field in the evaluation output says the same. Corpus limits
are published with the score, per the ROADMAP gate.

## Rules for changing the corpus

- Every fixture value is synthetic (`synthetic_…`, `example.invalid`,
  fake tokens). Never put a real credential, token, key or host in a fixture.
- Adding a rule means adding positive + negative fixtures for it in the same
  change, and re-running the evaluation.
- A new corpus version is a new directory (`corpus/v9/`); v8 is frozen once
  tagged. The evaluator accepts only the manifest schema/version pairs it
  knows; a v9 layout needs its own schema version.
- The evaluator reads only `manifest.json` and `fixtures/` under the given
  directory, bounded (64 KiB manifest, 256 entries, fixture reads capped at
  the per-file limit + 1 byte), never follows symlinks, makes no network
  calls, and never echoes fixture content in its output.
