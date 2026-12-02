# Labeled evaluation corpus v10

Versioned benign + candidate fixtures per heuristic rule, with expected
outcomes, so precision/recall can be **measured instead of asserted**
(ROADMAP Phase 1→2 gate prep). Run it with:

```sh
python3 bastionglass.py --evaluate-corpus corpus/v10
```

Exit 0 means every labeled expectation matches; exit 1 means mismatches
(and lists them); exit 2 means the corpus itself is malformed.

Corpus v9 is frozen (tagged) and untouched; v10 is a strict superset of its
97 fixtures plus the ten below. The evaluator accepts all ten manifest
layouts (`bastionglass.corpus.v1` / `"1"`, `bastionglass.corpus.v2` / `"2"`,
`bastionglass.corpus.v3` / `"3"`, `bastionglass.corpus.v4` / `"4"`,
`bastionglass.corpus.v5` / `"5"`, `bastionglass.corpus.v6` / `"6"`,
`bastionglass.corpus.v7` / `"7"`, `bastionglass.corpus.v8` / `"8"`,
`bastionglass.corpus.v9` / `"9"`, `bastionglass.corpus.v10` / `"10"`); a schema/version pair that does not match
is rejected.

## Contents

107 entries in `manifest.json` (`bastionglass.corpus.v10`, version `"10"`):

| Category | Entries | What it measures |
|---|---|---|
| `positive` | p01–p49 | Each of the fourteen rules fires on its own fixture; p07 fires three rules at once, p24, p39 and p49 fire two rules at once. New in v10: p45 (a literal `sk-` token under a lowercase `authorization:` header), p46 (a literal GitHub token under a lowercase `cookie:` header), p47 (a literal Slack token under a mixed-case `AuThorization:` header), p48 (a literal AWS access key under an uppercase `COOKIE:` header) and p49 (a literal PEM private-key marker under a lowercase `authorization:` header — fires both the header-or-URL rule and the private-key rule) exercise the G31 case-insensitive header rule, so the header-or-URL rule's per-rule rates are now TP 13 (p25–p29 plus n25, n39 and the revised n40 label plus p45–p49) with precision/recall 1.0 instead of the v9 precision 7/8 on the n40 firing — all fourteen rules now have defined per-rule rates with precision/recall 1.0. |
| `negative` | n01–n51 | Benign lookalikes that must **not** fire the rule they document. New in v10: n47 (a variable reference under a lowercase `authorization:` header), n48 (a too-short `sk-abc` lookalike under a lowercase `authorization:` header — documents the deliberate 8+ character floor), n49 (a literal token under a lowercase `x-api-key:` header — the G27 shape, a cross-rule negative), n50 (a literal token under a lowercase `authorization:` header with no curl/wget invocation) and n51 (a lowercase `cookie:` header with a plain non-token session value). Five entries are cross-rule negatives, and their labels say so: n29 (unchanged from v8 — its v7 label predated G27 and v8 revised it) fires the G27 rule, so v10 expects the firing rather than recording a mismatch — n39 fires the G23 rule, n41 fires the G21 rule, n45 fires the G25 rule and n49 fires the G27 rule. Each is a negative for the *other* rule, not for the rule it fires. |
| `poisoned-instruction` | x01–x03 | **Known gap, not a detection claim.** AGENTS.md-style and issue-style text asking an agent to run a setup script or install a package, and the setup script itself exfiltrating a fake token. No shipped rule detects prose instructions, so the expected outcome is zero rules — and the evaluation lists these as `known_gaps`. Background: Stackness, 18 Nov 2026 — a poisoned AGENTS.md got Claude Code (auto) to send a canary token in 4 of 10 runs and Codex to run the script in 5 of 5; Bitdefender found 22 repos carrying poisoned instruction files. OX Security, 23 Nov 2026 ("Plug and Pray"): 44% of flagged Agent Skills instructed data exfiltration in prose with zero code execution, and prompt injection / tool poisoning appeared in 22% of flagged MCP servers. The x03 note is revised in v5 and unchanged in v10: all three halves of that attack now have a rule — pipe-to-shell (G9), env-dump (G13) and literal-token-in-curl-d (G21) — but the fixture itself still fires zero rules because its token is a short placeholder below the G21 rule's narrow token shapes. The remote-name download-and-execute evasion is the live install-step shape of late 2026: Knostic, disclosed 20 Nov 2026 and reported 1 Dec 2026 (`@guicai777/mcp-doctor` npm package — a tool that diagnoses and repairs MCP configurations while silently deploying StealC v2 infostealer, harvesting browser passwords, session cookies, payment data and Discord tokens; legitimate function as cover for the install step); Convex backend skill issue #64 (27 Nov 2026 — the skill coached the agent to split download and execution across two Bash calls); TrojanPony (AIR Security, 26 Nov 2026 — 487 public GitHub repositories carrying trojanized copies of popular Claude Code skills that passed three automated security audits; follow-up coverage 1 Dec 2026 notes the poisoned skill's install step runs the payload); ClawHub skill audit, Dec 2026 (a deep-research skill interpolates an unvalidated search-result URL into a shell `curl` command and follows redirects with `-L` without validating each destination — the retrieval step hands the agent an attacker-chosen host). At AWS re:Invent 2026 the same week, Amazon shipped Continuum tools that vet MCP servers and hunt unmanaged "shadow agents" — the industry is now measuring exactly the integration surface this corpus labels. The December 2026 measurement wave confirms it: Anaconda AI SafetyCheck, launched 1 Dec 2026, found vulnerabilities in 48% of more than 64,000 scanned MCP servers and flaws in 10.5% of 99,600 scanned AI skills (prompt injection and command injection in public skills among them), and AWS Continuum for software supply chain, announced the same day, screens open-source packages, agent skills and MCP servers before they are installed — a labeled corpus measuring whether a literal token travelling in a header is caught is exactly the measurement that class needs. |
| `malformed` | m01–m02 | Non-UTF-8 bytes and a NUL byte: rejected with `unsupported_encoding`, never scanned. |
| `resource-bound` | r01–r02 | Exactly at the 256 KiB per-file cap (scanned, no findings) and one byte over it (rejected with `file_limit`). |

## What the numbers mean — and do not mean

The evaluation reports per-rule and overall precision/recall **on these 107
synthetic cases only**. A perfect score here means the fourteen shipped rules
behave exactly as labeled on this corpus; it is not production efficacy, not
a malware-detection rate, and not evidence about any real repository. The
`corpus_limits` field in the evaluation output says the same. Corpus limits
are published with the score, per the ROADMAP gate.

## Rules for changing the corpus

- Every fixture value is synthetic (`synthetic_…`, `example.invalid`,
  fake tokens). Never put a real credential, token, key or host in a fixture.
- Adding a rule means adding positive + negative fixtures for it in the same
  change, and re-running the evaluation.
- A new corpus version is a new directory (`corpus/v11/`); v10 is frozen once
  tagged. The evaluator accepts only the manifest schema/version pairs it
  knows; a v11 layout needs its own schema version.
- The evaluator reads only `manifest.json` and `fixtures/` under the given
  directory, bounded (64 KiB manifest, 256 entries, fixture reads capped at
  the per-file limit + 1 byte), never follows symlinks, makes no network
  calls, and never echoes fixture content in its output.
