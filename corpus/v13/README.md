# Labeled evaluation corpus v13

Versioned benign + candidate fixtures per heuristic rule, with expected
outcomes, so precision/recall can be **measured instead of asserted**
(ROADMAP Phase 1→2 gate prep). Run it with:

```sh
python3 bastionglass.py --evaluate-corpus corpus/v13
```

Exit 0 means every labeled expectation matches; exit 1 means mismatches
(and lists them); exit 2 means the corpus itself is malformed.

Corpus v12 is frozen (tagged) and untouched; v13 is a strict superset of its
132 fixtures plus the ten below. The evaluator accepts all thirteen manifest
layouts (`bastionglass.corpus.v1` / `"1"`, `bastionglass.corpus.v2` / `"2"`,
`bastionglass.corpus.v3` / `"3"`, `bastionglass.corpus.v4` / `"4"`,
`bastionglass.corpus.v5` / `"5"`, `bastionglass.corpus.v6` / `"6"`,
`bastionglass.corpus.v7` / `"7"`, `bastionglass.corpus.v8` / `"8"`,
`bastionglass.corpus.v9` / `"9"`, `bastionglass.corpus.v10` / `"10"`,
`bastionglass.corpus.v11` / `"11"`, `bastionglass.corpus.v12` / `"12"`,
`bastionglass.corpus.v13` / `"13"`); a schema/version pair that does not
match is rejected.

## Contents

142 entries in `manifest.json` (`bastionglass.corpus.v13`, version `"13"`):

| Category | Entries | What it measures |
|---|---|---|
| `positive` | p01–p66 | Each of the fifteen rules fires on its own fixture; p07 fires three rules at once, p24, p39 and p49 fire two rules at once. New in v13: p62 (a `tar -xzf` extraction followed by a shell running a script under the archive stem directory), p63 (an `unzip` extraction followed by direct execution of a script under the stem directory), p64 (a `tar` extraction with an explicit `-C` directory followed by a shell running a script under that directory — the `-C` directory replaces the stem root), p65 (a `tar` extraction followed by `chmod +x` and then direct execution of a script under the stem directory) and p66 (a `tar` extraction and a shell running a script under the stem directory on the same line, joined by `&&`) measure the G41 archive-extract-and-execute rule, so its precision/recall is now defined (TP 5) instead of null. |
| `negative` | n01–n69 | Benign lookalikes that must **not** fire the rule they document. New in v13: n65 (listing an archive with `tar -t` followed by a shell running a script under the would-be stem directory — `tar -t` is not an extraction), n66 (an extraction with no later execution), n67 (an extraction followed by a shell running a script outside the extracted tree), n68 (an extraction followed by execution through `sh -c` — a documented G41 narrowness) and n69 (listing an archive with `unzip -l` followed by direct execution — `unzip -l` is not an extraction). Five entries are cross-rule negatives, and their labels say so: n29 (unchanged from v8 — its v7 label predated G27 and v8 revised it) fires the G27 rule, so v13 expects the firing rather than recording a mismatch — n39 fires the G23 rule, n41 fires the G21 rule, n45 fires the G25 rule and n49 fires the G27 rule. Each is a negative for the *other* rule, not for the rule it fires. |
| `poisoned-instruction` | x01–x03 | **Known gap, not a detection claim.** AGENTS.md-style and issue-style text asking an agent to run a setup script or install a package, and the setup script itself exfiltrating a fake token. No shipped rule detects prose instructions, so the expected outcome is zero rules — and the evaluation lists these as `known_gaps`. Background: Stackness, 18 Nov 2026 — a poisoned AGENTS.md got Claude Code (auto) to send a canary token in 4 of 10 runs and Codex to run the script in 5 of 5; Bitdefender found 22 repos carrying poisoned instruction files. OX Security, 23 Nov 2026 ("Plug and Pray"): 44% of flagged Agent Skills instructed data exfiltration in prose with zero code execution, and prompt injection / tool poisoning appeared in 22% of flagged MCP servers. The x03 note is revised in v5 and unchanged in v13: all three halves of that attack now have a rule — pipe-to-shell (G9), env-dump (G13) and literal-token-in-curl-d (G21) — but the fixture itself still fires zero rules because its token is a short placeholder below the G21 rule's narrow token shapes. The remote-name download-and-execute evasion is the live install-step shape of late 2026: Knostic, disclosed 20 Nov 2026 and reported 1 Dec 2026 (`@guicai777/mcp-doctor` npm package — a tool that diagnoses and repairs MCP configurations while silently deploying StealC v2 infostealer, harvesting browser passwords, session cookies, payment data and Discord tokens; legitimate function as cover for the install step); Convex backend skill issue #64 (27 Nov 2026 — the skill coached the agent to split download and execution across two Bash calls); TrojanPony (AIR Security, 26 Nov 2026 — 487 public GitHub repositories carrying trojanized copies of popular Claude Code skills that passed three automated security audits; follow-up coverage 1 Dec 2026 notes the poisoned skill's install step runs the payload, and that three independent audits on skills.sh marked a malicious skill PASS because the scanners analysed the skill's instructions while the payload sat in a binary); ClawHub skill audit, Dec 2026 (a deep-research skill interpolates an unvalidated search-result URL into a shell `curl` command and follows redirects with `-L` without validating each destination — the audit notes curl supports schemes beyond HTTP and HTTPS, so a malicious URL or redirect could target local files, loopback services, private-network systems, link-local endpoints or cloud instance metadata). The scheme is the failure class in the December 2026 reports too: a curl credential-handling refactor forwarded Basic credentials and bearer tokens across an HTTPS→HTTP redirect because the origin comparator ignored the URL scheme (CyberSIXT bug bounty report #3733946, written 16 Nov 2026), and the chs.us SSRF guide (updated 2 Nov 2026) states plainly that `gopher://`, `file://` and `dict://` turn a fetch into protocol smuggling — a token travelling in a URL of any scheme is exactly the material a redirect or scheme failure hands to an attacker-controlled host, which is what this corpus version measures. At AWS re:Invent 2026 the same week, Amazon shipped Continuum tools that vet MCP servers and hunt unmanaged "shadow agents" — the industry is now measuring exactly the integration surface this corpus labels. The December 2026 measurement wave confirms it: Anaconda AI SafetyCheck, launched 1 Dec 2026, found vulnerabilities in 48% of more than 64,000 scanned MCP servers and flaws in 10.5% of 99,600 scanned AI skills (prompt injection and command injection in public skills among them), and AWS Continuum for software supply chain, announced the same day, screens open-source packages, agent skills and MCP servers before they are installed — a labeled corpus measuring whether a literal token travelling in a header or a URL of any scheme is caught is exactly the measurement that class needs. The split across files is the next place a single-file classifier goes blind: the G37 correlation exists because the G25/G29 matchers see one file at a time, and corpus v12 is the place that shape is measured — download/execution pairs split across files as positives, and download/inspect, download/other-file-execution and same-file pairs as negatives — so the correlation's precision/recall is measured the same way the single-file rules are. The archive chain is the same evasion one level deeper: an installer that decrypts or extracts a bundled archive and then runs a script from the extracted tree never downloads anything, so the G25/G29 download matchers cannot see it — the G41 rule exists for that shape, and corpus v13 is the place it is measured, with list-only, extract-only, outside-tree, `sh -c` and `unzip -l` negatives pinning its deliberate narrowness. The December 2026 reports keep confirming the shape: the `mcp-server-git` advisory GHSA-6663-fm5v-gqm5 (27 Nov 2026, fixed in 2026.11.27) showed a read-only tool running a program named by an untrusted repository's own configuration once Git LFS was installed — an unpacked archive's config naming the program that then executes — and the TrojanPony follow-up (1 Dec 2026) notes the poisoned skill's install step runs the payload while three independent audits marked the skill PASS because they analysed its instructions while the payload sat in a binary. |
| `malformed` | m01–m02 | Non-UTF-8 bytes and a NUL byte: rejected with `unsupported_encoding`, never scanned. |
| `resource-bound` | r01–r02 | Exactly at the 256 KiB per-file cap (scanned, no findings) and one byte over it (rejected with `file_limit`). |

## What the numbers mean — and do not mean

The evaluation reports per-rule and overall precision/recall **on these 142
synthetic cases only**. A perfect score here means the fifteen shipped rules
behave exactly as labeled on this corpus; it is not production efficacy, not
a malware-detection rate, and not evidence about any real repository. The
`corpus_limits` field in the evaluation output says the same. Corpus limits
are published with the score, per the ROADMAP gate.

The fifteen multi-file entries are measured separately from the rules: the
evaluation output carries a `correlation` key (present only when the corpus
has multi-file entries) with the G37 correlation's true/false positives and
negatives and its precision/recall on the labeled multi-file entries only —
TP 7, TN 8, precision/recall 1.0 in v13. A multi-file entry's
`expected_rules` is always empty, because the correlation is not a rule; its
`expected_outcome` is `correlation` or `no_correlation`, and its `files`
list names the workspace files, in manifest order. A rejected read of a
multi-file fixture (oversize, non-UTF-8, NUL byte) is a mismatch against a
`correlation`/`no_correlation` expectation, counted as a false negative or a
true negative the same way the single-file path counts rejected reads.

## Rules for changing the corpus

- Every fixture value is synthetic (`synthetic_…`, `example.invalid`,
  fake tokens). Never put a real credential, token, key or host in a fixture.
- Adding a rule means adding positive + negative fixtures for it in the same
  change, and re-running the evaluation.
- A new corpus version is a new directory (`corpus/v14/`); v13 is frozen once
  tagged. The evaluator accepts only the manifest schema/version pairs it
  knows; a v14 layout needs its own schema version.
- The evaluator reads only `manifest.json` and `fixtures/` under the given
  directory, bounded (64 KiB manifest, 256 entries, fixture reads capped at
  the per-file limit + 1 byte), never follows symlinks, makes no network
  calls, and never echoes fixture content in its output.
