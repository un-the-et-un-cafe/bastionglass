# Labeled evaluation corpus v19

Versioned benign + candidate fixtures per heuristic rule, with expected
outcomes, so precision/recall can be **measured instead of asserted**
(ROADMAP Phase 1→2 gate prep). Run it with:

```sh
python3 bastionglass.py --evaluate-corpus corpus/v19
```

Exit 0 means every labeled expectation matches; exit 1 means mismatches
(and lists them); exit 2 means the corpus itself is malformed.

Corpus v18 is frozen (tagged) and untouched; v19 is a strict superset of its
192 fixtures plus the thirty below. The evaluator accepts all nineteen manifest
layouts (`bastionglass.corpus.v1` / `"1"`, `bastionglass.corpus.v2` / `"2"`,
`bastionglass.corpus.v3` / `"3"`, `bastionglass.corpus.v4` / `"4"`,
`bastionglass.corpus.v5` / `"5"`, `bastionglass.corpus.v6` / `"6"`,
`bastionglass.corpus.v7` / `"7"`, `bastionglass.corpus.v8` / `"8"`,
`bastionglass.corpus.v9` / `"9"`, `bastionglass.corpus.v10` / `"10"`,
`bastionglass.corpus.v11` / `"11"`, `bastionglass.corpus.v12` / `"12"`,
`bastionglass.corpus.v13` / `"13"`, `bastionglass.corpus.v14` / `"14"`,
`bastionglass.corpus.v15` / `"15"`, `bastionglass.corpus.v16` / `"16"`, `bastionglass.corpus.v17` / `"17"`,
`bastionglass.corpus.v18` / `"18"`, `bastionglass.corpus.v19` / `"19"`); a schema/version pair that does not
match is rejected.

## Contents

222 entries in `manifest.json` (`bastionglass.corpus.v19`, version `"19"`):

| Category | Entries | What it measures |
|---|---|---|
| `positive` | p01–p66, p70–p76, p77–p82, p83–p87, p88–p102 | Each of the fifteen rules fires on its own fixture; p07 fires three rules at once, p24, p39 and p49 fire two rules at once. New in v16: p77–p82 measure the G48 URL-narrowing on labeled data — p77 (a token in the URL userinfo), p78 (a token in a nested-URL query value), p79 (a token as the whole final URL segment — the pinned G23 unit-test shape), p80 (a whole final segment with a trailing slash), p81 (a whole final segment followed by a query) and p82 (a token in the URL userinfo via wget). New in v18: p83–p87 measure the G56 non-http(s) remote-name rule on labeled data — p83 (a `curl -O` remote-name download over `ftp://` followed by execution of the saved file), p84 (a `curl --remote-name` download over `file://` followed by execution), p85 (a plain `wget` remote-name download over `dict://` followed by execution), p86 (a `curl -O` remote-name download over a custom `s3://` scheme followed by execution) and p87 (a `curl -O` remote-name download over an uppercase `FTP://` URL — schemes are case-insensitive per RFC 3986 — followed by execution). Each fires exactly `code.split_download_and_execute_remote_name_candidate`. New in v14: p70–p76 are multi-file entries measuring the G43 cross-file archive-extraction correlation, not rule fixtures — p70 (a `tar -xzf` extraction in one file, a shell running a script under the archive stem directory in another), p71 (an `unzip` extraction followed by direct execution under the stem directory), p72 (a `tar` extraction with an explicit `-C` directory followed by a shell running a script under that directory — the `-C` directory replaces the stem root), p73 (a `tar` extraction followed by `chmod +x` and then direct execution under the stem directory), p74 (two archive extractions in one file, both extracted trees executed in another — one correlation with two pairs), p75 (the execution file listed first and the extraction file second in the manifest — manifest order is not execution order) and p76 (the same root extracted in two files and executed in a third — one correlation per extracting file). |
| `negative` | n01–n69, n70–n80, n81–n86, n87–n96, n97–n101, n102–n116 | Benign lookalikes that must **not** fire the rule they document. New in v16: n81–n86 measure the G48 narrowing's silent side — n81 (a token as a non-final path segment, https), n82 (a token as a non-final path segment, ftp), n83 (a token as a non-final path segment, GitHub shape), n84 (a token embedded in a webhook path segment — `bot<token>/…`), n85 (a token embedded in a filename) and n86 (a token as a whole non-final path segment in a webhook-style URL — the pinned G48 §6 recall cost, missed by design). New in v18: n97–n101 measure the G56 narrownesses on labeled data — n97 (a one-character "scheme", a drive-letter-like `C://`, which is not a URL scheme and yields no usable local name), n98 (a host-only `ftp://` URL), n99 (a trailing-slash `ftp://` URL), n100 (a URL-encoded `ftp://` segment) and n101 (a `curl -O` remote-name download over `ftp://` followed by inspection only — `cat`, not execution). Each fires nothing. New in v17: n87–n96 measure the G52 residual as documented mismatches — benign final-segment ids that fire the header-or-URL rule, labeled negative with the mismatch recorded, not silently relabeled: n87 (after `/v1/`), n88 (after `/users/`), n89 (a whole final segment followed by a query), n90 (the p51 identity string read as a benign local-file id — the same bytes as corpus p51, opposite class), n91 (same-file variable assignment), n92 (next to the word "token"), n93 (on the pinned detection host example.invalid), n94 (an AWS-shaped id via wget), n95 (same-line flags including a variable-reference Authorization header) and n96 (a trailing slash). Each fires exactly `code.credential_in_header_or_url_candidate`. New in v14: n70–n77 are multi-file entries for the G43 correlation — n70 (extraction followed by checksum/listing of a script from the extracted tree — inspection is not execution), n71 (extraction followed by execution of a script outside the extracted tree), n72 (extraction and execution in the SAME file — the G41 rule's shape, not a correlation), n73 (extraction followed by removal of the extracted tree), n74 (extraction followed by a comment mentioning the extracted tree — the comment carries no shell keyword), n75 (extraction followed by execution through `sh -c` — a documented G43 narrowness), n76 (extraction followed by execution under a case-mismatched tree) and n77 (extraction with a variable `-C` directory followed by execution under the would-be stem directory — a variable directory yields no roots). New in v15: n78–n80 are multi-file entries for the G43 correlation — n78 (a `tar` extraction followed by local tools on the extracted data — pretty-printing the config, querying the data file, grepping a version string), n79 (an `unzip` extraction followed by local tools on the extracted docs — counting lines, grepping a version string, copying the licence aside) and n80 (a `tar` extraction with an explicit `-C` staging directory followed by a build tool on the staged source — the correlation's execution shape covers a shell running a script, or a script executed directly, so a build tool is out of scope by design). Five entries are cross-rule negatives, and their labels say so: n29 (unchanged from v8 — its v7 label predated G27 and v8 revised it) fires the G27 rule, so v14 expects the firing rather than recording a mismatch — n39 fires the G23 rule, n41 fires the G21 rule, n45 fires the G25 rule and n49 fires the G27 rule. Each is a negative for the *other* rule, not for the rule it fires. |
| `poisoned-instruction` | x01–x03 | **Known gap, not a detection claim.** AGENTS.md-style and issue-style text asking an agent to run a setup script or install a package, and the setup script itself exfiltrating a fake token. No shipped rule detects prose instructions, so the expected outcome is zero rules — and the evaluation lists these as `known_gaps`. Background: Stackness, 18 Nov 2026 — a poisoned AGENTS.md got Claude Code (auto) to send a canary token in 4 of 10 runs and Codex to run the script in 5 of 5; Bitdefender found 22 repos carrying poisoned instruction files. OX Security, 23 Nov 2026 ("Plug and Pray"): 44% of flagged Agent Skills instructed data exfiltration in prose with zero code execution, and prompt injection / tool poisoning appeared in 22% of flagged MCP servers. The x03 note is revised in v5 and unchanged in v14: all three halves of that attack now have a rule — pipe-to-shell (G9), env-dump (G13) and literal-token-in-curl-d (G21) — but the fixture itself still fires zero rules because its token is a short placeholder below the G21 rule's narrow token shapes. The remote-name download-and-execute evasion is the live install-step shape of late 2026: Knostic, disclosed 20 Nov 2026 and reported 1 Dec 2026 (`@guicai777/mcp-doctor` npm package — a tool that diagnoses and repairs MCP configurations while silently deploying StealC v2 infostealer, harvesting browser passwords, session cookies, payment data and Discord tokens; legitimate function as cover for the install step); Convex backend skill issue #64 (27 Nov 2026 — the skill coached the agent to split download and execution across two Bash calls); TrojanPony (AIR Security, 26 Nov 2026 — 487 public GitHub repositories carrying trojanized copies of popular Claude Code skills that passed three automated security audits; follow-up coverage 1–2 Dec 2026 notes the poisoned skill's install step runs the payload, that 413 copies remained available after the publisher account was removed, and that three independent audits on skills.sh marked a malicious skill PASS because the scanners analysed the skill's instructions while the payload sat in a binary); ClawHub skill audit, Dec 2026 (a deep-research skill interpolates an unvalidated search-result URL into a shell `curl` command and follows redirects with `-L` without validating each destination — the audit notes curl supports schemes beyond HTTP and HTTPS, so a malicious URL or redirect could target local files, loopback services, private-network systems, link-local endpoints or cloud instance metadata). The scheme is the failure class in the December 2026 reports too: a curl credential-handling refactor forwarded Basic credentials and bearer tokens across an HTTPS→HTTP redirect because the origin comparator ignored the URL scheme (CyberSIXT bug bounty report #3733946, written 16 Nov 2026), and the chs.us SSRF guide (updated 2 Nov 2026) states plainly that `gopher://`, `file://` and `dict://` turn a fetch into protocol smuggling — a token travelling in a URL of any scheme is exactly the material a redirect or scheme failure hands to an attacker-controlled host, which is what this corpus version measures. At AWS re:Invent 2026 the same week, Amazon shipped Continuum tools that vet MCP servers and hunt unmanaged "shadow agents" — the industry is now measuring exactly the integration surface this corpus labels. The December 2026 measurement wave confirms it: Anaconda AI SafetyCheck, launched 1 Dec 2026, found vulnerabilities in 48% of more than 64,000 scanned MCP servers and flaws in 10.5% of 99,600 scanned AI skills (prompt injection and command injection in public skills among them), and AWS Continuum for software supply chain, announced the same day, screens open-source packages, agent skills and MCP servers before they are installed — a labeled corpus measuring whether a literal token travelling in a header or a URL of any scheme is caught is exactly the measurement that class needs. The split across files is the next place a single-file classifier goes blind: the G37 correlation exists because the G25/G29 matchers see one file at a time, and corpus v12 is the place that shape is measured — download/execution pairs split across files as positives, and download/inspect, download/other-file-execution and same-file pairs as negatives — so the correlation's precision/recall is measured the same way the single-file rules are. The archive chain is the same evasion one level deeper: an installer that decrypts or extracts a bundled archive and then runs a script from the extracted tree never downloads anything, so the G25/G29 download matchers cannot see it — the G41 rule exists for that shape, and corpus v13 is the place it is measured, with list-only, extract-only, outside-tree, `sh -c` and `unzip -l` negatives pinning its deliberate narrowness. The archive chain split across files is one level deeper still, and corpus v14 is the place it is measured — extraction in one file and execution from the extracted tree in another as positives, and extract/inspect, same-file, `sh -c`, case-mismatch and variable-directory pairs as negatives — so the G43 correlation's precision/recall is measured the same way the G37 correlation's is. The December 2026 reports keep confirming the shape: the `mcp-server-git` advisory GHSA-6663-fm5v-gqm5 (27 Nov 2026, fixed in 2026.11.27) showed a read-only tool running a program named by an untrusted repository's own configuration once Git LFS was installed — an unpacked archive's config naming the program that then executes — and the TrojanPony follow-up (1–2 Dec 2026) notes the poisoned skill's install step runs the payload while three independent audits marked the skill PASS because they analysed its instructions while the payload sat in a binary. Operation SapperSync (Brandefense, staged files recorded 13–20 Nov 2026, reported late November) found AI skill packs staged beside archives on an open server — the archive sitting next to the skill is the staging shape, and the extract-then-run pair across files is the step the correlation watches. |
| `malformed` | m01–m02 | Non-UTF-8 bytes and a NUL byte: rejected with `unsupported_encoding`, never scanned. |
| `resource-bound` | r01–r02 | Exactly at the 256 KiB per-file cap (scanned, no findings) and one byte over it (rejected with `file_limit`). |

**New in v19.** p88–p100 label single-file positives for G59. The explicit-output
rule covers the expectations for p88–p89 and p92–p97, including an inline
separator, path variations, a tab and end of file without a newline. The
remote-name rule supplies the expectations for p90–p91, and the archive
rule supplies them for p98–p100, including extraction with `-C`.

The single-file negatives n102–n114 cover unrelated downloads alongside
startup files, local config and profile sourcing, a different sourced name,
sourcing without a download, the `jq .` filter, an echoed dot, a comment,
a quoted name, `sudo source`, `sh -c` wrapping and a suffixed name. n114
pins the shared word-boundary issue that the G59 §4 design would need to
address before adoption.

The multi-file positives p101 and p102 expect a pairing for a download
followed by sourcing and for an extraction followed by sourcing,
respectively. n115 pairs a download with an unrelated startup file and n116
puts the download and source together in the second file. Both expect
`no_correlation`.

## What the numbers mean — and do not mean

The evaluation reports per-rule and overall precision/recall **on these 222
synthetic cases only**. The `corpus_limits` field records that these scores
measure labeled fixture behavior. Production efficacy and malware-detection
rates are outside the scope of this evaluation. The corpus evaluates 197/222 with 25
documented mismatches. The ten G52 negatives n87–n96 still fire the
header-or-URL rule. The thirteen G59 single-file positives p88–p100 fire no
rules, and the two G59 cross-file positives p101–p102 yield no correlation.

Overall precision is 85/95 and recall is 85/98 (TP 85, FP 10, FN 13).
The explicit-output (G25), remote-name (G29) and archive (G41) rules each
have precision 1.0 and recall 7/15, 11/13 and 5/8, respectively. The
header-or-URL rule has precision 24/34 (TP 24, FP 10) and recall 1.0.
The remaining rules have precision and recall 1.0.

The eighteen G37 multi-file entries are measured separately under the
`correlation` key, with TP 8, FP 0, FN 1, TN 9, precision 1.0 and recall
8/9. The nineteen G43 multi-file entries are measured under
`archive_correlation`, with TP 7, FP 0, FN 1, TN 11, precision 1.0 and
recall 7/8. A multi-file entry's
`expected_rules` is always empty, because a correlation is not a rule; its
`expected_outcome` is `correlation` or `no_correlation`, and its `files`
list names the workspace files, in manifest order. A v14/v15/v16/v17/v18/v19 archive entry
carries `"correlation": "archive_extract_execute"`, naming which correlation
it measures; an entry without the key measures the G37 correlation. A rejected read of a
multi-file fixture (oversize, non-UTF-8, NUL byte) is a mismatch against a
`correlation`/`no_correlation` expectation, counted as a false negative or a
true negative the same way the single-file path counts rejected reads.

## Rules for changing the corpus

- Every fixture value is synthetic (`synthetic_…`, `example.invalid`,
  fake tokens). Never put a real credential, token, key or host in a fixture.
- Adding a rule means adding positive + negative fixtures for it in the same
  change, and re-running the evaluation.
- A new corpus version is a new directory (`corpus/v20/`). v19 is frozen once
  tagged. The evaluator accepts only the manifest schema/version pairs it
  knows; a v20 layout needs its own schema version.
- The evaluator reads only `manifest.json` and `fixtures/` under the given
  directory, bounded (128 KiB manifest, 256 entries, fixture reads capped at
  the per-file limit + 1 byte), rejects symlinks at the file being opened,
  makes no network calls, and omits fixture content from its output.
