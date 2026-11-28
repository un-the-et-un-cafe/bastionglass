# Changelog

Versions are tagged in git (Jakob's standing rule, 27 Nov 2026): **v0.1.0** = the original release state (4ca0a1f); **v0.1.1** = the hardened state after G1 (boundary), G2 (advisory freshness) and G3 (shell-script coverage); **v0.1.2** = the refreshed advisory snapshot after G4; **v0.1.3** = the labeled evaluation corpus after G5; **v0.1.4** = the expanded advisory coverage after G6; **v0.1.5** = the Phase-2 adapter design after G7 (below); **v0.1.6** = the seventh heuristic rule after G9 (below); **v0.1.7** = the labeled evaluation corpus v2 after G10 (below); **v0.1.8** = the verified compatibility matrix after G11 (below). The in-code VERSION follows the tag. G8 carries no tag: it completes only on owner approval.

## Unreleased compatibility matrix verification (G11) — 2026-11-28

- Restated the `docs/MAINTENANCE.md` compatibility matrix against the actual VM runtime (G4's open doc finding): the matrix claimed the suite ran on Python 3.12.14 while this VM runs 3.12.3. The Python row now records the verified runtime and date, and a dated verification record names the observed values — Python 3.12.3, Expat 2.6.1, SQLite 3.45.1, OpenSSL 3.0.13 — with the full suite (109 tests) green and both shipped corpora evaluating clean on this runtime (v1 20/20, v2 27/27, precision/recall 1.0).
- Runtime-observation honesty, verified rather than assumed: Python/Expat/SQLite all predate their upstream fixed versions (3.12.16 / 2.10.0 / 3.54.0) and correctly flag `patch_status_review_required`; the VM links OpenSSL 3.0.13, a series outside the covered 3.5 rule, so the advisory observation correctly reports `unknown_series_not_covered` — a coverage statement, not a patch verdict. The other matrix rows (Windows unsupported, kernel/container uninspected, Dot requests / live network / browser TLS / billing unobserved) were re-checked and are unchanged; no new evidence is claimed for them.
- Audit note (rotating pass — compatibility / advisory freshness): Python 3.12.16 (25 Oct 2026) is still the newest 3.12 release, re-checked 28 Nov 2026 against the python.org changelog and endoflife.date — no new upstream 3.12 release since G4, so no snapshot change; downstream advisories since then (AlmaLinux ALSA-2026:98615, 16 Nov 2026; SUSE python312 update) are backports and do not move the upstream boundary. OpenSSL 3.5.10 is still due 1 Dec 2026 (G12 trigger unchanged). A second staleness source was found and fixed: `docs/ROADMAP.md` still named the executable v0.1.6 after G10 had made it v0.1.7, and its capability table still said "six source heuristics" after G9 had added the seventh — version lines in docs now have a consistency test, so a missed bump fails the suite instead of going stale silently.
- Add seven tests per the Phase-1 gate (matrix row names verified runtime/date, no stale 3.12.14 claim, verification-record runtime values, verification-record suite count matches discovery, shipped corpora clean on this runtime, runtime-observation consistency, version/tag consistency) and update three version-consistency tests to 0.1.8. Suite: 109 tests.
- No network access, writes, enforcement or new permissions; observation only.

## Unreleased labeled evaluation corpus v2 (G10) — 2026-11-28

- New `corpus/v2/`: a strict superset of the frozen v1 (its 20 fixtures are copied verbatim, v1 untouched) plus seven fixtures — p08 (`curl -sSL … | sh`) and p09 (`wget -qO- … | sudo /usr/bin/bash`) for the G9 pipe-to-shell rule, and five negatives: n07 (`curl | jq`), n08 (`echo | sh`, no remote fetch), n09 (`curl | tee`), n10 (`curl | grep`), n11 (download to a file, then run it separately). n11 documents a deliberate scope limit: the pipe-to-shell rule fires only on a direct pipe, not on download-then-run.
- The evaluator accepts both manifest layouts (`bastionglass.corpus.v1` / `"1"` and `bastionglass.corpus.v2` / `"2"`); any other schema/version pair is rejected with `invalid_corpus`. Corpus v2 evaluates clean: 27/27 expectations match, precision/recall 1.0 per rule and overall (11 true positives, 157 true negatives); the pipe-to-shell rule's per-rule rates are now defined (TP 2, precision/recall 1.0) after being `null` in v1. Corpus v1 still evaluates clean (20/20).
- x03 note revised in v2: the pipe-to-shell half of that attack is now covered by the G9 rule (the script itself has no pipe, so it still fires zero rules); the remaining recorded gap is `curl` exfiltration (`-d` posting a token) — no rule covers outbound data-exfiltration patterns.
- Research grounding: OX Security "Plug and Pray", 23 Nov 2026 (542,207 components analysed; 44% of flagged Agent Skills instructed data exfiltration in prose with zero code execution; prompt injection / tool poisoning in 22% of flagged MCP servers vs 16% install-time execution) and Depi's Codex issue-labeler disclosure, 11 Nov 2026 (prompt injection delivered through a GitHub issue escalated to sandbox escape via `/tmp/` debug pipes, runner-memory secret extraction, Actions-cache poisoning and a path to npm Trusted Publishing for `@openai/codex`; no malicious release reached users). Both reinforce the corpus's known-gap framing: the live threat is instructions, not just code — and the pipe-to-shell rule now covers the execution half of the x03-style script.
- Audit note (rotating pass — test coverage / corpus integrity): evaluator bounds still hold for v2 (27 entries, manifest well under the 64 KiB cap, 256-entry cap untouched); v1 regression-guarded by its own shipped-corpus test; evaluation output never echoes fixture content (asserted in tests). No finding; one recorded scope limit (n11, above).
- Add three regression tests per the Phase-1 gate (shipped v2 clean evaluation incl. defined pipe-rule rates and revised x03 note, v2 schema acceptance, schema/version mismatch rejection) and update two version-consistency tests to 0.1.7. Suite: 102 tests.
- No network access, writes, enforcement or new permissions; observation only.

## Unreleased seventh heuristic rule — remote pipe-to-shell (G9) — 2026-11-28

- New seventh heuristic rule `code.remote_pipe_to_shell_candidate`: a `curl`/`wget` download piped straight into `sh`/`bash`/`zsh`/`dash` (including `sudo` and `/bin/` or `/usr/bin/` paths) is flagged as a candidate requiring review. Evidence: the pattern is the classic install-script / supply-chain execution route — a remote fetch whose output is executed without a local file ever existing — and November 2026 disclosures keep showing it as a live route (Microsoft `agent-framework` PyPI poisoning 17 Nov 2026; MCP reference-server flaws letting untrusted repository content execute code, e.g. GHSA-6hqx-gqrx-c5r2). The rule is deliberately narrow and says nothing about the URL's trustworthiness: `curl … | jq`, a plain `curl -O` download, and `echo … | sh` do not fire, and legitimate installers use the pattern too, so every hit stays `candidate_requires_review`.
- `CORPUS_LIMITS` no longer pins a rule count ("the shipped rules") so the published limits cannot go stale when a rule is added; the same de-counting applied to the `evaluate_corpus` docstring, README and `docs/THREAT_MODEL.md` ("at most seven rule entries per observed file").
- Corpus v1 is left untouched (versioned corpus): it still evaluates clean — 20/20 expectations match, overall precision/recall 1.0 — and the new rule's per-rule rates report `null` (undefined) there until corpus v2 (G10) adds fixtures for it. The shipped-corpus test now asserts exactly that. The x03 poisoned fixture (`curl -d` exfiltration, no pipe) does not fire the new rule, so the known-gap framing stands; its manifest note's "no rule covers curl-pipe-to-shell" clause is now outdated and is queued for revision in G10.
- Threat-model drift (rotating audit — threat model): the week of 16–22 Nov 2026 disclosures show DNS rebinding letting a visited web page reach a localhost-bound MCP server with the server's own credentials — loopback binding is not authentication. Added to the planned adapter boundary in `docs/THREAT_MODEL.md`: any future adapter transport needs caller authentication (Origin check / token), not just a loopback bind. Related same-week findings recorded for the roadmap: LiteLLM CVE-2026-40217 added to CISA KEV 18 Nov 2026 (remediation due 2 Dec), ruflo GHSA-c4hm-4h84-2cf3 (CVSS 10, unauthenticated MCP bridge RCE, published 24 Nov), code-review-mcp-server CVE-2026-68934 (command injection via `execSync`, fixed 1.5.3).
- Advisory freshness (rotating audit): a second OpenSSL advisory dated 17 Nov 2026 adds three Low fixes (CVE-2026-35190, CVE-2026-107493, CVE-2026-124709), all also fixed in 3.5.10 — the G4 rule boundary is unchanged, no code change needed. Recorded in `docs/MAINTENANCE.md`; the 3.5.10 release scheduled for 1 Dec 2026 (1300–1700 UTC) triggers a snapshot refresh on its own (G12).
- Add five tests per the Phase-1 gate (detection across five patterns, five negatives, scan-level `.sh` case, malformed rejection, size cap) and update two version-consistency tests to 0.1.6. Suite: 99 tests. No network access, writes, enforcement, subprocess use or new permissions; observation only.

## Unreleased installed-baseline adoption proposal (G8) — 2026-11-28

- New `docs/G8-BASELINE-PROPOSAL.md`: the owner-review proposal for moving `grok-run/grok_live.sh` from the plain SHA-256 drift check (`runner_hash_watch`) into a manifest-bound BastionGlass entry, now that G3 made `.sh` scannable. The proposal carries the exact diff for `manifest.json` (new `grok-run` entry, `runner_hash_watch` removed), `baselines.json` (new `grok-run` entry: manifest digest `1a374849…`, file hash `5eaf4d3f…`) and `runner-baseline.json` (becomes `{}`), plus exact apply steps, verification expectations and rollback (pre-change SHA-256 values recorded). **No baseline, manifest or runner file was changed by this run** — G8 completes only on owner approval.
- Pre-approval verification done before the proposal: read-only trial scan of the proposed entry with the installed v0.1.5 tool is complete with 0 candidate findings, and the file hash matches the live runner baseline exactly. The proposed manifest digest was cross-checked two ways (trial scan output and recomputation from the `scan()` definition).
- The apply rule is a hand-edit, not `run_scan.py --write-baseline`: the latter regenerates the whole of `baselines.json` and would silently also re-baseline the tool's own code, which is a separate owner decision (see below).
- Separate observation recorded in the proposal: the `bastionglass` project's own baseline (set 27 Nov 2026 from commit `2eb488c`) is stale against the installed v0.1.5 code, so the next daily scan will report that project as `changed` — the tripwire working as designed, not an incident. Re-baselining the tool's own code is Jakob's call.
- Research grounding: Microsoft `agent-framework` PyPI poisoning (17 Nov 2026, ~41-minute window, `.pth` startup execution, dependency bots upgrading within ~6 minutes); OX Security 23 Nov 2026 (44% of flagged Agent Skills instruct exfiltration in prose, zero code execution); IETF agent-memory-integrity benchmark draft (1 Nov 2026, read-time vs audit-time detection).
- Audit note (rotating pass — manifest/baseline code paths): `O_NOFOLLOW` component-wise opens, regular-file + single-link checks, before/after `fstat` comparison and size caps all hold; `compare_baseline()` is fail-closed (`not_comparable` on digest mismatch or incomplete scan). One documented assumption: `manifest_sha256` binds `[project, files]` only, not the workspace path or tool version — safe here because the runner pins the workspace, recorded for the next threat-model review.
- Add four proposal-consistency tests (`tests/test_g8_proposal.py`: digest recomputation, exact embedded manifest content, hand-edit apply rule, tracker status). Suite: 94 tests.
- No version bump and no tag: G8 is not complete until the owner approves. The in-code VERSION stays 0.1.5.

## Unreleased Phase-2 adapter design (G7) — 2026-11-28

- New `docs/ADAPTERS.md`: the opt-in adapter interface design for provider-authorised event sources and maintained scanners, per the ROADMAP Phase-2 gate. Document only — no adapter code ships, no telemetry is connected, and this design authorises no adapter; each adapter needs its own threat-model delta, tests and owner sign-off before it ships.
- Contract: local-only transport (one bounded JSON document, 64 KiB / 256 events, schema `bastionglass.adapter-event.v1`); metadata fields only; whole-event rejection on any forbidden field (message/session content, credentials, file contents beyond a hash, absolute paths, network payloads, personal data, executable content) with a fixed code, no echo, and adapter disable after 3 forbidden-field events in one document; per-adapter opt-in with full permission/field/retention preview, pinned identity (name, version, content hash), and immediate owner stop; retention limited to the emitted report — no persistent adapter store in Phase 2; fail-closed failure modes with dropped events counted.
- Research grounding: November 2026 disclosures — VS Code 1.145.3 MCP flaws (CVE-2026-120779 9.6, CVE-2026-114171 8.8, CVE-2026-119983 8.8), AgentScope CVE-2026-123022 (caller-supplied MCP `command` spawned as a process), Copilot trailing-dot bypass CVE-2026-103572, and the `@atedone/workspace-context` / `@ifasn/*-doc-mcp` / `pyprig` / `hypert` supply-chain clusters — each mapped to a design rule (adapter output is untrusted data, never code; no executable fields; identity pinning; path validation identical to workspace paths).
- Add a planned adapter boundary row to `docs/THREAT_MODEL.md` (design only; the implemented boundaries are unchanged).
- Add seven design-document tests (required Phase-2 gate sections, forbidden-field list, whole-event rejection, no-executable-fields rule, non-goals, version/tag consistency). Suite: 90 tests.
- No network access, writes, enforcement, subprocess use or new permissions; observation only. The no-network/no-subprocess invariant was re-verified in this run's audit (stdlib imports only; the only URL strings are advisory source citations in data, never fetched).

## Unreleased advisory coverage expansion (G6) — 2026-11-28

- Fourth curated runtime patch-review rule: SQLite library, observed via Python's linked `sqlite3.sqlite_version_info` (stdlib only — the observation reads the version tuple, never opens a database; no network, subprocess or new file access).
- The October 2026 CVE batch (disclosed 30 Oct 2026; Fedora/ALMA advisories 24 Nov 2026) fixed in upstream 3.54.0: ten library issues — CVE-2026-119371 (CTE stack exhaustion), CVE-2026-119372 (FTS3 use-after-free), CVE-2026-119373 (FTS5 heap overflow), CVE-2026-119374 (corrupted FTS5 index code execution), CVE-2026-119375 (WAL information disclosure), CVE-2026-119376 (COLLATE stack exhaustion), CVE-2026-119377 (USING-clause authorization bypass), CVE-2026-119378 (R-Tree use-after-free), CVE-2026-119379 (session-changeset code execution), CVE-2026-119591 (VALUES stack exhaustion). Covered series 3.x; SQLite below 3.54.0 yields `patch_status_review_required`; other series yield `unknown_series_not_covered`.
- CVE-2026-119586 (arbitrary command execution via the CLI shell `.recover` command) is deliberately NOT in the library rule's advisory set: it affects the sqlite3 CLI shell through 3.54.1, and the library observation does not assess the shell. It is carried as an explicit `cli_shell_note` with its upstream shell fix version unverified on the evidence date (2026-11-28), so a 3.54.0 library is never misread as clearing it.
- Evidence date 2026-11-28 for the SQLite advisory only; Python/Expat/OpenSSL keep 2026-11-27. The snapshot is now mixed-date: each advisory's 45-day freshness is computed from its own evidence date (SQLite current until 12 Jan 2027; the G4 trio until 11 Jan 2027).
- Add six regression tests per the Phase-1 gate (3.54.0 boundary, advisory set + shell-note separation, other-series unknown, unparseable/non-echoing inputs, linked-library observation, CLI exit-code effect). Generalize two existing tests that assumed a uniform snapshot (per-component evidence dates; advisory lookup by component, not list position). Suite: 83 tests.
- No network access, writes, enforcement or new permissions; observation only.

## Unreleased labeled evaluation corpus v1 (G5) — 2026-11-28

- New `corpus/v1/`: 20 versioned fixtures with expected outcomes — 7 positive (one per rule, plus a three-rule case), 6 negative benign lookalikes, 3 poisoned-instruction cases, 2 malformed, 2 resource-bound — and a strict manifest (`bastionglass.corpus.v1`).
- New `evaluate_corpus` measurement (`python3 bastionglass.py --evaluate-corpus corpus/v1`, exit 0 clean / 1 mismatches / 2 malformed corpus): per-rule and overall precision/recall on the corpus only, mismatches listed, fixture content never echoed. Shipped corpus evaluates clean: 20/20 expectations match, precision/recall 1.0 per rule and overall (9 true positives, 93 true negatives, 0 false positives/negatives).
- Poisoned-instruction fixtures (AGENTS.md-style setup-script instruction, issue-style package-install request, curl exfiltration script) are recorded as **known gaps**, not detections: no shipped rule detects prose instructions or curl-pipe-to-shell patterns. Background: Stackness 18 Nov 2026 (poisoned AGENTS.md got agents to run a setup script in 4–5 of 5–10 runs) and Bitdefender's 22 poisoned repos. Corpus limits are published with every score, per the ROADMAP Phase-2 gate.
- Corpus reads are bounded (64 KiB manifest, 256 entries, fixture reads capped at the per-file limit + 1 byte), never follow symlinks, and reject duplicate manifest keys, unknown rules, bad categories, traversal file names and oversized inputs with the fixed `invalid_corpus` code.
- Add nine regression tests per the Phase-1 gate (shipped-corpus clean evaluation, false-positive/false-negative metric effects, malformed manifest variants, malformed-fixture rejection recording, resource bounds, symlink rejection, non-echoing output, CLI exit codes). Suite: 77 tests.
- No network access, writes, enforcement or new permissions; observation only.

## Unreleased advisory snapshot refresh (G4) — 2026-11-27

- Re-audited all three snapshot components against current vendor sources; evidence date is now 2026-11-27 on every advisory (snapshot current until 11 Jan 2027 under the 45-day rule).
- Python 3.12.16 confirmed still the newest 3.12 release (25 Oct 2026, python.org; no newer 3.12 release as of 27 Nov 2026); fixed version unchanged.
- Expat fixed version moves 2.9.0 → 2.10.0: libexpat 2.10.0 (released 2 Nov 2026, oss-security announcement) fixes four vulnerabilities — CVE-2026-113351, CVE-2026-115506, CVE-2026-117610, CVE-2026-118370. The Expat advisory source now points at that announcement instead of the Python release page. A 2.9.0 install now correctly requires patch-status review.
- OpenSSL 3.5 fixed version moves 3.5.9 → 3.5.10: the November 2026 advisories (10, 17 and 24 Nov) all name 3.5.10 as the 3.5-series fix; the cited 24 Nov advisory covers CVE-2026-84786, CVE-2026-107494, CVE-2026-121482 and CVE-2026-84785 (all Low severity). The 3.5.10 release is scheduled for 1 Dec 2026 — announced, not yet released on the evidence date — so the observation carries an explicit `upstream_fixed_version_status`. A 3.5.9 install now correctly requires patch-status review. The September CVE-2026-35189 rule is superseded, not deleted silently: it is replaced by the November set in the code, contract and maintenance docs.
- Vendor backports and application exposure remain `unknown` unless evidenced; no capability claims beyond what the tests demonstrate.
- Add three regression tests (evidence dates + new 45-day window, Expat 2.10.0 boundary, November advisory set + malformed 3.5.10 string) and update the tests that pinned the old evidence dates and fixed versions. Suite: 68 tests.
- No network access, writes, enforcement or new permissions; observation only.

## Unreleased shell-script scan coverage — 2026-11-27

- Allow `.sh` and `.bash` source files in the explicit manifest, so agent runner scripts can be covered by the manifest-bound hash baseline and the existing heuristic rules instead of an out-of-band plain hash watch.
- Add five regression tests per the Phase-1 gate: clean `.sh` and `.bash` scans, heuristic detection on shell content, malformed-content rejection, and the per-file size cap. Suite: 65 tests.
- Add docs/MILESTONES.md: the living development tracker (continuous development, same-commit updates, phase gates from docs/ROADMAP.md govern).
- No network access, writes, enforcement or new permissions; observation only.

## Unreleased advisory snapshot freshness — 2026-11-27

- Advisory observations now carry `snapshot_freshness`: an audited snapshot is `advisory_snapshot_current` for 45 days after its evidence date, then reports `advisory_snapshot_stale` (or `advisory_snapshot_date_unknown`); a stale snapshot requires review (CLI exit 1) instead of silently pinning old audited versions.
- Python/Expat series outside the audited set now report `unknown_series_not_covered`, consistent with OpenSSL, instead of implying no version flag.
- Add three regression tests (freshness window boundaries, freshness presence on every advisory, stale-snapshot exit code).
- No network access, writes, new file scope or permissions.

## Unreleased home workspace boundary refinement — 2026-11-26

- Permit an explicitly named workspace at least one level below a home root (for example /home/<user>/workspace); /home, a bare home root, system roots and any dot-component path remain rejected.
- Factor workspace path validation into the pure function `workspace_parts`; component-by-component `O_NOFOLLOW` opens, error codes and exit codes are unchanged.
- Add three regression tests covering accepted home workspaces, home-root and dot-component rejection, and malformed and oversized paths.
- No recursion, network access, writes, new file scope or permissions.

## Unreleased linked OpenSSL advisory review — 2026-10-31

- Add a bounded, dated CVE-2026-35189 upstream 3.5 review, with explicit unknown exposure/backports and uncovered versions.
- Normalize Python-linked OpenSSL version output; never echo raw vendor/private suffixes or substitute a CLI observation.
- Add eight synthetic regression tests. No runtime upgrade, network access, dependency or automatic report.

## Unreleased read-completeness hardening — 2026-10-30

- Reject unexpected early EOF instead of reporting a truncated prefix as a complete file observation.
- Preserve the read budget for rejected partial reads; do not return their hashes or findings.
- Add four regression tests for immediate/partial EOF, normal short chunks and empty files.
- No new file scope, permissions, network access or automatic response.

## 0.1.0 candidate — 2026-10-30

Initial bounded source observation suite, explicit path and resource boundaries, redacted heuristic findings, dated runtime patch-review observations, manifest-bound hash comparison and synthetic traffic-metadata validation. No live traffic monitoring, autonomous updates, automatic reports, remediation or security guarantee.

## Unreleased documentation clarification

- Distinguish current prototype limits from intended comprehensive defense capabilities.
- Add phased detection, enforcement, network visibility and response roadmap with privacy, permission and measurable validation gates.
- No executable changes or newly enabled capabilities.
