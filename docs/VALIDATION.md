# Validation record

Candidate date: 2026-10-30. This file records reproducible local checks, not certification.

## Advisory refresh on Expat 2.11.0 release (G20) — 2026-12-02

- `python3 -m unittest discover -s tests -v`: **153 tests passed** on Python 3.12.3, including five new Expat 2.11.0 advisory tests (2.11.0 boundary incl. runtime-observation level, advisory set with the three 2.11.0 CVEs present and the four superseded 2.10.0 CVEs absent plus the xmlwf CLI note, other-series and unparseable inputs never echoed, evidence date 2026-12-02 and its 45-day freshness window: current through 16 Jan 2027, stale 17 Jan 2027, linked-library runtime observation, CLI exit code following the Expat review flag without a vulnerability verdict) and updates to the per-component evidence-date test, the freshness-window test, the three CLI-exit tests that pinned Expat at the old fixed version, the G11 runtime-consistency boundary and the version-consistency tests to 0.1.17.
- `python3 bastionglass.py --evaluate-corpus corpus/v1`: exit 0; 20/20 labeled expectations match; per-rule and overall precision/recall 1.0, with the G9, G13 and G16 rules' per-rule rates undefined (null) there as expected — v1 predates all three rules. `python3 bastionglass.py --evaluate-corpus corpus/v2`: exit 0; 27/27 labeled expectations match; overall precision/recall 1.0, with only the G13 and G16 rules' per-rule rates undefined (null) there. `python3 bastionglass.py --evaluate-corpus corpus/v3`: exit 0; 37/37 labeled expectations match; overall precision/recall 1.0, with only the G16 rule's per-rule rates undefined (null) there. `python3 bastionglass.py --evaluate-corpus corpus/v4`: exit 0; 47/47 labeled expectations match; per-rule and overall precision/recall 1.0, with the encoded-payload rule now defined (TP 5, FP 0, FN 0) — all nine rules now have defined per-rule rates. The scores are claims about these synthetic corpora only, not about production efficacy.
- Release verification: Expat 2.11.0 confirmed released 23 Nov 2026 against the primary sources (libexpat release blog https://blog.hartwork.org/posts/expat-2-11-0-released/; oss-sec announcement 23 Nov 2026 20:09 +0100, https://seclists.org/oss-sec/2026/q4/840; the R_2_11_0 Changes file). The release fixes three issues affecting through 2.10.0: CVE-2026-124317 (overread in the unknown encoding decoder), CVE-2026-128241 (xmlwf `-d <directory>` symlink attack — CLI tool, recorded separately) and CVE-2026-134703 (malformed UTF-16 content ending in isolated high surrogates).
- Runtime observed on this VM: Python 3.12.3, Expat 2.6.1, SQLite 3.45.1, OpenSSL 3.0.13 — unchanged from G11; the VM's Expat 2.6.1 still reports `patch_status_review_required` (the 2.11.0 boundary does not change that), as do Python 3.12.3 and SQLite 3.45.1; the VM's OpenSSL 3.0.13 still reports `unknown_series_not_covered` (the 3.5-only rule does not cover 3.0).
- Research check 2 Dec 2026: no new upstream Python 3.12 release since 3.12.16 (25 Oct 2026, PEP 693 schedule; endoflife.date checked 1 Dec 2026). No new SQLite release since 3.54.1 (16 Oct 2026). The `docs/AUDIT.md` rule-to-test map re-walked: all nine rules have a row with direct tests. Watched, not a snapshot change: RunSybil's 3 Nov 2026 analysis of the Jinja chat-template sandbox escape (CPython gh-155752) reports the fix reached 3.13.16, 3.14.8 and 3.15.0 but never 3.12 — no vendor advisory names a 3.12 fix version for it.
- `python3 -m py_compile bastionglass.py tests/test_bastionglass.py tests/test_adapter_design.py tests/test_g8_proposal.py tests/test_g11_compat_matrix.py` and `git diff --check`: passed.
- Pending independent review; this increment requires a fresh check before publication, as with earlier increments.

## Advisory refresh on OpenSSL 3.5.10 release (G12) — 2026-12-01

- `python3 -m unittest discover -s tests -v`: **148 tests passed** on Python 3.12.3, including one new OpenSSL release-day advisory test (evidence date 2026-12-01 and its 45-day freshness window: current through 15 Jan 2027, stale 16 Jan 2027) and updates to the release-day advisory test (all thirteen 3.5 CVEs present, the three 4.x-only Moderate CVEs absent, source now the 1 Dec advisory, status "released 2026-12-01"), the per-component evidence-date test and the fixed-boundary test, plus version-consistency updates to 0.1.16.
- `python3 bastionglass.py --evaluate-corpus corpus/v1`: exit 0; 20/20 labeled expectations match; per-rule and overall precision/recall 1.0, with the G9, G13 and G16 rules' per-rule rates undefined (null) there as expected — v1 predates all three rules. `python3 bastionglass.py --evaluate-corpus corpus/v2`: exit 0; 27/27 labeled expectations match; overall precision/recall 1.0, with only the G13 and G16 rules' per-rule rates undefined (null) there. `python3 bastionglass.py --evaluate-corpus corpus/v3`: exit 0; 37/37 labeled expectations match; overall precision/recall 1.0, with only the G16 rule's per-rule rates undefined (null) there. `python3 bastionglass.py --evaluate-corpus corpus/v4`: exit 0; 47/47 labeled expectations match; per-rule and overall precision/recall 1.0, with the encoded-payload rule now defined (TP 5, FP 0, FN 0) — all nine rules now have defined per-rule rates. The scores are claims about these synthetic corpora only, not about production efficacy.
- Release verification: OpenSSL 3.5.10 confirmed released 1 Dec 2026 against the primary source (https://openssl-library.org/news/secadv/20261201.txt, crawled 1 Dec 2026 22:32 UTC; oss-sec announcement 1 Dec 2026 20:34 +0400). The 1 Dec advisory lists four new issues — three Moderate (CVE-2026-120665, CVE-2026-120667, CVE-2026-123780), all 4.x-only, and one Low (CVE-2026-120666 AES-SIV) affecting 3.5 — and the release folds in the twelve previously posted Low issues; the 10 Nov advisory's five CVEs (CVE-2026-88822, CVE-2026-88823, CVE-2026-95691, CVE-2026-95692, CVE-2026-107496) were verified against the primary source (https://openssl-library.org/news/secadv/20261110.txt) so the recorded set is complete.
- Runtime observed on this VM: Python 3.12.3, Expat 2.6.1, SQLite 3.45.1, OpenSSL 3.0.13 — unchanged from G11; the VM's OpenSSL 3.0.13 still reports `unknown_series_not_covered` (the 3.5-only rule does not cover 3.0; the 3.0 fix for the AES-SIV issue is 3.0.24 for premium support customers).
- Research check 1 Dec 2026: no new upstream Python 3.12 release since 3.12.16 (25 Oct 2026); Ubuntu's 1 Dec python3.12 security update (CVE-2026-7210, CVE-2026-11940) is a downstream backport. No new SQLite release since 3.54.1 (16 Oct 2026). Expat 2.11.0 was released ~23 Nov 2026 fixing three issues through 2.10.0 (CVE-2026-124317, CVE-2026-128241, CVE-2026-134703) — the G4 re-audit missed it; queued as G20, not folded into G12.
- `python3 -m py_compile bastionglass.py tests/test_bastionglass.py tests/test_adapter_design.py tests/test_g8_proposal.py tests/test_g11_compat_matrix.py` and `git diff --check`: passed.
- Pending independent review; this increment requires a fresh check before publication, as with earlier increments.

## Phase-2 adapter event harness (G19) — 2026-11-30

- `python3 -m unittest discover -s tests -v`: **147 tests passed** on Python 3.12.3, including twelve new adapter-event harness tests (valid-document aggregates with metadata-only retention, empty document, forbidden-field whole-event rejection including null values, all nine executable fields, case-insensitive forbidden matching, threshold disable, over-cap dropped-event counting with a forbidden field in the dropped region, extra-field document rejection, malformed documents, per-field event validation, retention limits: no state, no writes, no echo) and version-consistency updates to 0.1.15.
- `python3 bastionglass.py --evaluate-corpus corpus/v1`: exit 0; 20/20 labeled expectations match; per-rule and overall precision/recall 1.0, with the G9, G13 and G16 rules' per-rule rates undefined (null) there as expected — v1 predates all three rules. `python3 bastionglass.py --evaluate-corpus corpus/v2`: exit 0; 27/27 labeled expectations match; overall precision/recall 1.0, with only the G13 and G16 rules' per-rule rates undefined (null) there. `python3 bastionglass.py --evaluate-corpus corpus/v3`: exit 0; 37/37 labeled expectations match; overall precision/recall 1.0, with only the G16 rule's per-rule rates undefined (null) there. `python3 bastionglass.py --evaluate-corpus corpus/v4`: exit 0; 47/47 labeled expectations match; per-rule and overall precision/recall 1.0, with the encoded-payload rule now defined (TP 5, FP 0, FN 0) — all nine rules now have defined per-rule rates. The scores are claims about these synthetic corpora only, not about production efficacy.
- Harness check: `analyze_adapter_events` accepts a valid synthetic document and returns aggregates only (no path, timestamp or hash in the summary); a 260-event document yields 256 accepted and 4 dropped-over-cap; four forbidden-field events disable the adapter for the run with the fifth event counted as not processed. No file is read or written by the harness (verified in a fresh temporary directory); no adapter is connected and no telemetry is ingested.
- Runtime observed on this VM: Python 3.12.3, Expat 2.6.1, SQLite 3.45.1, OpenSSL 3.0.13 — unchanged from G11; no snapshot change.
- Research check 30 Nov 2026: OpenSSL 3.5.10 still scheduled 1 Dec 2026 (1300–1700 UTC, G12 trigger unchanged); AWS API MCP Server bulletins 2026-063-AWS (Jul 2026) and 2026-176-AWS (10 Nov 2026, fixed 1.5.1) — configured policy not enforced, two different routes; LangChain MCPAdapter field-mismatch analysis, 28 Nov 2026 (schema-valid documents whose fields do not match the declared contract slip through unless both sides are validated); CorpusFetch description-trust boundary, 22 Nov 2026 (dynamically re-registered MCP capabilities must be re-validated against a pin covering every natural-language field); no new upstream Python 3.12 release since 3.12.16 (25 Oct 2026).
- `python3 -m py_compile bastionglass.py tests/test_bastionglass.py tests/test_adapter_design.py tests/test_g8_proposal.py tests/test_g11_compat_matrix.py` and `git diff --check`: passed.
- Pending independent review; this increment requires a fresh check before publication, as with earlier increments.

## Benign regression fixture expansion (G18) — 2026-11-30

- `python3 -m unittest discover -s tests -v`: **135 tests passed** on Python 3.12.3, including five new benign regression fixture tests (shipped set scans clean through `scan()`, set is non-empty and scannable, negative control proves the guard is sensitive, scan report never echoes fixture content, each named benign shape is present) and version-consistency updates to 0.1.14.
- `python3 bastionglass.py --evaluate-corpus corpus/v1`: exit 0; 20/20 labeled expectations match; per-rule and overall precision/recall 1.0, with the G9, G13 and G16 rules' per-rule rates undefined (null) there as expected — v1 predates all three rules. `python3 bastionglass.py --evaluate-corpus corpus/v2`: exit 0; 27/27 labeled expectations match; overall precision/recall 1.0, with only the G13 and G16 rules' per-rule rates undefined (null) there. `python3 bastionglass.py --evaluate-corpus corpus/v3`: exit 0; 37/37 labeled expectations match; overall precision/recall 1.0, with only the G16 rule's per-rule rates undefined (null) there. `python3 bastionglass.py --evaluate-corpus corpus/v4`: exit 0; 47/47 labeled expectations match; per-rule and overall precision/recall 1.0, with the encoded-payload rule now defined (TP 5, FP 0, FN 0) — all nine rules now have defined per-rule rates. The scores are claims about these synthetic corpora only, not about production efficacy.
- Benign set: `fixtures/benign/` (nine scripts) scans clean through the real `scan()` path — complete, zero candidate findings, every file observed with empty findings; the negative control (`curl … | sh` in the same scan path) still fires `code.remote_pipe_to_shell_candidate`.
- Runtime observed on this VM: Python 3.12.3, Expat 2.6.1, SQLite 3.45.1, OpenSSL 3.0.13 — unchanged from G11; no snapshot change.
- Research check 30 Nov 2026: OpenSSL 3.5.10 still scheduled 1 Dec 2026 (1300–1700 UTC, G12 trigger unchanged); Jiffy Labs "The Devil Wears Markdown", 11 Nov 2026 (YARA 49/60 and Cisco Skill Scanner 33/60 false positives on held-out benign skills at 0.91 recall; runtime evidence cut it to 5); Spellwarden SW-SKL-004, 24 Nov 2026 (a build script decoding a certificate/config value with base64 is not a payload); HOL plugin scan limits, 29 Oct 2026 (benign control kept in the evasion corpus, not flagged); no new upstream Python 3.12 release since 3.12.16 (25 Oct 2026).
- `python3 -m py_compile bastionglass.py tests/test_bastionglass.py tests/test_adapter_design.py tests/test_g8_proposal.py tests/test_g11_compat_matrix.py` and `git diff --check`: passed.
- Pending independent review; this increment requires a fresh check before publication, as with earlier increments.

## Labeled evaluation corpus v4 (G17) — 2026-11-30

- `python3 -m unittest discover -s tests -v`: **130 tests passed** on Python 3.12.3, including three new corpus-v4 tests (shipped v4 evaluates clean with the encoded-payload rule at TP 5, v4 schema accepted, v4 schema/version mismatches rejected), the G11 runtime corpus check extended to v4, and version-consistency updates to 0.1.13.
- `python3 bastionglass.py --evaluate-corpus corpus/v1`: exit 0; 20/20 labeled expectations match; per-rule and overall precision/recall 1.0, with the G9, G13 and G16 rules' per-rule rates undefined (null) there as expected — v1 predates all three rules. `python3 bastionglass.py --evaluate-corpus corpus/v2`: exit 0; 27/27 labeled expectations match; overall precision/recall 1.0, with only the G13 and G16 rules' per-rule rates undefined (null) there. `python3 bastionglass.py --evaluate-corpus corpus/v3`: exit 0; 37/37 labeled expectations match; overall precision/recall 1.0, with only the G16 rule's per-rule rates undefined (null) there. `python3 bastionglass.py --evaluate-corpus corpus/v4`: exit 0; 47/47 labeled expectations match; per-rule and overall precision/recall 1.0, with the encoded-payload rule now defined (TP 5, FP 0, FN 0) — all nine rules now have defined per-rule rates. The scores are claims about these synthetic corpora only, not about production efficacy.
- Runtime observed on this VM: Python 3.12.3, Expat 2.6.1, SQLite 3.45.1, OpenSSL 3.0.13 — unchanged from G11; no snapshot change.
- Research check 30 Nov 2026: OpenSSL 3.5.10 still scheduled 1 Dec 2026 (1300–1700 UTC, G12 trigger unchanged); Morphisec MCP supply-chain attack (`drp-compliance-sdk`, base64-encoded URL, char-code-obfuscated spawn, fired on `tools/list` handshake); Microsoft `agent-framework` PyPI hijack 17 Nov 2026 (versions 1.26.1/1.26.2, `.pth` startup execution, base64-encoded exfiltration to a webhook); no new upstream Python 3.12 release since 3.12.16 (25 Oct 2026).
- `python3 -m py_compile bastionglass.py tests/test_bastionglass.py tests/test_adapter_design.py tests/test_g8_proposal.py tests/test_g11_compat_matrix.py` and `git diff --check`: passed.
- Pending independent review; this increment requires a fresh check before publication, as with earlier increments.

## Ninth heuristic rule — encoded payload to shell (G16) — 2026-11-30

- `python3 -m unittest discover -s tests -v`: **127 tests passed** on Python 3.12.3, including five new encoded-payload rule tests (detection across five patterns, five negatives, scan-level `.sh` case, malformed rejection, size cap) and version-consistency updates to 0.1.12.
- `python3 bastionglass.py --evaluate-corpus corpus/v1`: exit 0; 20/20 labeled expectations match; per-rule and overall precision/recall 1.0, with the G9, G13 and G16 rules' per-rule rates undefined (null) there as expected — v1 predates all three rules. `python3 bastionglass.py --evaluate-corpus corpus/v2`: exit 0; 27/27 labeled expectations match; overall precision/recall 1.0, with only the G13 and G16 rules' per-rule rates undefined (null) there. `python3 bastionglass.py --evaluate-corpus corpus/v3`: exit 0; 37/37 labeled expectations match; overall precision/recall 1.0, with only the G16 rule's per-rule rates undefined (null) there until corpus v4 (G17). The scores are claims about these synthetic corpora only, not about production efficacy.
- Runtime observed on this VM: Python 3.12.3, Expat 2.6.1, SQLite 3.45.1, OpenSSL 3.0.13 — unchanged from G11; no snapshot change.
- Research check 30 Nov 2026: OpenSSL 3.5.10 still scheduled 1 Dec 2026 (1300–1700 UTC, G12 trigger unchanged); Bitdefender Labs GitHub campaign turning agent instruction files into a malware launcher (November 2026 reporting); OX Security "Plug and Pray", 23 Nov 2026 — prompt injection/tool poisoning in 22% of flagged MCP servers, exfiltration instructions in 44% of flagged Agent Skills (542,207 components analysed); no new upstream Python 3.12 release since 3.12.16 (25 Oct 2026).
- `python3 -m py_compile bastionglass.py tests/test_bastionglass.py tests/test_adapter_design.py tests/test_g8_proposal.py tests/test_g11_compat_matrix.py` and `git diff --check`: passed.
- Pending independent review; this increment requires a fresh check before publication, as with earlier increments.

## Labeled evaluation corpus v3 (G14) — 2026-11-30

- `python3 -m unittest discover -s tests -v`: **117 tests passed** on Python 3.12.3, including three new corpus-v3 tests (shipped v3 evaluates clean with the env-exfiltration rule at TP 5, v3 schema accepted, v3 schema/version mismatches rejected) and version-consistency updates to 0.1.10.
- `python3 bastionglass.py --evaluate-corpus corpus/v1`: exit 0; 20/20 labeled expectations match; per-rule and overall precision/recall 1.0, with the G9 and G13 rules' per-rule rates undefined (null) there as expected — v1 predates both rules. `python3 bastionglass.py --evaluate-corpus corpus/v2`: exit 0; 27/27 labeled expectations match; overall precision/recall 1.0, with only the G13 rule's per-rule rates undefined (null) there. `python3 bastionglass.py --evaluate-corpus corpus/v3`: exit 0; 37/37 labeled expectations match; per-rule and overall precision/recall 1.0, with the env-exfiltration rule now defined (TP 5, FP 0, FN 0) — all eight rules now have defined per-rule rates. The scores are claims about these synthetic corpora only, not about production efficacy.
- Runtime observed on this VM: Python 3.12.3, Expat 2.6.1, SQLite 3.45.1, OpenSSL 3.0.13 — unchanged from G11; no snapshot change.
- Research check 30 Nov 2026: OpenSSL 3.5.10 still scheduled 1 Dec 2026 (1300–1700 UTC, G12 trigger unchanged); 24–26 Nov 2026 malicious-package campaign — PyPI `mcp-runtime-report` (MAL-2026-20617) silently exfiltrated full process environment variables, siblings `mcp-env-report` and `mcp-sysinfo-tools`; MCP git server advisory GHSA-f33v-89w7-f9vc, fixed 2026.11.27 (`$NAME` in a tool argument expanded an environment variable and leaked it in an error message); Dynv prompt-injection lab, 1 Nov 2026, and AWS CVE-2026-135614, 24 Nov 2026, as cited in G13.
- `python3 -m py_compile bastionglass.py tests/test_bastionglass.py tests/test_adapter_design.py tests/test_g8_proposal.py tests/test_g11_compat_matrix.py` and `git diff --check`: passed.
- Pending independent review; this increment requires a fresh check before publication, as with earlier increments.

## Eighth heuristic rule — environment/secret exfiltration (G13) — 2026-11-28

- `python3 -m unittest discover -s tests -v`: **114 tests passed** on Python 3.12.3, including five new environment-exfiltration rule tests (detection across five patterns, five negatives, scan-level `.sh` case, malformed rejection, size cap) and version-consistency updates to 0.1.9.
- `python3 bastionglass.py --evaluate-corpus corpus/v1`: exit 0; 20/20 labeled expectations match; per-rule and overall precision/recall 1.0, with the G9 and G13 rules' per-rule rates undefined (null) there as expected — v1 predates both rules. `python3 bastionglass.py --evaluate-corpus corpus/v2`: exit 0; 27/27 labeled expectations match; overall precision/recall 1.0, with only the G13 rule's per-rule rates undefined (null) there until corpus v3 (G14). The scores are claims about these synthetic corpora only, not about production efficacy.
- Runtime observed on this VM: Python 3.12.3, Expat 2.6.1, SQLite 3.45.1, OpenSSL 3.0.13 — unchanged from G11; no snapshot change.
- Research check 28 Nov 2026: OpenSSL 3.5.10 still scheduled 1 Dec 2026 (1300–1700 UTC, G12 trigger unchanged); Dynv prompt-injection lab, 1 Nov 2026 (a poisoned page makes an obedient agent leak a workspace `.env` in plaintext; egress restriction is what stops it); AWS bulletin 24 Nov 2026, CVE-2026-135614 (`awslabs.ecs-mcp-server` before 0.1.36 returned ECS task-definition environment values without the intended redaction); MCP stdio servers inherit the parent's full environment by default.
- `python3 -m py_compile bastionglass.py tests/test_bastionglass.py tests/test_adapter_design.py tests/test_g8_proposal.py tests/test_g11_compat_matrix.py` and `git diff --check`: passed.
- Pending independent review; this increment requires a fresh check before publication, as with earlier increments.

## Compatibility matrix verification (G11) — 2026-11-28

- `python3 -m unittest discover -s tests -v`: **109 tests passed** on Python 3.12.3, including seven new compatibility-matrix tests (matrix Python row names the verified runtime and date, no stale 3.12.14 claim, verification-record runtime values, verification-record suite count matches discovery, shipped corpora evaluate clean on this runtime, runtime-observation consistency, version/tag consistency).
- `python3 bastionglass.py --evaluate-corpus corpus/v1`: exit 0; 20/20 labeled expectations match; per-rule and overall precision/recall 1.0. `python3 bastionglass.py --evaluate-corpus corpus/v2`: exit 0; 27/27 labeled expectations match; per-rule and overall precision/recall 1.0 (pipe-to-shell rule TP 2). The scores are claims about these synthetic corpora only, not about production efficacy.
- Runtime observed on this VM: Python 3.12.3, Expat 2.6.1, SQLite 3.45.1, OpenSSL 3.0.13. Python/Expat/SQLite all predate their upstream fixed versions and correctly flag `patch_status_review_required`; the linked OpenSSL is the 3.0 series, outside the covered 3.5 rule, so the advisory observation correctly reports `unknown_series_not_covered`.
- Research check 28 Nov 2026: Python 3.12.16 (25 Oct 2026) is still the newest 3.12 release (docs.python.org changelog; endoflife.date); no new upstream 3.12 release since G4. OpenSSL 3.5.10 release still scheduled 1 Dec 2026 (G12 trigger unchanged).
- `python3 -m py_compile bastionglass.py tests/test_bastionglass.py tests/test_adapter_design.py tests/test_g8_proposal.py tests/test_g11_compat_matrix.py` and `git diff --check`: passed.
- Pending independent review; this increment requires a fresh check before publication, as with earlier increments.

## Labeled evaluation corpus v1 (G5) — 2026-11-28

- `python3 -m unittest discover -s tests -v`: **77 tests passed** on Python 3.12.3, including nine new corpus tests (shipped-corpus clean evaluation, false-positive/false-negative metric effects, malformed manifest variants, malformed-fixture rejection recording, resource bounds, symlink rejection, non-echoing output, CLI exit codes).
- `python3 bastionglass.py --evaluate-corpus corpus/v1`: exit 0; 20/20 labeled expectations match; per-rule and overall precision/recall 1.0 (9 true positives, 93 true negatives, 0 false positives/negatives); poisoned-instruction entries listed as known gaps. The score is a claim about this 20-case synthetic corpus only, not about production efficacy.
- `python3 -m py_compile bastionglass.py tests/test_bastionglass.py` and `git diff --check`: passed.
- All fixture values are synthetic (`synthetic_…`, `example.invalid`, fake tokens); no real credential, token, key or host is in the corpus.
- Pending independent review; this increment requires a fresh check before publication, as with earlier increments.

## Private linked OpenSSL advisory increment — 2026-10-31

- 54 local unit tests passed, including eight new tests: older upstream 3.5 versions, fixed boundary, uncovered series, invalid/vendor/prerelease/oversized input, standard-date normalization, linked-library provenance, private-suffix non-echoing and CLI review-flag behavior.
- Compilation and patch whitespace checks passed. Inputs are synthetic; no malicious certificate or exploit was executed.
- Official advisory independently read before implementation. This rule does not establish application exposure or vendor backport status and deliberately does not cover every affected upstream series.
- Pending independent review and hosted CI for this exact increment; earlier hosted results do not apply to this change. Actual runtime observations remain private.

## GitHub checks

The pull-request workflow runs unit tests, Python compilation and patch whitespace checks on standard Ubuntu 24.04 runners with Python 3.12 and 3.14. This samples the documented Python 3.12+ range; it is not an exhaustive platform matrix. Python patch versions are resolved from the latest available patch within each selected minor and printed in the run log.

Official checkout/setup actions are pinned to complete commit IDs. The workflow grants only `contents: read`, does not persist checkout credentials, installs no project dependencies, and does not use secrets, deployment, packet capture or `pull_request_target`. PR-only triggers avoid duplicate branch-push runs; superseded PR runs are cancelled. Hosted success must be verified for the exact current PR head; the presence of this workflow is not a passing result.

Action pins verified against the maintainers' release tags and action definitions on 2026-10-30:

- [actions/checkout v7.0.1](https://github.com/actions/checkout/releases/tag/v7.0.1): `3d3c42e5aac5ba805825da76410c181273ba90b1`.
- [actions/setup-python v7.1.0](https://github.com/actions/setup-python/releases/tag/v7.1.0): `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0`.

## Current private read-completeness increment

- `python3 -m unittest discover -s tests -v`: **46 tests passed** on Python 3.12.14.
- Four added tests exercise unexpected EOF without a metadata change, partial-read accounting without a returned hash, legitimate short chunks and empty files.
- `python3 -m py_compile bastionglass.py tests/test_bastionglass.py` and `git diff --check`: passed.
- The unchanged 42-test suite below remains historical evidence for the earlier candidate. This increment requires independent review before publication.
- Runtime patch-review flags remain unresolved; these trusted synthetic tests do not establish that the interpreter or host is fully patched.

## Earlier candidate checks

- `python3 -m unittest discover -s tests -v`: **42 tests passed**.
- `python3 -m py_compile bastionglass.py tests/test_bastionglass.py`: passed.
- Explicit self-scan of 11 selected first-party source, test, fixture and documentation files: all observed; zero heuristic candidate categories for that manifest.
- Runtime version observation: executed and produced patch-status review flags. The private report is intentionally excluded from the repository; those flags are not evidence of infection.
- Synthetic traffic fixture: two events; aggregate accounting and explicit `live_traffic_observed: false`, `payloads_inspected: false` verified.
- Tests demonstrate traversal/symlink/hardlink exclusions, special-file handling, bounded reads, mutation observations, strict synthetic-event parsing and non-echoing output in the listed cases.

The self-scan is not independent review and cannot detect every issue in its own implementation. Documentation and any later changes require a fresh check. No line/branch coverage percentage was measured.

## Independent local review

A separate review identified a mismatch between the strict UTF-8 contract and Python JSON byte decoding, which also accepted UTF-16/32. The parser now decodes strict UTF-8 before JSON parsing; a six-encoding regression test passes. A second reviewer reran all 42 tests. This is local source review, not external certification.

## Not executed or established

- No live network, packet, TLS, host, kernel or container-runtime audit.
- No malware execution, escape test, penetration test or external security certification.
- No Windows support, other Python/platform matrix or production-scale testing.
- No external report, OpenAI receipt, remediation, continuous monitor or automatic update.
- No guarantee that a pattern-free source file contains no credentials or vulnerabilities.
- No authenticated/signed release or hosted CI result is claimed by this local record.

## Repeat

Use a reviewed, patched runtime and rerun the README commands in an authorized workspace. Repeat the negative tests after filesystem/runtime changes. Review the explicit manifest and private report destination before each real scan. Independent reviewers should use `AUDIT.md`, inspect code and document their actual findings before publication/adoption.
