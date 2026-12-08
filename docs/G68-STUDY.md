# G68 — Bounded archive-extraction wrapper adoption review

8 Dec 2026 · v0.1.64

## 1. Scope and method

G68 reviewed only the literal command-position forms `time tar …`,
`time unzip …`, `xargs tar …` and `xargs unzip …`. No wrapper options,
nested commands, shell command strings or other wrappers were evaluated for
adoption. The candidate was the G66 measured prefix inserted immediately
before the existing `tar|unzip` command capture. It was patched into the
matcher only inside study tests; the shipped matcher and correlations are
unchanged.

G41 (`_ArchiveExtractAndExecute`) and G43
(`correlate_cross_file_archive_extract_execute`) both consume
`_ARCHIVE_COMMAND_RE` and `_extraction_roots`. Thus the probe retained shared
root derivation, option parsing, list/create semantics, extraction roots,
execution boundaries and the correlation's same-root suppression. Only the
command-position prefix was changed.

The intended operand boundary is one horizontal space or tab after the
literal wrapper word, followed by the existing command word and its existing
single-line command operand. In particular, the candidate did not parse
`xargs` options, infer stdin, or establish that a command really ran. The
shell lexical context was the existing G41/G43 context: line start, shell
separator, or the existing `sudo` prefix. The matcher is regex-based and does
not track quote state.

The study test `test_g68_wrapper_gate_quotes_and_two_sites` runs both archive
formats and wrapper forms through joined-file inspection and scan, then
through the split-file correlator and scan in both manifest orders. It
separately checks same-file ordering and G43 same-root suppression. The
bounded-input study test confirms the 256 KiB and UTF-8 rejection boundaries
remain in force. All inputs are inert strings; no command or archive is run.

## 2. Measurements

| Form | Intended extraction, G41 and G43 | Leading `echo` control | list mode | quoted operands and filename | Verdict |
|---|---|---|---|---|---|
| `time` | Candidate fires for tar and unzip; joined extraction-before-execution fires once; split pair correlates in either manifest order | Silent | Silent for `tar -tf` and `unzip -l` | **False candidates** for a quoted-semicolon operand and a quoted archive filename containing spaces | Not adopted |
| plain `xargs` | Candidate fires for tar and unzip; joined extraction-before-execution fires once; split pair correlates in either manifest order | Silent | Silent for `tar -tf` and `unzip -l` | **False candidates** for a quoted-semicolon operand and a quoted archive filename containing spaces | Not adopted |

The false candidate is reproducible with inert bytes such as:

```sh
printf '%s\n' 'example; time tar -xzf tool-1.2.3.tar.gz'
sh tool-1.2.3/install.sh
```

The semicolon is data inside single quotes, but the inherited separator
pattern treats it as a command boundary. Replacing `time` with `xargs` produces
the same error. Quoted text without the matching quoted separator and a
leading `echo time tar …` remain silent. The defect is not specific to the
archive parser: it is an unresolved shell-lexing boundary in the command
position recognizer. A quoted archive filename such as `"tool release.tar.gz"`
is also split by the shared whitespace tokenization, derives the false root
`tool`, and matches a later `sh tool/install.sh`. Quoted wrapper text without
a quoted separator, a leading `echo time tar …`, and list mode stay silent.
Adopting either wrapper would expand this known lexical false-positive
surface, so both fail the G66 gate.

The option parser remains shared and behaved consistently: extraction
modes produce roots, `tar -c`/`tar -t` and `unzip -l` do not. The wrappers did
not change filename parsing. Existing literal filename limits remain: archive
names with spaces and shell quoting are not parsed as shell words. The study
pins the resulting false root and false candidate; no filename expansion was
proposed. Malformed UTF-8 is rejected and over-cap source is rejected at
256 KiB. The study also pinned 2,000 wrapped extraction lines plus a final
execution under two seconds on this test runtime.

G43 suppression was checked separately with a second file that itself
extracts the same root: the pair remains suppressed. A same-file wrapper
extraction followed by execution still appears only as the G41 finding, not
as a cross-file correlation. Reversing split-file manifest order preserves
one candidate pair with the remapped indices.

## 3. Benign installer evidence

Reviewed all 64 checked-in `fixtures/benign/` scripts, including the real
command-shaped archive examples: b03 extracts a release and verifies it;
b28/b30 extract archives for later inspection; b32 extracts to `/opt` for
verification; b34/b36/b38 extract data or source trees for local analysis or
build tooling; b55 lists archive contents; b56 applies a local jq filter.
None is an independently collected real installer script, and none contains
a `time` or plain `xargs` archive wrapper. Under the study-only candidate,
all 60 benign shell fixtures remained free of the G41 archive finding. This
negative result does not answer the quoted-separator false positive above,
which is independently reproduced. No installer script was fetched.

## 4. Corpus remeasurement

Because neither form was adopted, the final shipped matcher is behaviorally
identical to the G67 matcher. Re-running `evaluate_corpus` against every
shipped corpus v1–v20 reproduced the exact documented mismatches:

- v1: none; v2–v4: n11; v5: n11/n25; v6: n11/n29.
- v7: n29/n35; v8: n35/n40; v9: n40; v10–v11: none.
- v12–v16: n64; v17: n64 and n87–n96.
- v18–v19: n87–n96.
- v20: n87–n96, n127–n129, and p115–p116.

This confirms the documented shipped behavior and proves no mismatch changed;
it does not qualify an adopted wrapper implementation because none shipped.

## 5. Verdict and limits

**Neither `time` nor plain `xargs` is adopted.** Both pass the intended
positive, leading-echo, list-mode, ordering and split-file controls at both
archive sites, but both fail the required quoted-separator control. Fixing
that would require quote-aware shell lexical analysis, which is outside this
bounded wrapper review. The matcher, report schema, classifications and
runtime behavior are unchanged apart from the study tests and version bump.

This source-only study does not establish that an archive is safe, that an
extractor materializes the inferred root, that an executed file came from the
archive, or that any command ran. It does not measure runtime behavior,
archive contents, root provenance, real-world false-positive rates beyond
the checked-in fixtures, or unrepresented installer scripts.

## 6. Research grounding checked 8 Dec 2026

- StepSecurity's 2 Dec TrojanPony follow-up rechecked 500 surviving fake
  skill forks; it found all 500 still available and 12 related skills still
  listed, including audit passes where malicious payloads sat outside the
  instruction text. This supports treating scanner results as measured
  source evidence, not a safety verdict.
  [StepSecurity, 2 Dec 2026](https://www.stepsecurity.io/blog/trojanpony-fake-ai-agent-skill-forks-analysis)
- GitHub's node-tar advisory page now includes additional advisories
  published 3–7 Dec 2026 after the 2 Dec batch, including archive parser
  differentials, entry framing and resource exhaustion. These concern
  archive implementation behavior, which the literal source matcher cannot
  infer from a command line.
  [node-tar advisories](https://github.com/isaacs/node-tar/security/advisories?state=published)
- Knostic's `@guicai777/mcp-doctor` report (disclosed 20 Nov; follow-up
  coverage 1 Dec) remains relevant as a bundled-executable installer-like
  supply-chain example. No newer Knostic technical follow-up was found in
  this review.
  [Knostic](https://www.knostic.ai/blog/an-mcp-config-doctor-that-drops-an-infostealer)
- Salt Labs' 1 Dec MCP OAuth report remains a trust/authorization example,
  not evidence about archive parsing; no newer technical follow-up was
  found in the reviewed source.
  [Salt Labs, 1 Dec 2026](https://salt.security/blog/registered-is-not-trusted-one-click-account-takeovers-through-mcp-oauth)
- AIR's 26 Nov TrojanPony disclosure remains the original campaign source;
  its 2 Dec StepSecurity follow-up is the newer dated investigation recorded
  above. No newer AIR technical update to the archive/installer angle was
  found through 8 Dec.
  [AIR, 26 Nov 2026](https://www.air.security/blog-posts/trojanpony)

Advisory freshness was rechecked as part of the rotating audit. Python
3.12.16 remains the latest 3.12 listed by Python.org; OpenSSL 3.5.10 remains
the latest covered 3.5 release; Expat 2.11.0 remains the latest release in
its upstream repository. SQLite has moved since G67: the upstream history
now lists 3.55.0 on 7 Dec 2026 and 3.53.7 on 4 Dec. This is the G33
new-upstream-release trigger. G68 does not refresh the advisory snapshot;
that review remains pending under G33. The SQLite rule's threshold is tied to
the October CVE batch's fixed library version 3.54.0, and the new 3.55.0
release notes do not by themselves revise that CVE boundary. [Python
versions](https://www.python.org/doc/versions/) · [SQLite release
history](https://www.sqlite.org/chronology.html) · [OpenSSL releases](https://www.openssl-library.org/source/) · [Expat releases](https://github.com/libexpat/libexpat/releases)

The agent-skill scanner evaluation was refreshed against Cisco's official
Skill Scanner settings, checked 8 Dec 2026. The current page requires
Skill Scanner 2.2.0+, describes a frozen held-out split of 839 malicious and
545 harmless skills, and reports that deterministic rules alone catch about
8% of held-out malicious skills. For its balanced LLM-judge setup, review at
MEDIUM+ reports 66.7% recall and 15.4% false-positive rate; the page warns
that these results are configuration-specific and that the measured split is
61% malicious. This is a newer primary evaluation context than the earlier
rules-only figure cited by G67; it does not evaluate BastionGlass or change
the lexical gate here. [Cisco Skill Scanner, official measured settings]
(https://cisco-ai-defense.github.io/docs/skill-scanner/recommended-settings)
