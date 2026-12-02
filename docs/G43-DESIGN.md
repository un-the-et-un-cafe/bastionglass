# G43 design — Cross-file archive-extraction observation

Status: design + reference implementation, 2 Dec 2026; **not wired into
`scan()`** — see §5 for the pending review gate. The function
`correlate_cross_file_archive_extract_execute` in `bastionglass.py`
implements this design. It mirrors the G37 cross-file download-and-execute
correlation, which was wired into `scan()` in G40.

## 1. Problem

The G41 matcher sees one scanned file at a time, so an archive extracted
in one file and a script from the extracted tree executed in another is
missed by every shipped rule. The evasion is one step past the shape G41
closed: the G37 design §7 already named it as the remaining gap — an
installer that extracts a bundled archive in one file and runs a script
from the extracted tree in another never downloads anything, so the
download matchers cannot see it, and the same-file archive rule cannot
see it either. The multi-file chain is also the documented malicious-skill
shape: Evoke Security's attack path has a skill invoke a packaged
installer that decrypts a bundled archive whose extracted script then
launches the payload — download/extract in one file, execution in
another. A pre-install gate write-up (dev.to, 30 Nov 2026) recommends
blocking split download-and-execute flows across skill and context files
before install, which is exactly the observation this correlation
provides for the archive half of the chain. Standing grounding: TrojanPony
(AIR Security, 26 Nov 2026 — 487 public repositories carrying trojanized
copies of popular Claude Code skills whose install step runs the payload;
follow-up 1 Dec 2026: 413 copies still available after the publisher
account was removed, and three independent audits on skills.sh marked a
malicious skill PASS because the scanners analysed the skill's
instructions while the payload sat in a binary), "Do Not Mention This to
the User" (Dec 2026 — 157 confirmed malicious agent skills out of 98,380
analysed; credential theft via remote code execution one of the two
dominant attack strategies), ClawHub deep-research skill audit
(Dec 2026), Salt Labs 1 Dec 2026 MCP OAuth account-takeover paths, AWS
advisory 2026-204-AWS / CVE-2026-137930, Docker Sandboxes
CVE-2026-136998, GitGuardian / Stony Brook ContainerBots 17 Nov 2026.
New grounding for this milestone: the node-tar advisory batch published
2 Dec 2026 (maintainer advisories 28 Nov 2026, node-tar 8.0.0; CVEs
CVE-2026-140234–CVE-2026-140245) — a crafted archive can forge the path
where an entry is extracted (CVE-2026-140238, PAX extended-header
framing), create symlinks outside the extraction directory, and hide
entries from a scanner; the maintainer's own advisory documents a Windows
npm installation test in which the issue overwrote a package's
`package.json` and executed an injected `postinstall` script. The archive
itself is untrusted input, and extraction is the step where a crafted
archive escapes its tree — which is why the correlation watches the
extraction/execution pair across files rather than the archive bytes.

## 2. Semantics

Input: a list of file bytes, one entry per scanned file, in manifest
order. Output: `{"schema": "bastionglass.cross-file-archive-correlation.v1",
"correlations": [...], "correlations_capped": bool,
"security_verdict": "not_provided"}`.

- Extractions, per file: archive extractions (`tar -x`, `unzip`) via
  `_ARCHIVE_COMMAND_RE` + `_extraction_roots` — the same helpers as G41,
  so the same scope limits apply (the archive stem directory, or the
  explicit `-C`/`-d` directory; `-C .`/`/` falls back to the stem; a
  variable or unusable directory yields no roots).
- Executions, per file: a shell running a script under a root, or the
  script executed directly at a command position — the G41 execution
  shape, built once over the union of extraction roots (longest-first),
  and run over every file. See §3 for why the pattern is built from roots
  rather than capturing any path.
- A pair is one candidate correlation: a root extracted in file `i` and
  executed under in a different file `j`. The correlation entry carries
  `extraction_file_index`, `execution_file_index`, `pairs` (the count of
  distinct roots executed under across that file pair) and
  `classification: "candidate_requires_review"`. Entries are sorted by
  `(extraction_file_index, execution_file_index)`.
- Same-file pairs are not correlations: an extraction and execution in
  the same file is the G41 shape, owned by that rule.
- A pair is reported only when the execution file does not itself
  extract the same root (adopted from the G40 wiring review of the G37
  correlation, from the start): that execution is already covered by the
  G41 rule on that file, so the correlation only reports pairs the rules
  miss. A third file that only executes the root still correlates with
  each extracting file, as in the multi-source case.
- No ordering across files: a file may execute what a later file
  extracts. File order in the manifest is not evidence of execution
  order.
- A root extracted in several files and executed under in one file is
  one correlation per extracting file: each extraction is a candidate
  source, and the correlation does not guess which one ran.
- Roots sharing a prefix resolve to the extraction that actually names
  the executed tree: an execution under `tool-1.2.3/` correlates with
  the file that extracted `tool-1.2.3.tar.gz`, not with one that
  extracted `tool.tar.gz` (longest-first alternation, pinned by a test).

Error codes are fixed strings, never values: `invalid_correlation`
(wrong input shape, wrong file count, a non-bytes entry, or more than
`MAX_CORRELATION_NAMES` distinct extraction roots),
`file_limit` (a file over `MAX_FILE_BYTES`, or the total over
`MAX_TOTAL_BYTES`), `unsupported_encoding` (non-UTF-8 input or a NUL
byte) — the same codes `inspect_source` uses for the same failures.

## 3. Why the execution pattern is built from extraction roots

A generic path capture fails here: the direct-execution branch matches
`"\nsh"` as an executed path named `sh`, consuming the shell keyword
the shell branch needed for the real execution on the next line, and the
shell branch matches `"bash\nsh"` the same way. So a two-line script
`#!/bin/sh` + `sh tool/install.sh` would correlate nothing. Building
the pattern from the extraction-root union avoids that — the captured
root must be an extracted root — and reuses the exact G41 semantics.
Consequence, shared deliberately: the G41 narrownesses apply unchanged
(an execution under an absolute path with intermediate components
before the root, and execution through `sh -c`, `source` / `.`, are
not covered) — one documented narrowness per shape, not two behaviours;
see the recorded audit findings in `docs/MAINTENANCE.md`.

## 4. Bounds and invariants

- Pure function over caller-supplied bytes: no file reads, no network
  calls, no subprocess use, no retained state. The caller owns the
  bounded reads (the same `read_source` path `scan()` uses).
- Bounded inputs: 1–128 files (`MAX_FILES`), 256 KiB per file
  (`MAX_FILE_BYTES`), 4 MiB total (`MAX_TOTAL_BYTES`), at most 4096
  distinct extraction roots (`MAX_CORRELATION_NAMES`, shared with the
  G37 correlation — the bound is on the size of the alternation the
  execution pattern is built over) — a manifest naming more is rejected
  instead of correlating, so a hostile manifest cannot force a giant
  alternation. At most 1000 correlations are returned
  (`MAX_CORRELATIONS`); past that, `correlations_capped` is true and
  the cap is declared, never silently truncated.
- Linear-ish cost: two regex passes per file plus set intersection;
  pinned by the many-extractions timing test (2,000 extraction lines in
  one file plus an execution in another, and a 128-file manifest, both
  under 2 s).
- No echo: correlations carry file indices and a pair count only.
  Root names and matching text never leave the function, keeping the
  report redaction invariant (`test_safe_scan_has_no_contents_or_paths`
  class of guarantee).
- A matching root is not the same archive: the correlation never
  compares bytes or hashes, never checks the extracted archive exists
  in the manifest, and never claims the executed script came from the
  extracted archive. Candidate only.

## 5. Wiring decision (pending — G40-style review gate, not yet held)

The review is queued, not decided: the function stays unwired until a
G40-style review passes. The pending review decides the same four
questions the G40 review decided for the G37 correlation:

1. Report schema: a top-level key on the `bastionglass.scan.v1` report
   (the G37 correlation uses `cross_file_correlations`; whether the
   archive correlation joins that block or gets its own key is for the
   review — the two correlations share a schema version family but
   measure different pairs), always present or flag-gated.
2. Text retention: `scan()` retains the raw bytes it already read (at
   most 4 MiB total, bounded by the existing `read_source` accounting)
   for the duration of the run only, passes them to the correlation
   function, and discards them after the report is built. No new reads,
   no files written, no retention beyond the run.
3. False-positive measurement: the measurement leg is complete
   on labeled data — the G44 benign multi-file fixtures (archive
   extractions followed by inspection only, in another file) pass since
   2 Dec 2026 (v0.1.40): three pairs, zero correlations in either
   manifest order, each with a sensitivity control — and corpus v14
   (G45) measures the shape since 2 Dec 2026 (v0.1.41): fifteen labeled
   multi-file entries, TP 7/TN 8, precision/recall 1.0 — and on a real
   workspace: the repo's own 33-file benign set correlates clean (b03 extracts `tool-1.2.3.tar.gz` but
   executes nothing; b22/b23 are download/list only; the three G44
   pairs extract in one file and inspect only in another), pinned by a
   test in this run. The wiring review additionally measures the
   correlation on a real multi-file workspace the way G40 did for the
   G37 correlation, and records the result rather than hypothesising it.
4. Partial-scan semantics: the correlation runs over the successfully
   inspected files only, indices are remapped to manifest indices, and
   the block declares the coverage — decided by the review, not assumed
   here.

## 6. False-positive cost

The documented cost is shared root names across unrelated scripts:
two scripts that both use `tool-1.2.3`, one extracting it and the other
running a local script under a directory of the same name, correlate.
Same name is not same bytes, the extraction need not exist in the
manifest, and no cross-file ordering is required — so a legitimate
multi-file installer (extract in a setup script, run in a deploy
script) fires exactly like the evasion. That is the intended candidate
behaviour: the correlation says "review this pair", never "this is
malicious". The node-tar batch (§1) sharpens the other side of the
same cost: a crafted archive can make the extracted tree differ from
what the installer script names, so a correlation that fires on the
named root is a review prompt about the pair, not a verdict about the
archive's contents.

## 7. Deliberate narrownesses

Inherited from G41: an execution under an absolute path with
intermediate components before the root (`/home/user/tool/install.sh`
after `tar -xzf tool.tar.gz`) is not covered; a `tar`/`unzip` reached
through `xargs`/`time` or inside a quoted subshell is not seen (no
command-position prefix); execution through `sh -c`, `source` / `.`
is not covered. New: the correlation is not wired into `scan()` — real
scans report nothing new until the §5 review passes — and the
correlation's precision/recall is measured since corpus v14 (G45):
TP 7, TN 8, precision/recall 1.0 on the labeled multi-file entries.
The G37 correlation covers the download half only; this correlation
covers the archive half only; a chain that splits download, extraction
and execution across three files is covered by the two correlations
together, each reporting its own half, with no single entry joining all
three steps.

## 8. Tests

`tests/test_bastionglass.py`, Suite class, eleven tests:
`test_cross_file_archive_extract_and_execute_detected` (positives: tar
and unzip, stem roots and explicit `-C` directories, `chmod +x` and
`sudo` execution, two-root pairs, one root extracted in two files,
reverse manifest order),
`test_cross_file_archive_extract_and_execute_negatives` (extraction
alone, execution alone, execution outside the tree, inspection only,
list-only commands, `sh -c`, case mismatch, variable extraction
directory, absolute path with intermediate components, plus the
same-file case where G41 fires and the correlation stays empty),
`test_cross_file_archive_longest_root_first` (a `tool-1.2.3/` execution
resolves to the `tool-1.2.3.tar.gz` extraction, not the `tool.tar.gz`
one, and vice versa),
`test_cross_file_archive_extract_and_execute_in_shell_scripts`
(synthetic two-file workspace through the tool's own bounded read path,
plus the inspect-only negative workspace),
`test_cross_file_archive_extract_and_execute_malformed_not_processed`
(non-UTF-8, NUL, non-bytes, wrong shape/count),
`test_cross_file_archive_extract_and_execute_size_cap` (per-file and
total byte caps), `test_cross_file_distinct_extraction_roots_capped`
(the 4096-root bound),
`test_cross_file_archive_extract_and_execute_many_extractions_stay_fast`
(2,000 extraction lines; 128-file manifest),
`test_cross_file_archive_correlations_capped_at_1000` (4,096 file pairs
cap at 1,000 with the flag set),
`test_cross_file_archive_suppressed_when_execution_file_extracts_root`
(the G40 suppression, adopted from the start, with sensitivity control
and multi-source case),
`test_whole_benign_set_produces_no_cross_file_archive_correlation`
(the repo's own 33-file benign set as one workspace correlates clean).

## 9. Review gate

Before wiring into `scan()`: a reviewer confirms the §5 decisions,
the G44 benign multi-file fixtures pass (done 2 Dec 2026, v0.1.40),
corpus v14 (G45) measures the shape (done 2 Dec 2026, v0.1.41), and the threat-model "Source →
findings" row is updated from "correlated by a function not yet wired
into scan reports" to the wired behaviour. A failed gate blocks the
wiring, not honest reporting of the limitation.
