# G37 design — Cross-file split download-and-execute observation

Status: design + reference implementation, 2 Dec 2026; **wired into `scan()` since G40** (2 Dec 2026) — see §5 for the review decision. The function
`correlate_cross_file_download_execute` in `bastionglass.py` implements
this design.

## 1. Problem

The G25/G29 matchers see one scanned file at a time, so a download
saved in one file and executed in another is missed by every shipped
rule. The evasion is one step past the shape G25 closed: Convex backend
skill issue #64 coached the agent to split download and execution
across two Bash calls in one file; the same split across two files is
the next place a single-file classifier goes blind. The multi-file
chain is also the documented malicious-skill shape: Evoke Security's
attack path has a skill invoke a packaged installer that decrypts a
bundled archive whose extracted script then launches the payload —
download/extract in one file, execution in another. A pre-install gate
write-up (dev.to, 30 Nov 2026) recommends blocking split
download-and-execute flows across skill and context files before
install, which is exactly the observation this correlation provides.
Standing grounding: TrojanPony (AIR Security, 26 Nov 2026 — 487 public
repositories carrying trojanized copies of popular Claude Code skills
whose install step runs the payload), "Do Not Mention This to the User"
(Dec 2026 — 157 confirmed malicious agent skills out of 98,380
analysed; credential theft via remote code execution one of the two
dominant attack strategies), ClawHub deep-research skill audit
(Dec 2026), Salt Labs 1 Dec 2026 MCP OAuth account-takeover paths, AWS
advisory 2026-204-AWS / CVE-2026-137930, Docker Sandboxes
CVE-2026-136998, GitGuardian / Stony Brook ContainerBots 17 Nov 2026.

## 2. Semantics

Input: a list of file bytes, one entry per scanned file, in manifest
order. Output: `{"schema": "bastionglass.cross-file-correlation.v1",
"correlations": [...], "correlations_capped": bool,
"security_verdict": "not_provided"}`.

- Downloads, per file: explicit-output downloads (`curl -o` /
  `--output`, `wget -O` / `--output-document`) via
  `_SPLIT_DOWNLOAD_RE`, and remote-name downloads (`curl -O` /
  `--remote-name`, plain `wget`) via
  `_SPLIT_DOWNLOAD_REMOTE_NAME_RE` + `_remote_name_from_url` — the
  same matchers as G25/G29, so the same scope limits apply.
- Executions, per file: a shell running the file, or the file executed
  directly at a command position — the G25/G29 execution shape, built
  once over the union of downloaded names (longest-first), and run
  over every file. See §3 for why the pattern is built from names
  rather than capturing any filename.
- A pair is one candidate correlation: a name downloaded in file `i`
  and executed in a different file `j`. The correlation entry carries
  `download_file_index`, `execution_file_index`, `pairs` (the count of
  distinct downloaded names executed across that file pair) and
  `classification: "candidate_requires_review"`. Entries are sorted by
  `(download_file_index, execution_file_index)`.
- Same-file pairs are not correlations: a download and execution in
  the same file is the G25/G29 shape, owned by those rules.
- A pair is reported only when the execution file does not itself
  download the same name (G40): that execution is already covered by
  the G25/G29 rules on that file, so the correlation only reports pairs
  the rules miss. Without this, the repo's own 27-file benign set
  correlated once (b26 -> b04 on a shared `installer.sh` name, although
  b04's execution is its own same-file download-and-execute) — the
  documented §6 false-positive cost, measured on a real workspace
  rather than hypothesised. A third file that only executes the name
  still correlates with each downloading file, as in §2's multi-source
  case.
- No ordering across files: a file may execute what a later file
  downloads. File order in the manifest is not evidence of execution
  order.
- A name downloaded in several files and executed in one file is one
  correlation per downloading file: each download is a candidate
  source, and the correlation does not guess which one ran.

Error codes are fixed strings, never values: `invalid_correlation`
(wrong input shape, wrong file count, a non-bytes entry, or more than
`MAX_CORRELATION_NAMES` distinct downloaded names),
`file_limit` (a file over `MAX_FILE_BYTES`, or the total over
`MAX_TOTAL_BYTES`), `unsupported_encoding` (non-UTF-8 input or a NUL
byte) — the same codes `inspect_source` uses for the same failures.

## 3. Why the execution pattern is built from downloaded names

A generic filename capture fails here: the direct-execution branch
matches `"\nsh"` as an executed file named `sh`, consuming the shell
keyword the shell branch needed for the real execution on the next
line, and the shell branch matches `"bash\nsh"` the same way. So a
two-line script `#!/bin/sh` + `sh setup.sh` would correlate nothing.
Building the pattern from the downloaded-name union avoids that —
the captured name must be a downloaded name — and reuses the exact
G25/G29 semantics. Consequence, shared deliberately: the `\b` after
the name means executing `setup.sh.old` matches a download of
`setup.sh`, the same prefix narrowness the G25 rule already has
(verified 2 Dec 2026: the G25 rule fires on `sh setup.sh.old` after
a download of `setup.sh`). One documented narrowness, not two
behaviours; see the recorded audit finding in `docs/MAINTENANCE.md`.

## 4. Bounds and invariants

- Pure function over caller-supplied bytes: no file reads, no network
  calls, no subprocess use, no retained state. The caller owns the
  bounded reads (the same `read_source` path `scan()` uses).
- Bounded inputs: 1–128 files (`MAX_FILES`), 256 KiB per file
  (`MAX_FILE_BYTES`), 4 MiB total (`MAX_TOTAL_BYTES`), at most 4096
  distinct downloaded names (`MAX_CORRELATION_NAMES`) — a manifest
  naming more is rejected instead of correlating, so a hostile
  manifest cannot force a giant alternation. At most 1000
  correlations are returned (`MAX_CORRELATIONS`); past that,
  `correlations_capped` is true and the cap is declared, never
  silently truncated.
- Linear-ish cost: two regex passes per file plus set intersection;
  pinned by the many-downloads timing test (2,000 download lines in
  one file plus an execution in another, and a 128-file manifest,
  both under 2 s).
- No echo: correlations carry file indices and a pair count only.
  Filenames and matching text never leave the function, keeping the
  report redaction invariant (`test_safe_scan_has_no_contents_or_paths`
  class of guarantee).
- A matching name is not the same file: the correlation never
  compares bytes or hashes, never checks the downloaded file exists
  in the manifest, and never claims the executed file is the
  downloaded artifact. Candidate only.

## 5. Wiring decision (decided in G40, 2 Dec 2026 — wired)

The review decided **wire it**, as a top-level `cross_file_correlations`
key on the `bastionglass.scan.v1` report, always present — not a separate
CLI flag. The correlation is a property of the manifest as a whole, and
a flag would leave the default scan blind to the evasion the tool now
measures; the pre-install-gate direction in the field (dev.to pre-install
gate, 30 Nov 2026; NVIDIA SkillSpector, Dec 2026) treats multi-file
analysis as the default scan surface, not an opt-in. The correlation
keeps its own versioned schema (`bastionglass.cross-file-correlation.v1`);
`files[]` and `candidate_findings` are untouched — correlations are not
rule findings, and the corpus evaluator keeps them under a separate key
for the same reason. A scan with a correlation exits 1, the same
"needs review" meaning as a scan with a candidate finding.

1. Report schema: a top-level `cross_file_correlations` key on the
   `bastionglass.scan.v1` report, always present. It carries the
   function's own fields (`schema`, `correlations`,
   `correlations_capped`, `security_verdict`) plus scan-level coverage
   fields: `status` (`correlated` — the correlation ran — or
   `not_correlated`, with the fixed `reason` code), `files_correlated`
   (the manifest indices whose bytes were correlated) and `partial`
   (true when any manifest file was not scanned).
2. Text retention: `scan()` retains the raw bytes it already read (at
   most 4 MiB total, bounded by the existing `read_source` accounting)
   for the duration of the run only, passes them to the correlation
   function, and discards them after the report is built. No new reads,
   no files written, no retention beyond the run.
3. False-positive measurement: the measurement leg is complete on
   labeled data (G38 benign multi-file fixtures pass in both manifest
   orders with sensitivity controls; G39 corpus v12 measures 15 labeled
   pairs at precision/recall 1.0). This review additionally measured
   the correlation on a real multi-file workspace — the repo's own
   27-file benign set — and it fired once (b26 -> b04 on a shared
   `installer.sh` name). That is the §6 cost, measured rather than
   hypothesised, and the wiring lands with the §2 suppression (no pair
   when the execution file downloads the same name itself), after which
   the whole benign set correlates clean, pinned by a test. Residual
   limitation, recorded honestly: the false-positive rate on real
   multi-file workspaces beyond the synthetic and labeled sets is still
   unmeasured; the correlation stays candidate-only
   (`candidate_requires_review`), so a false positive costs a review,
   never a block.
4. Partial-scan semantics (decided by this review, in addition to the
   three §5 questions as written): the correlation runs over the
   successfully inspected files only, indices are remapped to manifest
   indices, and the block declares the coverage (`files_correlated`,
   `partial: true`). If the correlation function rejects (for example
   more than 4096 distinct downloaded names) or no file was inspected,
   the block reports `status: "not_correlated"` with the fixed reason
   code and empty correlations — a correlation failure never fails the
   scan, and a subset is never silently correlated.

## 6. False-positive cost

The documented cost is shared filenames across unrelated scripts:
two scripts that both use `setup.sh`, one downloading it and the
other running a local file of the same name, correlate. Same name is
not same bytes, the download need not exist in the manifest, and no
cross-file ordering is required — so a legitimate multi-file
installer (download in a setup script, run in a deploy script)
fires exactly like the evasion. That is the intended candidate
behaviour: the correlation says "review this pair", never "this is
malicious".

## 7. Deliberate narrownesses

Inherited from G25/G29: remote-name downloads cover any URL scheme of
two or more characters since G56, so a remote-name download over a
non-http(s) URL followed by execution now fires (and flows into this
correlation through the shared matcher regex); a one-character
"scheme" (a drive-letter-like C://) still has no usable local name.
`curl --remote-name-all` and `curl -OJ` are not
covered; execution through `sh -c`, `source` / `.`, or an
environment-variable filename is not covered. New: an
archive-extraction chain is not a download — Evoke's
installer-decrypts-archive-then-runs chain was missed at the
extraction step, because extracting a bundled archive is not a
`curl`/`wget` download; the same-file shape is closed by the G41 rule
(`code.archive_extract_and_execute_candidate`), which matches an
extraction followed by execution of a script under the archive stem
directory or the explicit `-C`/`-d` directory. The chain split across
scanned files (extraction in one file, execution in another) is now
covered by the G43 correlation function
(`correlate_cross_file_archive_extract_execute`), which is not yet
wired into `scan()` — see `docs/G43-DESIGN.md` §5/§9 for the pending
wiring review. The `\b` prefix narrowness (§3) is shared with
G25/G29.

## 8. Tests

`tests/test_bastionglass.py`, Suite class, nine tests:
`test_cross_file_download_and_execute_detected` (positives: both
download forms, direct/`sudo` execution, `/tmp` paths, two-name
pairs, one name downloaded in two files, reverse manifest order),
`test_cross_file_download_and_execute_negatives` (download alone,
execution alone, different names, inspection/removal/comment in the
other file, path mismatches, unusable remote name, `sh -c`, case
mismatch, plus the same-file case where G25 fires and the
correlation stays empty),
`test_cross_file_prefix_name_matches_like_g25` (the shared `\b`
prefix narrowness, pinned as behaviour),
`test_cross_file_download_and_execute_in_shell_scripts` (synthetic
two-file workspace through the tool's own bounded read path, plus
the inspect-only negative workspace),
`test_cross_file_download_and_execute_malformed_not_processed`
(non-UTF-8, NUL, non-bytes, wrong shape/count),
`test_cross_file_download_and_execute_size_cap` (per-file and total
byte caps), `test_cross_file_distinct_download_names_capped` (the
4096-name bound), `test_cross_file_download_and_execute_many_downloads_stay_fast`
(2,000 download lines; 128-file manifest),
`test_cross_file_correlations_capped_at_1000` (4,096 file pairs cap
at 1,000 with the flag set).

## 9. Review gate

Before wiring into `scan()`: a reviewer confirms the §5 decisions,
the G38 benign multi-file fixtures pass, and the threat-model
"Source → findings" row is updated from "correlated by a function
not yet wired into scan reports" to the wired behaviour. A failed
gate blocks the wiring, not honest reporting of the limitation.

Status update (G40, 2 Dec 2026): the gate passed — the §5 decisions are
recorded above (top-level key, always present; raw-byte retention bounded
at 4 MiB for the run only; measurement leg complete on labeled data plus
a real-workspace measurement on the repo's own benign set, with the §2
suppression landing in the wiring; partial-scan semantics decided), the
G38 fixtures pass, corpus v12 still evaluates 132/132 with the
suppression in place, and the threat-model row now states the wired
behaviour. The function is wired into `scan()` as of v0.1.36.
