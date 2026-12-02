# Threat model and data flow

Status: v0.1.0 prototype. Reviewed documentation date: 2026-10-30.

## Assets

Credentials, private source/data, customer content, integrity of reviewed work, accurate security findings and the owner's authority to stop or pause work. A scan must not create a second leak through logs, stack traces, generated reports or publication artifacts.

## Boundaries

| Boundary | Implemented behavior | Limit |
|---|---|---|
| Invocation → filesystem | Explicit absolute workspace, relative project and explicit file list. The workspace must be a named directory at least two components deep; under a home root it must sit at least one level below the account directory (for example /home/<user>/workspace), so /home and a bare home root are rejected, as is any path with a dot component or a proc/sys/dev/etc/root first component | The owner/caller must authorize that workspace; this is not an OS permission boundary |
| Path → opened object | Reject dot/traversal components, follow no symlinks, use directory descriptors, reject hardlinks/non-regular files | Does not defeat hostile kernel/root, mount replacement or all same-user mutation scenarios |
| Source → findings | Strict UTF-8, bounded content, fixed rule IDs/counts, no matching values or filenames | Selected heuristics miss obfuscated, encoded (other than the base64-decode-to-shell shape covered by G16), contextual and novel threats; a literal credential posted as curl/wget data is covered by G21, a literal credential in a curl/wget Authorization/Cookie header or URL by G23 — the header-name match is case-insensitive since G31, so a lowercase `authorization:` header fires G23 — and a literal credential under another curl/wget header name by G27, and a literal credential in a curl/wget URL under any scheme of two or more characters (http(s), ftp, file, custom schemes) by G35, while a one-character "scheme" (a drive-letter-like `C://`) does not fire; a download saved to a file and then executed as the same file is covered by G25, including the remote-name form (curl -O, plain wget) covered by G29 — the G29 matcher is http(s)-only, so a remote-name download over a non-http(s) URL remains missed — while execution split across scanned files is correlated as a candidate by `correlate_cross_file_download_execute` (G37), wired into scan reports since G40 as the top-level `cross_file_correlations` key; a pair is reported only when the execution file does not itself download the same name (that execution is already covered by the G25/G29 rules on that file, so the correlation only reports pairs the rules miss); correlations carry file indices and a pair count only, never filenames; on a partial scan the block correlates only the inspected files, remaps indices to the manifest and says so (`partial: true`, `files_correlated`); an archive extraction (tar -x, unzip) followed by execution of a script from the extracted tree is covered by G41 as `code.archive_extract_and_execute_candidate` — the script must sit under the archive stem directory or the explicit -C/-d directory, so extraction followed by inspection, an unrelated execution or a top-level file is still missed, and an extraction split across scanned files is correlated as a candidate by `correlate_cross_file_archive_extract_execute` (G43), wired into scan reports since G46 as the top-level `cross_file_archive_correlations` key; a pair is reported only when the execution file does not itself extract the same root (that execution is already covered by the G41 rule on that file, so the correlation only reports pairs the rules miss); correlations carry file indices and a pair count only, never filenames; on a partial scan the block correlates only the inspected files, remaps indices to the manifest and says so (`partial: true`, `files_correlated`); comments can match |
| Opened object → digest | Compare size, inode/device and modification/change metadata before/after reading | Not an atomic filesystem snapshot; same-user adversarial races are not comprehensively defeated |
| Baseline → comparison | Explicitly supplied ordered manifest/hash binding; no auto-approval or writes | A compromised or unreviewed baseline cannot establish trust |
| Runtime → advisory status | Public version observations plus four fixed, dated comparisons | No complete CVE database; backports, trust stores, host runtime and kernel remain unknown |
| Synthetic events → traffic summary | Exact keys/enums, no raw endpoints/payload, aggregate counts only | No live traffic or TLS plaintext is observed |
| Findings → outside parties | No transport or submission implementation | Human/private review and applicable approval required before any future disclosure |

## Data flow

The CLI parses workspace/project/file arguments. `open_workspace` opens the explicit workspace component by component; `open_project` opens the project relative to that descriptor. `read_source` opens each allowlisted file without following links, checks its metadata and reads within limits. `inspect_source` produces hashes, byte counts and candidate rule counts. `scan` assembles a report, adds public runtime version observations and prints it through `main`.

Selected source bytes temporarily enter process memory so that patterns and hashes can be computed. Python memory is not securely zeroized; this suite is not a secret vault or a defense against a compromised interpreter/kernel. Paths are used internally for reading but are not emitted in normal reports. Invalid paths and OS errors become fixed reason codes. CLI errors do not echo rejected arguments. No environment variables, credentials, process environment, browser storage, user home, system logs or provider connector content are inspected. No source is executed by scanning; the scanner and tests themselves must be reviewed before execution. The G37 correlation function takes caller-supplied file bytes and returns index-only candidate pairs; since G40 `scan()` calls it over the files it inspected (retaining the already-read raw bytes, at most 4 MiB, for the duration of the run only) and reports the block as the top-level `cross_file_correlations` key, with a pair reported only when the execution file does not itself download the same name. The G43 archive-extraction correlation function takes the same input shape and returns index-only candidate pairs under its own schema (`bastionglass.cross-file-archive-correlation.v1`); since G46 `scan()` calls it over the files it inspected (retaining the already-read raw bytes, at most 4 MiB, for the duration of the run only) and reports the block as the top-level `cross_file_archive_correlations` key, with a pair reported only when the execution file does not itself extract the same root.

The synthetic traffic API accepts bytes directly, validates a fixed JSON schema and returns counters. No input event is retained in the output. This is a separate function, not an automatic input collector.

## Resource ceilings

128 files; 256 KiB per file; 4 MiB total source bytes read, including failed/raced reads; 512 UTF-8 bytes per relative path and at most 12 components. Source reports contain at most one entry per rule per observed file. Cross-file correlation (G37, function only): 128 files; 256 KiB per file; 4 MiB total; at most 4,096 distinct downloaded names; at most 1,000 correlations, capped and declared. Traffic fixtures: 64 KiB, at most 256 events, maximum 2^30 bytes as a numeric measurement per event. Adapter documents (synthetic harness only, G19): 64 KiB, at most 256 events; forbidden-field rejections disable the adapter past 3 events in one document; dropped events are counted, never silently lost. These are **input limits**, not CPU/RAM quotas enforced by an external sandbox.

## Planned adapter boundary (design only, G7)

No adapter is connected in v0.1.5. The design in [ADAPTERS.md](ADAPTERS.md)
adds one *planned* boundary for a future phase, recorded here so the threat
model stays ahead of the code. v0.1.15 (G19) adds a test-only synthetic
harness (`analyze_adapter_events`) that validates adapter-event documents
without connecting any adapter or telemetry; the row below now describes
both the design and the behaviour the harness enforces on synthetic input.

| Boundary | Planned behavior | Limit |
|---|---|---|
| Adapter output → findings | Adapter documents are untrusted input: exact schema `bastionglass.adapter-event.v1`, bounded (64 KiB, 256 events), metadata fields only, forbidden fields reject the whole event, no executable fields, no network fetch, no subprocess spawn by the tool | An adapter is a new trust boundary, not a trusted component; its findings are observations only, and a compromised or malicious adapter must not be able to execute code, exfiltrate content, or launder claims into proven vulnerabilities. Each adapter needs its own threat-model delta, tests and owner sign-off before it ships (ADAPTERS.md §12). Loopback binding is not authentication: the week of 16–22 Nov 2026 disclosures show DNS rebinding letting a visited web page reach a localhost-bound MCP server with the server's own credentials, so any future adapter transport needs caller authentication (Origin check / token), not just a loopback bind. |

## Current scope and enduring boundaries

v0.1.0 does not implement exploit execution, kernel probing, live packet inspection, TLS interception, eBPF, VPN integration, host firewall changes, malware detonation or automatic deletion/quarantine. This describes today's implementation, not a permanent exclusion of defensive capabilities. The [roadmap](ROADMAP.md) defines future detection, enforcement, network visibility and response work with separate permission and validation gates. No future capability is authorized merely by appearing on that roadmap.

Enduring constraints: no perfect security or uptime guarantee, anti-forensics, bypassing platform shutdown/oversight, unauthorized persistence, or acquisition of accounts, credentials or compute by the suite. Owner-authorized service integration may use scoped credentials through supported secret storage; it must not harvest login sessions or bypass provider restrictions. No version can prove that a container cannot escape or that an unobserved host is patched. Recovery and remediation must honor the owner's stop/pause and platform controls.

An empty finding list means only that the selected patterns did not match the selected readable files. It must never be rewritten as “no malware,” “vulnerability-free,” or “all traffic secure.”
