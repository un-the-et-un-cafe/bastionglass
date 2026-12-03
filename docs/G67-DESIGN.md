# G67 — Phase-2 adapter wiring review

3 Dec 2026 · v0.1.63

## 1. Problem

G19 validates and summarizes caller-supplied synthetic event documents.
G67 exercised that harness and the real workspace scan separately before
recording this review. A syntactically valid event can still make an
incorrect claim. A report needs to preserve where the claim came from
and whether the adapter had usable coverage.

## 2. Semantics and report placement

Follow G40/G46 with an always-present top-level `adapter_observations`
block on `bastionglass.scan.v1` **after adoption**. A stable shape lets
consumers distinguish default-off from enabled-but-unavailable. The
default is `status: not_enabled`, `reason: no_adapter_opt_in`,
`partial: false`, zero coverage counts and an empty `adapters` list.
This states that nothing is connected. Every adapter still requires
separate owner opt-in.

| Level | Proposed fields and semantics |
| --- | --- |
| Block | `status` (`not_enabled`, `observed`, `incomplete`), fixed `reason` (`no_adapter_opt_in`, `all_enabled_adapters_observed`, `adapter_coverage_incomplete`), `partial`, coverage counts (`adapters_enabled`, `adapters_observed`), and `adapters`. Coverage counts sources, never workspace files. |
| Per adapter | Identity from the owner-approved pin (name, version, definition SHA-256), `status` (`observed`, `incomplete`, `disabled`, `unavailable`), `partial`, fixed `reason`, and nullable `disabled_reason` using the applicable reason code for a disable. Reasons include `observed`, `adapter_unavailable`, `invalid_adapter_document`, `adapter_event_forbidden_field`, `adapter_disabled_forbidden_fields`, `adapter_events_dropped`, `adapter_identity_mismatch`, `adapter_permission_denied`, `adapter_interrupted`, `disabled_by_owner` and `source_scan_incomplete`. |
| Per adapter, aggregates | Accepted/rejected counts, `adapter_events_dropped`, count skipped after disable, counts by event type and severity, approved finding IDs and bounded provider-reported count sum. A count unavailable because of failure is null. Only a fully usable observation exposes finding IDs, severity aggregates or the provider count sum. IDs must come from an approved finite vocabulary for the specific adapter. No event paths, timestamps, file hashes, event payloads or per-file matches. |

Use exit 1 (needs review) for a usable adapter `review_required`
finding or incomplete explicitly requested adapter coverage. Informational
observations alone and default-off add no exit trigger. Preserve exit 2
for invocation and workspace boundary rejection and preserve the scan's
existing file completeness and candidate accounting. If the underlying
source scan is partial, emit the coverage failure and suppress adapter
claim aggregates. A dropped or rejected event also makes adapter coverage
partial and withholds claim aggregates, even below the disable threshold.
A failure after parsing must discard earlier claims from that adapter.

Keep observations attributed to their respective pins. Two adapters may
each report a claim about the same file and an adapter may repeat a
scanner rule ID. Neither is folded into the per-file findings, the scan
candidate count, the cross-file correlations or a combined adapter
finding total. No cross-adapter or per-file deduplication is proposed.
This is the interim decision for ADAPTERS.md §13.

## 3. Bounds and harness audit

| Design requirement | Observed through the harness |
| --- | --- |
| §6.2 exact envelope and event keys | Unknown and missing keys, schema mismatch, non-object events, duplicate keys, nonfinite constants, malformed JSON/UTF-8, UTF-16 and parser-depth overflow all yielded `invalid_adapter_document`. See `test_extra_unknown_field_rejects_document`, `test_malformed_documents_rejected` and `test_event_field_validation`. |
| Fixed enums, strict UTC, bounded field types | String members of the enums aggregated as expected. Unknown enums, naive timestamps, non-UTC offset, invalid calendar date, invalid hash and out-of-range or wrong-type counts were rejected. Before G67, a JSON array in an enum field escaped the fixed error as `TypeError`, and a timestamp containing an Arabic-Indic fractional digit was accepted. G67 added enum string checks and ASCII-only timestamp matching. The same validation test now pins fixed rejection. |
| Identity and paths | Wrong event identity and malformed document identity were rejected. A matching synthetic name/version was accepted. This demonstrates internal consistency only. Signed definitions, external pins and hash verification at load remain open. Relative path validation rejected absolute and traversal paths, more than 12 components and over 512 bytes. The harness never opens a target, so descriptor, symlink and manifest-membership checks require the live boundary. See `test_event_field_validation`, `test_malformed_documents_rejected` and the workspace tests. |
| §6.3 byte and event ceilings | Exactly 65,536 bytes and 256 events accepted, 65,537 bytes rejected. At 258 events (under 64 KiB), 256 accepted and two dropped. The dropped forbidden-key event and non-object tail were counted without event validation. JSON decoding still parses the bounded document, including its tail. See `test_g67_document_and_event_caps` and the G19 over-cap test. |
| §7.3 whole-event rejection and disable | Null, mixed-case and executable forbidden keys caused whole-event rejection. In the mixed three-rejection case, two valid events survived and the adapter stayed active. With four rejections, one valid prefix event remained in aggregates, the harness returned `disabled_forbidden_fields`, and two later events (one valid and one forbidden) were counted as skipped. No rejected ID, key or value was echoed by the mixed probe. This matches §7.3's “exceed” wording. §6.2 calls for whole-document rejection of executable keys and §3.6 describes immediate disable for forbidden input, so the current event-level behavior needs reconciliation before adoption. See `test_g67_mixed_threshold_accounting` and the G19 forbidden-field tests. |
| §10 fail closed | Truncated JSON and oversized input raised the fixed code and produced no summary. The next independent valid call succeeded. The harness has no scan caller to record adapter disable or resume a live run. Forbidden fields and over-cap tails have numeric counts, while the disabled status uses the shorter harness string rather than the design's fixed codes. Pre-disable aggregates and cap prefixes remain in the harness summary. Future report integration must treat them as diagnostics only and withhold claims, per §2. |
| §9 aggregate output and release | G19 found only aggregate metadata and no carryover between calls. G67 weak references to the actual decoded document and event expired while the summary remained live. The harness returned under file-open tripwires. This checks object lifetime and lack of file opens on the tested path. |

## 4. Retention

The G40/G46 scan keeps source bytes in a local list while it builds the
report, bounded by the existing 4 MiB `read_source` accounting. The
returned report contains derived observations. Adapter input needs at
most a bounded document during validation and aggregates while assembling
the report. It needs no retention beyond the emitted report and no
adapter store on disk. The owner controls any saved copy of the report.
The lifetime probe measures harness-owned decoded objects. The caller
still owns its input bytes and process memory is not securely erased by
ordinary object release. Live owner-stop deletion is still untested.

## 5. Wiring decision

Keep `analyze_adapter_events` unwired. The default-off placement,
report-only retention and workspace measurements are established for
review. G19's prefix aggregates, lack of a live adapter and untested
failure handling block adoption. G69 queues implementation and wiring
only after the gate in §9 passes, including scan-level positive,
negative, partial, exit-code and whole-benign-workspace coverage.

## 6. False-positive cost

- The 64-script benign workspace went through `scan()`. It returned one
  documented candidate on b04, 63 clean files and zero download or archive
  pairs. Injecting one synthetic review claim per clean file with the same
  identifier as b04 produced 63 accepted review events and one distinct ID.
  All 63 planted false claims survived (100% pass-through on the 63
  scan-clean files). Adding the b04 claim produced 64 accepted events.
  The scan report still had one candidate and no adapter block. There was
  no merge or double-count in the shipped scan path because the harness ran
  separately.
- For corpus v20, four scans (64 and 38 files with expected rules, 64
  and 30 with none) supplied observed paths and file hashes. The input
  set was the 196 single-file `rules` entries in the positive and negative
  categories, grouped by presence of expected rules rather than category
  name. Each file got one event. The 102 rule-bearing labels supplied a
  review event with a single study ID, and the 94 empty labels supplied
  an informational file observation. The harness preserved all counts
  (TP 102, TN 94, FP 0, FN 0, FPR 0/94, recall 102/102) for replay of
  that binary label. This measures transport of preassigned labels. It
  supplies no evidence of detector accuracy, per-rule performance or
  resistance to false claims. The review excludes other corpus categories
  and multi-file correlation labels.
- Cisco assessed a rules-only HIGH+ configuration on the frozen held-out
  MaliciousSkillBench split (839 malicious, 545 harmless). Its reported
  false-positive rate was 4.0% and its recall was 7.7%. That is a separate
  evaluation with independently held-out examples. BastionGlass's
  measured pass-through rates use synthetic metadata about scanned repo
  fixtures. Production adapter FPR and recall remain unknown.
  [Cisco Skill Scanner evaluation](https://cisco-ai-defense.github.io/docs/skill-scanner/recommended-settings)

## 7. Deliberate narrownesses and research

The harness receives bytes, compares identities inside the document and
uses syntactic path validation. Adapter transport, permission enforcement,
source attestation, binding a claim to the actual file version and
revocation still need a concrete adapter. The harness accepts bounded,
nonempty strings as finding IDs. A production adapter needs a fixed
approved ID vocabulary and privacy tests before any IDs are reportable.

- Salt Labs' 1 Dec MCP OAuth findings and the MCP SDK's 2 Oct advisory
  (updated 3 Nov) illustrate separate authorization and transport risks.
  The SDK could forward custom credentials and request bodies across
  origins. These findings support keeping Phase 2 local and treating
  provider-produced metadata as untrusted even with owner authorization.
  [Salt Labs](https://salt.security/blog/registered-is-not-trusted-one-click-account-takeovers-through-mcp-oauth) · [MCP SDK advisory](https://github.com/advisories/GHSA-6prh-2h8m-c8cw)
- AIR's 26 Nov TrojanPony disclosure and 1–2 Dec follow-ups, Knostic's
  20 Nov `@guicai777/mcp-doctor` disclosure covered again on 1 Dec,
  and the 2 Dec node-tar batch (CVE-2026-140234–CVE-2026-140245)
  make the case for reviewing shipped artifacts and their dependencies.
  A benign-looking wrapper or a report from another parser provides
  insufficient evidence of provenance.
  [AIR](https://www.air.security/blog-posts/trojanpony) · [1 Dec follow-up](https://bromure.io/en/blog/the-improved-skill-had-a-dll) · [StepSecurity, 2 Dec](https://www.stepsecurity.io/blog/trojanpony-fake-ai-agent-skill-forks-analysis) · [Knostic](https://www.knostic.ai/blog/an-mcp-config-doctor-that-drops-an-infostealer) · [1 Dec coverage](https://cc.bruniaux.com/security/threats/) · [node-tar advisories](https://github.com/isaacs/node-tar/security/advisories)

- AWS's 30 Nov bulletin 2026-204-AWS (CVE-2026-137930) documents
  sensitive data forwarded on a redirect in Strands Agents Tools.
  Docker's Sandboxes advisory documents reused service approval sending
  a credential to a changed destination (CVE-2026-136998). These
  reinforce the local-only interface and the exclusion of credentials.
  [AWS bulletin](https://aws.amazon.com/security/security-bulletins/2026-204-aws/) · [Docker security announcements](https://docs.docker.com/security/security-announcements/)
- The 17 Nov Stony Brook ContainerBots coverage describes automated use
  of credentials from public container images. In separate research,
  GitGuardian counted 31,088 distinct secrets in Claude Code
  `settings.local.json` files on public GitHub. An adapter store could
  become a second exposure surface. The proposed report is the only
  retained artifact under owner control.
  [GitGuardian](https://blog.gitguardian.com/docker-hub-secrets-ai-agentsuntitled/) · [Stony Brook ContainerBots study](https://containerbots.github.io/index.html)

## 8. Tests

Run `PYTHONPATH=tests python3 -m unittest test_bastionglass.AdapterEvents -v`
to reproduce all 17 harness tests. The five G67 tests cover the benign
workspace, v20 label replay, exact caps and malformed documents, mixed
threshold accounting and release of decoded objects. The G19 field
validation test also exercises the two G67 fixes. The workspace
comparisons call the shipped scan and harness directly.

## 9. Review gate

| ADAPTERS.md §12 item | Status after G67 |
| --- | --- |
| 1. Permission/field/retention/failure declaration and preview | Generic design and proposed report contract reviewed. Actual declaration, enforced permissions and preview await a concrete adapter. |
| 2. Signed release and pinned identity | Synthetic identity consistency covered. Signed release, content pin and load-time mismatch handling await a concrete adapter. |
| 3. Threat-model delta | Generic boundary exists. An adapter-specific delta and approval remain pending. |
| 4. Phase-2 tests | Synthetic malformed/oversized, forbidden fields, cap and retention covered. Permission denial, race/interruption, owner stop and end-to-end failure reporting require live tests. Reconcile forbidden-field policy and suppress claims on partial coverage before wiring. |
| 5. Labeled corpus | G67 replay and fault injection are reproducible test probes. Add a versioned adapter-event corpus extension in the next adoption milestone, with per-rule precision/recall, dropped-event and false-negative measurement, known limits and label provenance. Replaying static labels did not justify a new corpus version here. |
| 6. Privacy regression corpus | Sampled forbidden fields stayed out of summaries. Run the full forbidden-field corpus against the actual adapter and report path before adoption. |
| 7. Independent review | Pending for the concrete trust boundary. |
| 8. Owner sign-off | Pending for the specific adapter. |
