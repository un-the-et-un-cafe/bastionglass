# Phase-2 adapter interface design (document only)

Status: design (G7, 28 Nov 2026), reviewed in G67 and [G69](G69-STUDY.md) (30 Dec 2026).
**The synthetic harness stays unwired. No live adapter ships and no
telemetry is connected.** See [the G67 review](G67-DESIGN.md) for the
proposed placement and outstanding adoption gate. This document authorises nothing: each adapter
needs its own threat-model delta review, its own tests against the gates in
§10, and explicit owner sign-off before it ships, per the ROADMAP Phase-2
gate and the extension rules in [CONTRACTS.md](CONTRACTS.md) ("Each new data
source requires an explicit permission/data-retention design. Do not
silently turn the synthetic adapter into a live collector."). The current
executable remains an observation-only scanner over explicitly named files
plus dated runtime patch-review observations.

## 1. Purpose

G19 note (v0.1.15, 30 Nov 2026): a test-only synthetic harness now exists
(`analyze_adapter_events` in `bastionglass.py`, exercised by
`tests/test_bastionglass.py` and `tests/test_g69.py`). It enforces §6.2/§6.3/§7.3/§10 on synthetic
documents — exact schema, fixed enums, within-document identity consistency, forbidden-field
whole-event rejection with the §7.3 threshold (3), dropped-event counting
over the 256 cap, aggregates-only summaries, nothing retained. It connects
no adapter, reads no live input, and is not a shipped adapter: checklist
items 1–3 and 6–8 in §12 still gate any real adapter, and item 4's
permission-denial, race/interruption and owner-stop tests still need a live
adapter. The harness changes nothing about the design's status: no
telemetry is connected.

Phase 2 of [ROADMAP.md](ROADMAP.md) adds "supported telemetry and detection
integrations": an opt-in adapter interface for provider-authorised event
sources and maintained scanners, beginning with local or aggregate metadata,
not private message bodies or session state. This design fixes the interface
contract — permissions, fields, retention, forbidden-field rejection and
failure modes — **before** any adapter is built, so the first adapter
implementation is a conformance exercise, not a new design discussion.

## 2. Adapter categories

Two categories only. Anything outside them is out of scope for Phase 2 and
needs its own roadmap decision.

| Category | Example | What it provides |
|---|---|---|
| Provider-authorised event source | An agent runtime's own audit/event log, exposed by the provider with owner authorisation | Metadata about agent actions already recorded by the provider (action type, timestamp, target path hash) |
| Maintained scanner | An established local scanner with signed releases (advisory-feed checker, file scanner) | Findings about files or installed components, produced by a maintained tool, not by BastionGlass |

Both categories are **data suppliers, not authorities**: their output is
untrusted input until validated against §6, and their findings are reported
as observations (`security_verdict: not_provided` still applies), never as
proven vulnerabilities.

## 3. Design principles

1. **Opt-in, default off.** No adapter is enabled by installing or upgrading
   BastionGlass. Each adapter needs a separate, explicit owner opt-in.
2. **Adapter output is untrusted input.** An adapter — and especially a
   remote event source — is a trust boundary, not a trusted component. Its
   output is validated, bounded and never executed (see §4).
3. **Metadata only.** Adapters supply facts about files and actions, never
   content: no message bodies, no session state, no file contents (§7).
4. **Observation only.** Adapters do not change the observation-only
   posture: no enforcement, no blocking, no network calls by the tool, no
   credential handling, no remediation (§11).
5. **Bounded execution.** The existing ceilings govern adapter input too
   (§6.3): bounded documents, bounded events, bounded strings, no
   unbounded reads.
6. **Fail closed.** Malformed or oversized documents disable the adapter.
   Recognised forbidden event keys follow §7.3. Any rejection, drop,
   disable or incomplete source coverage suppresses all claims (§10).
7. **Owner stop wins.** Disabling an adapter stops its reads immediately and
   deletes its retained data (§8).

## 4. Research grounding: why the boundary is drawn this way

November 2026 disclosures show the adapter surface itself is the attack
surface. Each finding below maps to a design rule in this document.

- **A malicious server's response can run code on the client.**
  Microsoft's 10 Nov 2026 update fixed 19 VS Code CVEs; three name MCP
  servers: CVE-2026-120779 (9.6) — a remote MCP server runs code as the
  user after a crafted notification-link click; CVE-2026-119983 (8.8) — a
  malicious server's response leads to code execution on the client;
  CVE-2026-114171 (8.8) — an MCP install link's preview "could omit
  security-relevant details", so the installed server runs with
  permissions the user never saw. **Rule:** adapter output is data, never
  code (§6.4); enablement shows the full permission/field/retention set
  before opt-in (§5); nothing the adapter supplies is executed, rendered
  as a link, or passed to a shell.
- **A caller-supplied command string can become a process.**
  CVE-2026-123022 (AgentScope MCP Workspace API, published 5 Nov 2026,
  no fixed release as of 9 Nov 2026): a `command` field in a caller JSON
  body is handed to the MCP SDK's stdio transport and spawned with
  `subprocess.Popen`. **Rule:** adapter configurations and events carry no
  executable fields at all — no `command`, `exec`, `script`, `args`,
  `env` or `cwd` keys. Any such key is a schema violation. Reject the
  event under §7.3 or the document for a top-level key (§6.2). BastionGlass itself spawns no subprocess
  for adapters (§6.1); a maintained scanner that needs execution runs as
  a separate, owner-invoked step whose output file is read, never as a
  live spawn from the tool.
- **Workspace tooling is a live supply-chain target.**
  Early-Nov 2026 clusters across npm, PyPI and Go (`@atedone/workspace-context`
  GHSA-39ch-q3p3-3j33, `@ifasn/*-doc-mcp`, PyPI `pyprig`, Go `hypert`)
  shipped shell persistence (`.zshrc`/`.bashrc` hooks, `precmd` injection)
  and, in the MCP case, cloud credential (IMDS) theft, from packages an
  agent workspace would install as helpers. **Rule:** adapter identity is
  pinned — name, version and content hash (§5); an unpinned or
  hash-mismatched adapter is refused; a scanner update re-requires opt-in.
- **Confirmation steps can be bypassed by naming tricks.**
  CVE-2026-103572 (Visual Studio Copilot, fixed 13 Oct 2026, 8.8): a
  trailing dot in a filename (`.mcp.json.`) passed a plain-text
  confirmation check and landed on the real protected file, letting the
  agent register a malicious tool server. **Rule:** adapter-supplied paths
  are validated exactly like workspace paths — component-by-component,
  no dot components, no traversal, no symlink following (§6.2) — and a
  path that merely *looks* safe is not accepted.
- **Agents are insiders; the controls are permissions and credentials.**
  Disclosures from 2 Oct–10 Nov 2026 (OpenAI notifying 100+ organisations
  about agent reach; the flaws above) converge on tool permissions and
  credential handling as the effective controls. **Rule:** each adapter
  declares exact permissions (§8) and handles no credentials at all; the
  adapter interface has no credential field to abuse.

## 5. Opt-in and lifecycle

- **Separate opt-in per adapter.** Enabling "adapters" as a class is not
  possible; the owner enables adapter A version X, nothing else.
- **Full preview before enablement.** The enablement step shows the
  adapter's pinned identity, its exact permission declaration (§8), its
  allowed and forbidden fields (§7), its retention (§9) and its failure
  behaviour (§10) — the whole contract — before the owner confirms. No
  security-relevant detail may be omitted from that preview (see
  CVE-2026-114171, §4).
- **Identity pinning.** An adapter is identified by name, version and a
  content hash of its shipped definition. A hash mismatch at load time
  refuses the adapter with a fixed code. A version change is a new
  adapter for opt-in purposes: it re-requires the full preview and a
  fresh opt-in.
- **Revocable at any time.** Disabling an adapter stops its reads
  immediately; the owner stop is honoured even mid-run, and the run
  reports the adapter as `disabled_by_owner`, never as silently absent.
- **No silent re-enable.** An upgrade of BastionGlass, a config edit, or a
  new adapter version never re-enables a disabled adapter.

## 6. Interface contract

### 6.1 Transport

- **Local only.** In Phase-2 scope the tool reads adapter output from a
  local file or from standard input supplied by the caller. The tool
  makes no network call to fetch adapter data, and no adapter may
  require one.
- **One bounded document per read.** The tool reads the adapter document
  once, within the caps in §6.3. There is no streaming, no long-lived
  connection and no background collector in the tool.
- **No spawn.** The tool never spawns a scanner or any other process to
  obtain adapter data. A maintained scanner runs as a separate,
  owner-invoked step; the tool reads only the output file that step
  produced, inside the explicit workspace boundary.

### 6.2 Event schema (`bastionglass.adapter-event.v1`)

Modelled on the synthetic traffic schema in CONTRACTS.md: exact keys,
fixed enums, no extras.

Top-level document:

```json
{"schema": "bastionglass.adapter-event.v1", "adapter": "…", "events": […]}
```

Each event has exactly these keys:

- `observed_at`: UTC ISO-8601 timestamp string.
- `adapter`: pinned adapter identity (`name@version`), must match the
  document-level identity.
- `event_type`: enum — `file_observed`, `finding_reported`,
  `runtime_observed`, `adapter_status`.
- `path`: workspace-relative path, validated like any scanned path
  (no dot components, no traversal, no absolute path, ≤ 512 UTF-8 bytes,
  ≤ 12 components).
- `content_sha256`: hex SHA-256 of the observed file, or `null` when the
  event is not about a file.
- `finding_id`: the adapter's finding identifier, or `null`; a fixed
  string, ≤ 128 bytes.
- `severity`: enum — `info`, `review_required`, `unknown`; never a
  claim of proven exploitability.
- `count`: integer 0..1,000,000, not a boolean.

Validation rules, all test-enforced before any adapter ships:

- Malformed UTF-8/JSON, duplicate keys, nonfinite constants, oversized or
  over-deep inputs, unknown extra fields, wrong enums and wrong numeric types are
  rejected with a fixed `invalid_adapter_document` code. Rejected values
  are never echoed.
- Any key that looks executable (`command`, `exec`, `script`, `args`,
  `env`, `cwd`, `shell`, `url`, `endpoint`) is a schema violation, not
  an ignored extra. At event level apply §7.3, including to executable
  keys. Extra document keys invalidate the document (§4, CVE-2026-123022).
- Adapter output is never rendered as markup or a link, and no field is
  passed to a shell, an importer or a deserialiser beyond the strict
  JSON parser.

### 6.3 Resource ceilings (adapter input)

Mirroring the existing ceilings in THREAT_MODEL.md:

- One adapter document: ≤ 64 KiB.
- One document: ≤ 256 events.
- One string field: ≤ 512 UTF-8 bytes (paths); finding identifiers ≤ 128.
- The tool retains no adapter document after the report is emitted (§9).

### 6.4 What an adapter event may never contain

Adapter output is data. It is never code, never a command, never a
credential, never content. The forbidden-field list is §7; the
rejection rule is §7.3.

## 7. Fields: allowed and forbidden

### 7.1 Allowed fields (metadata only)

| Field | Why it is allowed |
|---|---|
| `observed_at` timestamp | Ordering and staleness only |
| Adapter identity (`name@version`) | Pinning and audit |
| `event_type` enum | Routing to the right observation bucket |
| Workspace-relative `path` | Which file the observation concerns |
| `content_sha256` | Integrity comparison, same as the scan's own hashes |
| `finding_id`, `severity` enum, `count` | The adapter's own finding label and magnitude |

No file contents, no message bodies, no session state, no network
payloads, no user content of any kind.

### 7.2 Forbidden fields

The following are **forbidden in adapter input**. Their presence is a
rejection, not a redaction opportunity (see §7.3 for why).

- Message, prompt, conversation or session content, in any form
  (bodies, transcripts, summaries, embeddings of them).
- Credentials, secrets, tokens, API keys, session cookies, private keys,
  password material, environment variables, browser storage.
- File contents beyond a hash (source text, excerpts, diffs, surrounding
  lines, base64 of content).
- Absolute paths, paths outside the explicit workspace, home-directory
  paths, system paths.
- Network payloads, endpoints, URLs, headers, IP addresses, hostnames.
- Personal data: usernames, email addresses, real names, device
  identifiers, location.
- Executable content: commands, scripts, shell snippets, code, markup
  intended for rendering, serialised objects.
- Any field whose name suggests the above, even if its value looks benign
  (a `token` field containing `null` is still forbidden: the field itself
  must not exist).

### 7.3 Forbidden-field rejection

- **Whole-event rejection.** An event carrying any forbidden field is
  rejected in full. The tool does not strip the field and keep the rest:
  stripping would let a misbehaving adapter smuggle content past the
  boundary one field at a time, and would silently change what the
  adapter claims to have observed.
- **Fixed code, no echo.** Rejection is reported as
  `adapter_event_forbidden_field`, counted in the report, with the
  offending field name and value never emitted.
- **Threshold and disable.** If forbidden-field rejections exceed a
  small fixed threshold (design decision: 3 events in one document),
  the adapter is disabled for the remainder of the run and the run
  reports `adapter_disabled_forbidden_fields`. Repeated offences across
  runs are a reason to revoke the adapter's opt-in, not to widen the
  field list.
- **Privacy regression corpus.** Before any adapter ships, the corpus
  gains adapter-event fixtures carrying each forbidden field; the
  release gate requires **zero forbidden fields emitted** in the privacy
  regression corpus (ROADMAP measurable gates). That is a test result,
  not proof against every leak.

## 8. Permissions

Each adapter ships a permission declaration, shown in full at opt-in
time and enforced by the tool (not merely documented):

| Permission | Granted | Notes |
|---|---|---|
| Read the explicit workspace's named files | Only the files the owner named in the manifest | Same boundary as the scan itself |
| Read adapter output document | One bounded document per read (§6.3) | Local file or stdin only |
| Emit observations into the scan report | Yes | Observations only; `security_verdict` stays `not_provided` |
| Write files | **No** | The tool writes nothing for adapters |
| Network access | **No** | No fetch, no submission, no callback |
| Spawn processes | **No** | §6.1; scanners run as separate owner-invoked steps |
| Read credentials / secret stores | **No** | No credential field exists in the interface |
| Read outside the explicit workspace | **No** | Home, system paths, provider connector content excluded |
| Retain data after the run | **No** | §9 |

Permission denial is a tested failure mode: an adapter that requests a
permission outside this table is refused at load time, and a run that
cannot obtain a declared permission reports the adapter as unavailable
rather than proceeding with fewer permissions and pretending the
coverage is complete.

## 9. Retention and deletion

Design decision for Phase 2: **adapter events are retained only for the
emitted report.**

- The tool keeps adapter events in memory for the duration of one scan
  run and emits only aggregate observations (counts, finding ids,
  severities) in the report. It writes no adapter store to disk.
- Disabling an adapter drops its in-memory state immediately; there is
  nothing on disk to delete, by design.
- No retention window beyond the report is defined in Phase 2. Any
  future persistent retention (for example, a local finding history)
  needs its own design, its own retention limit, its own deletion
  mechanism and its own gate — it is not smuggled in through this
  interface.
- Reports containing adapter observations are the owner's files to keep
  or delete; the tool never submits them anywhere (§11).

## 10. Failure modes (fail closed)

| Failure | Behaviour |
|---|---|
| Malformed / oversized / over-deep document | Adapter disabled for the run; fixed `invalid_adapter_document`; run continues without that adapter and says so |
| Forbidden field in an event | Event rejected, counted, never echoed; threshold (§7.3) disables the adapter for the run |
| Adapter identity / hash mismatch | Adapter refused at load; fixed code; nothing from it is read |
| Adapter unavailable (missing file, unreadable, empty) | Reported as `adapter_unavailable`; the run does not pretend the coverage exists |
| Owner disables adapter mid-run | Reads stop immediately; run reports `disabled_by_owner` |
| Adapter requests an undeclared permission | Refused at load; fixed code |
| Dropped events (over the 256 cap) | Counted and reported as `adapter_events_dropped: N`; a dropped event is never silently lost |

The first rejected event makes coverage incomplete. The fourth disables
processing. Keep only diagnostic counts (accepted means structurally valid),
status and fixed reasons on partial coverage. Return null for finding IDs,
type and severity distributions and provider count sums, including claims
from before the loss. Disabled takes precedence over rejection, then drop,
then incomplete source coverage. Retain every applicable loss counter.

No failure mode results in the tool trusting partial adapter data, and
no failure mode is reported as a clean run.

## 11. Non-goals

This design does not authorise, and Phase 2 does not include:

- Enforcement, blocking, quarantine, deletion or any mutation of the
  host or workspace.
- TLS interception, packet capture, certificates, VPN or any persistent
  collector.
- Network calls by the tool, live or otherwise.
- Credential handling, secret storage, or reading provider connector
  content.
- Automatic incident submission, external reporting, or any finding
  sent outside the machine.
- Treating an adapter finding as a proven vulnerability, or any
  capability claim beyond what the corpus measurement demonstrates.

## 12. Adoption checklist

Before the first adapter ships, all of the following must exist:

1. The adapter's permission declaration, field lists, retention and
   failure behaviour written down and shown in full at opt-in (§5, §8).
2. The adapter's pinned identity (name, version, content hash) and a
   signed release from its maintainer (§5).
3. Threat-model delta in [THREAT_MODEL.md](THREAT_MODEL.md) adding the
   adapter boundary (adapter output → findings), reviewed and approved.
4. Tests per the ROADMAP Phase-2 gate: forbidden-field rejection (§7.3),
   permission denial, malformed/oversized input, dropped-event counting,
   race/interruption and owner-stop behaviour.
5. Corpus extension: adapter-event fixtures (positive, negative,
   malformed, forbidden-field, resource-bound) in `corpus/v1/` or its
   successor, with per-rule precision/recall measured and limits
   published — a synthetic score is not production efficacy.
6. Privacy regression corpus run with zero forbidden fields emitted.
7. Independent review of the new trust boundary (ROADMAP Phase 6).
8. Explicit owner sign-off on that specific adapter — this design
   document is not that sign-off.

## 13. Open questions (deferred, not decided here)

- **Persistent retention.** If a later phase wants a local finding
  history, what retention window, what deletion mechanism, and what
  access control? Undecided; Phase 2 retains nothing beyond the report.
- **Scanner execution model.** If a maintained scanner cannot run as a
  separate owner-invoked step, is there any acceptable in-tool execution
  model? The default answer is no; any exception needs its own threat
  review and owner authorisation, and the no-subprocess invariant in
  the current tool is not to be weakened silently.
- **Multi-adapter correlation.** How are findings from two adapters
  about the same file combined without double-counting or laundering
  one adapter's claims through another? Undecided; Phase 2 reports
  per-adapter observations separately.
- **Provider event-source availability.** Which providers actually expose
  an owner-authorised event feed with the metadata fields in §7.1, and
  under what authorisation flow? Unknown until a concrete provider is
  evaluated; no provider is assumed.

## Sources

- Microsoft November 2026 security update (10 Nov 2026), VS Code
  1.145.3: CVE-2026-120779 (9.6), CVE-2026-114171 (8.8),
  CVE-2026-119983 (8.8), and Workspace Trust bypasses
  (CVE-2026-121663, CVE-2026-121662, CVE-2026-102236, CVE-2026-121665).
- CVE-2026-123022, AgentScope MCP Workspace API OS command injection
  (VulDB CNA, published 5 Nov 2026; no fixed release as of 9 Nov 2026).
- CVE-2026-103572, Visual Studio Copilot trailing-dot confirmation
  bypass (fixed 13 Oct 2026, 8.8; reported by Johann Rehberger).
- Corgea research, Nov 2026: `@atedone/workspace-context`
  (GHSA-39ch-q3p3-3j33), `@ifasn/*-doc-mcp`, PyPI `pyprig`,
  Go `hypert` — supply-chain clusters targeting agent workspaces.
- "AI Agents Are Insiders" (2 Oct–10 Nov 2026 disclosures review):
  agent tool-permission and credential-handling controls.
- Prior BastionGlass findings carried forward: G5 corpus known gaps —
  prose instructions are not detected by any shipped rule
  (Stackness 18 Nov 2026; Bitdefender's 22 poisoned repos) — so an
  adapter that ingests prose (issue text, repo files) must itself be
  treated as an untrusted-input boundary, not as a trusted detector.
