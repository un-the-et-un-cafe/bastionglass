# BastionGlass — development milestones

Living tracker for BastionGlass development, mirroring the rule Jakob set
for the Lantern repos on 27 Nov 2026: this file is updated in the same
commit as every milestone; completed milestone chains get the next
git version tag at their verified commit (Jakob's standing rule —
v0.1.0 = original release, v0.1.1 = G1+G2+G3), pushed with the code;
development is continuous until Jakob says stop; when every milestone is done, extend this file with the next ones
instead of stopping. The capability phases and release gates in
docs/ROADMAP.md always govern: observation before enforcement, metadata
before content, no TLS interception unless a later phase explicitly
authorises it, no capability claims beyond what tests demonstrate.

Status key: ✅ done · 🔨 in progress · ⏳ planned

- ✅ **G1 — Home workspace boundary refinement** (dc068a9, 27 Nov 2026): workspaces below a home root accepted via the pure `workspace_parts` validation; roots, system paths and dot components still rejected.
- ✅ **G2 — Advisory snapshot freshness** (2eb488c, 27 Nov 2026): snapshots expire 45 days after their evidence date and force review instead of pinning; uncovered series report honestly. Current snapshot goes stale 14–15 Dec 2026 unless G4 lands first.
- ✅ **G3 — Shell-script scan coverage** (27 Nov 2026): `.sh` and `.bash` join the allowed suffixes, so agent runner scripts (e.g. grok_live.sh, previously watchable only by an out-of-band plain hash) can be covered by the manifest-bound baseline and the six heuristic rules. Five tests per the Phase-1 gate (positive clean scan ×2, rule detection, malformed rejection, size cap). Suite: 65 tests.
- ✅ **G4 — Advisory snapshot refresh** (27 Nov 2026): re-audited Python/Expat/OpenSSL against current vendor sources; evidence date now 2026-11-27 on every advisory (current until 11 Jan 2027). Python 3.12.16 confirmed still newest 3.12; Expat fixed version 2.9.0 → 2.10.0 (2 Nov 2026, four CVEs); OpenSSL 3.5 fixed version 3.5.9 → 3.5.10 (November advisories, release scheduled 1 Dec 2026 — announced, not yet released). Suite: 68 tests.
- ✅ **G5 — Labeled evaluation corpus v1** (28 Nov 2026): `corpus/v1/` — 20 versioned fixtures (7 positive, 6 negative, 3 poisoned-instruction, 2 malformed, 2 resource-bound) with a strict manifest and an `evaluate_corpus` measurement (`--evaluate-corpus`, exit 0/1/2) reporting per-rule and overall precision/recall on the corpus only. Shipped corpus evaluates clean: 20/20 expectations match, precision/recall 1.0 per rule and overall. Poisoned-instruction cases (AGENTS.md / issue-style text, curl exfiltration script) are recorded as **known gaps** — no shipped rule detects prose instructions, per Stackness 18 Nov 2026 findings — not as detections. Suite: 77 tests.
- ✅ **G6 — Advisory coverage expansion** (28 Nov 2026): fourth curated runtime patch-review rule — SQLite library (Python-linked `sqlite3.sqlite_version_info`), evidence date 2026-11-28. October 2026 CVE batch (disclosed 30 Oct 2026; distro advisories 24 Nov 2026) fixed in upstream 3.54.0: ten library issues (CVE-2026-119371–119379, CVE-2026-119591). CVE-2026-119586 (CLI-shell `.recover` command injection, shell affected through 3.54.1) is recorded separately and is NOT cleared by the 3.54.0 library boundary. Covered series 3.x; other series report `unknown_series_not_covered`; unparseable versions never echo raw text. This VM's linked SQLite 3.45.1 now correctly flags `patch_status_review_required`. Six new tests per the Phase-1 gate; two existing tests generalized (per-component evidence dates; advisory lookup by component, not position). Suite: 83 tests.
- ✅ **G7 — Phase-2 adapter design (document only)** (28 Nov 2026): `docs/ADAPTERS.md` — opt-in interface design for provider-authorised event sources / maintained scanners: local-only bounded event schema (`bastionglass.adapter-event.v1`), metadata-only allowed fields, whole-event forbidden-field rejection, per-adapter opt-in with full preview, pinned identity, retention limited to the emitted report, fail-closed failure modes, adoption checklist. Grounded in November 2026 disclosures (VS Code MCP CVEs, AgentScope CVE-2026-123022, workspace supply-chain clusters). No adapter code ships; no telemetry connected. Planned adapter boundary row added to `docs/THREAT_MODEL.md`. Seven design-document tests. Suite: 90 tests.
- ⏳ **G8 — Installed-baseline adoption of G3:** owner-reviewed update of the installed manifest/baseline so the VM's runner scripts move from the plain-hash watch to BastionGlass coverage (baseline changes are never made by a development run itself).

Last updated: 28 Nov 2026, ~04:10 CET.
