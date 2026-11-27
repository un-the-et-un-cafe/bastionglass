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
- ⏳ **G5 — Labeled evaluation corpus v1** (ROADMAP Phase 1→2 gate prep): versioned benign + candidate fixtures per heuristic rule with expected outcomes, so precision/recall can be measured instead of asserted. Research note (27 Nov 2026): include AGENTS.md-style poisoned-instruction fixtures — Nov 2026 disclosures show poisoned repo files and GitHub-issue text reaching agents and escaping weak sandboxes via /tmp; the corpus should measure detection on untrusted-text-as-instruction cases.
- ⏳ **G6 — Advisory coverage expansion:** one further runtime component with a dated, curated patch-review rule in the existing format (evidence-linked, series-bounded, unknowns explicit).
- ⏳ **G7 — Phase-2 adapter design (document only):** opt-in interface design for provider-authorised event sources / maintained scanners — permissions, fields, retention, forbidden-field rejection — per docs/ROADMAP.md Phase 2. No real telemetry is connected by this milestone.
- ⏳ **G8 — Installed-baseline adoption of G3:** owner-reviewed update of the installed manifest/baseline so the VM's runner scripts move from the plain-hash watch to BastionGlass coverage (baseline changes are never made by a development run itself).

Last updated: 27 Nov 2026, ~22:05 CET.
