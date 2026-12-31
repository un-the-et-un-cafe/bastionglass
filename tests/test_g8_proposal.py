# SPDX-License-Identifier: Apache-2.0
"""Proposal-document checks for the G8 installed-baseline adoption (owner-reviewed).

G8 is not a code change: the proposal in docs/G8-BASELINE-PROPOSAL.md prepares
the exact diff for the installed manifest/baseline and must not change any
baseline itself. These tests pin the proposal's exact values — the proposed
manifest digest recomputed from its definition, the file hash, the
hand-edit (not --write-baseline) apply rule, and the tracker status — so the
proposal cannot silently lose precision in a later edit. They assert nothing
about the installed state files, which live outside this repo and are the
owner's to change.
"""
import hashlib
import json
import unittest
from pathlib import Path

import bastionglass as bg

REPO = Path(__file__).resolve().parent.parent
PROPOSAL = REPO / "docs" / "G8-BASELINE-PROPOSAL.md"
MILESTONES = REPO / "docs" / "MILESTONES.md"

PROPOSED_MANIFEST_SHA256 = "1a374849da5a305500fcb86a1077d290057923db814e1153089736e8145dbe4c"
PROPOSED_FILE_SHA256 = "5eaf4d3fa50c3d426d8af231414d1ffb9bd06cf5fc02216961e58c41027ebdff"
PROPOSED_MANIFEST_FILE_SHA256 = "bd4e12bf6e2c65c758fe40e2e58bc12716569b7b54c13a201cb2a99bf869707e"


class G8ProposalTests(unittest.TestCase):
    def setUp(self):
        self.text = PROPOSAL.read_text(encoding="utf-8")

    def test_proposal_states_baselines_not_changed_and_awaits_review(self):
        self.assertIn("PROPOSAL", self.text)
        self.assertIn("awaiting owner review", self.text)
        self.assertIn("was changed by the run that prepared it", self.text)

    def test_proposed_manifest_digest_recomputes_from_definition(self):
        # scan() defines manifest_sha256 over [project, files] with compact separators.
        recomputed = hashlib.sha256(
            json.dumps(["grok-run", ["grok_live.sh"]], separators=(",", ":")).encode()
        ).hexdigest()
        self.assertEqual(recomputed, PROPOSED_MANIFEST_SHA256)
        self.assertIn(PROPOSED_MANIFEST_SHA256, self.text)
        self.assertIn(PROPOSED_FILE_SHA256, self.text)

    def test_proposed_manifest_content_is_exact_and_well_formed(self):
        # The exact replacement manifest is embedded as a compact JSON block.
        start = self.text.index('{"created":"2026-11-27"')
        end = self.text.index('"version":1}', start) + len('"version":1}')
        manifest = json.loads(self.text[start:end])
        self.assertEqual(manifest["version"], 1)
        self.assertNotIn("runner_hash_watch", manifest)
        projects = [entry["project"] for entry in manifest["entries"]]
        self.assertEqual(projects, ["bastionglass", "offer-site", "grok-run"])
        grok_run = manifest["entries"][2]
        self.assertEqual(grok_run["files"], ["grok_live.sh"])
        self.assertEqual(
            hashlib.sha256(self.text[start:end].encode()).hexdigest(),
            PROPOSED_MANIFEST_FILE_SHA256,
        )

    def test_apply_rule_forbids_write_baseline_and_marks_tracker_pending(self):
        self.assertIn("Do **not** use `run_scan.py --write-baseline`", self.text)
        self.assertIn("hand-edit", self.text)
        tracker = MILESTONES.read_text(encoding="utf-8")
        self.assertIn("G8", tracker)
        self.assertIn("Awaiting owner review", tracker)
        # G8 is not marked done: the checkbox line must not carry the done mark.
        for line in tracker.splitlines():
            if "G8 —" in line:
                self.assertNotIn("✅ **G8", line)
                self.assertIn("🔨", line)
        # No version bump or tag for the uncompleted G8 milestone itself;
        # the current version reflects the completed G104 milestone instead.
        self.assertEqual(bg.VERSION, "0.1.99")


if __name__ == "__main__":
    unittest.main()
