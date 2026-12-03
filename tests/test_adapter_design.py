# SPDX-License-Identifier: Apache-2.0
"""Design-document checks for the Phase-2 adapter interface (G7).

The adapter design is document-only: no adapter code ships in v0.1.5 and no
telemetry is connected. These tests pin the design's presence and its
required Phase-2 gate sections, so the design cannot silently lose a
section in a later edit. They assert nothing about adapter behaviour,
because there is none yet.
"""
import unittest
from pathlib import Path

import bastionglass as bg

REPO = Path(__file__).resolve().parent.parent
DESIGN = REPO / "docs" / "ADAPTERS.md"

REQUIRED_SECTIONS = (
    "## 2. Adapter categories",
    "## 5. Opt-in and lifecycle",
    "## 6. Interface contract",
    "## 7. Fields: allowed and forbidden",
    "## 7.3 Forbidden-field rejection",
    "## 8. Permissions",
    "## 9. Retention and deletion",
    "## 10. Failure modes (fail closed)",
    "## 11. Non-goals",
    "## 12. Adoption checklist",
)

FORBIDDEN_FIELD_WORDS = (
    "Message, prompt, conversation or session content",
    "Credentials, secrets, tokens",
    "File contents beyond a hash",
    "Absolute paths",
    "Network payloads",
    "Personal data",
    "Executable content",
)


class AdapterDesignTests(unittest.TestCase):
    def setUp(self):
        self.text = DESIGN.read_text(encoding="utf-8")

    def test_design_document_records_unwired_verdict(self):
        self.assertTrue(DESIGN.is_file())
        self.assertIn("The synthetic harness stays unwired.", self.text)
        self.assertIn("no telemetry is connected", " ".join(self.text.split()))

    def test_required_phase2_gate_sections_present(self):
        for section in REQUIRED_SECTIONS:
            with self.subTest(section=section):
                self.assertIn(section, self.text)

    def test_forbidden_field_list_present(self):
        for phrase in FORBIDDEN_FIELD_WORDS:
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, self.text)

    def test_rejection_rule_is_whole_event_not_redaction(self):
        self.assertIn("Whole-event rejection", self.text)
        self.assertIn("does not strip the field", self.text)

    def test_no_executable_fields_rule_present(self):
        self.assertIn("`command`, `exec`, `script`", self.text)
        self.assertIn("schema violation", self.text)

    def test_non_goals_cover_enforcement_and_tls(self):
        self.assertIn("TLS interception", self.text)
        self.assertIn("no enforcement", self.text.lower())

    def test_version_matches_milestone_tag(self):
        # Jakob's standing tag rule: the in-code VERSION follows the tag.
        self.assertEqual(bg.VERSION, "0.1.63")


if __name__ == "__main__":
    unittest.main()
