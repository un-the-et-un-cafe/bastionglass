# SPDX-License-Identifier: Apache-2.0
"""Compatibility-matrix verification checks (G11).

G11 restates the docs/MAINTENANCE.md compatibility matrix against the actual
VM runtime: the matrix claimed the suite ran on Python 3.12.14 while this VM
runs 3.12.3 (open doc finding from G4). These tests pin the corrected record —
the matrix row names the verified runtime and date, no stale 3.12.14 claim
remains, the verification record's suite count matches test discovery, the
shipped corpora evaluate clean on this runtime, and the runtime observation
stays consistent with the live linked libraries (including the honest
unknown_series_not_covered outcome for the VM's OpenSSL 3.0 series, which the
3.5-only rule does not cover). Dated runtime values are asserted as document
content, not as live-runtime equality, so the record stays a dated snapshot
rather than a claim about every machine the suite runs on.
"""
import re
import sqlite3
import sys
import unittest
from pathlib import Path
from xml.parsers import expat

import bastionglass as bg

REPO = Path(__file__).resolve().parent.parent
MAINTENANCE = REPO / "docs" / "MAINTENANCE.md"
ROADMAP = REPO / "docs" / "ROADMAP.md"
CHANGELOG = REPO / "CHANGELOG.md"
MILESTONES = REPO / "docs" / "MILESTONES.md"


class G11CompatMatrixTests(unittest.TestCase):
    def setUp(self):
        self.text = MAINTENANCE.read_text(encoding="utf-8")

    def test_matrix_python_row_names_verified_runtime_and_date(self):
        rows = [line for line in self.text.splitlines()
                if line.startswith("| Python 3.12+")]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertIn("Verified 28 Nov 2026 (G11)", row)
        self.assertIn("Python 3.12.3", row)
        self.assertNotIn("3.12.14", row)

    def test_no_stale_31214_claim_in_maintenance(self):
        self.assertNotIn("3.12.14", self.text)

    def test_verification_record_names_observed_runtime_values(self):
        # Dated snapshot of this VM's runtime, 28 Nov 2026 — asserted as
        # document content, not as a claim about every machine.
        for value in ("Python 3.12.3", "Expat 2.6.1", "OpenSSL 3.0.13",
                      "SQLite 3.45.1"):
            self.assertIn(value, self.text)
        self.assertIn("unknown_series_not_covered", self.text)

    def test_verification_record_suite_count_matches_discovered_tests(self):
        match = re.search(r"(\d+) tests passed", self.text)
        self.assertIsNotNone(match, "verification record must state a test count")
        stated = int(match.group(1))
        loader = unittest.TestLoader()
        suite = loader.discover(str(REPO / "tests"))
        self.assertEqual(suite.countTestCases(), stated)

    def test_shipped_corpora_evaluate_clean_on_this_runtime(self):
        for corpus, version, entries in (("v1", "1", 20), ("v2", "2", 27),
                                         ("v3", "3", 37), ("v4", "4", 47),
                                         ("v6", "6", 67)):
            with self.subTest(corpus=corpus):
                result = bg.evaluate_corpus(str(REPO / "corpus" / corpus))
                self.assertEqual(result["corpus_version"], version)
                self.assertEqual(result["entries_evaluated"], entries)
                self.assertEqual(result["mismatches"], [])
                self.assertEqual(result["overall"]["precision"], 1.0)
                self.assertEqual(result["overall"]["recall"], 1.0)
        # Corpus v5's labels predate G23: n25 documents the G21 scope
        # limit (a literal token in an Authorization header) that G23 now
        # closes, so v5 carries exactly that one expected mismatch against
        # the current rule set; the frozen manifest is untouched and
        # corpus v6 (G24) re-measures with revised fixtures and evaluates
        # clean (see the v6 case above).
        with self.subTest(corpus="v5"):
            result = bg.evaluate_corpus(str(REPO / "corpus" / "v5"))
            self.assertEqual(result["corpus_version"], "5")
            self.assertEqual(result["entries_evaluated"], 57)
            self.assertEqual(len(result["mismatches"]), 1)
            self.assertEqual(result["mismatches"][0]["id"], "n25-curl-header-token")
            self.assertEqual(result["overall"]["precision"], 27 / 28)
            self.assertEqual(result["overall"]["recall"], 1.0)

    def test_runtime_observation_consistent_with_live_runtime(self):
        runtime = bg.runtime_observation()
        self.assertEqual(runtime["python"],
                         ".".join(map(str, sys.version_info[:3])))
        by_component = {a["component"]: a for a in runtime["advisories"]}
        python = tuple(sys.version_info[:3])
        if python[:2] != (3, 12):
            expected_python = "unknown_series_not_covered"
        elif python < (3, 12, 16):
            expected_python = "patch_status_review_required"
        else:
            expected_python = "no_older_version_flag_for_this_rule"
        self.assertEqual(by_component["python"]["status"], expected_python)
        expat_version = tuple(expat.version_info)
        if expat_version[0] != 2:
            expected_expat = "unknown_series_not_covered"
        elif expat_version < (2, 11, 0):
            expected_expat = "patch_status_review_required"
        else:
            expected_expat = "no_older_version_flag_for_this_rule"
        self.assertEqual(by_component["expat"]["status"], expected_expat)
        sqlite_version = sqlite3.sqlite_version_info
        if sqlite_version[0] != 3:
            expected_sqlite = "unknown_series_not_covered"
        elif sqlite_version < (3, 54, 0):
            expected_sqlite = "patch_status_review_required"
        else:
            expected_sqlite = "no_older_version_flag_for_this_rule"
        self.assertEqual(by_component["sqlite"]["status"], expected_sqlite)
        # OpenSSL: a linked series other than 3.5 is outside the covered rule.
        openssl_version = runtime["openssl"]
        parts = tuple(int(p) for p in openssl_version.split("."))
        if parts[:2] != (3, 5):
            expected_openssl = "unknown_series_not_covered"
        elif parts < (3, 5, 10):
            expected_openssl = "patch_status_review_required"
        else:
            expected_openssl = "no_older_version_flag_for_this_rule"
        self.assertEqual(by_component["openssl"]["status"], expected_openssl)

    def test_version_matches_milestone_tag(self):
        # Jakob's standing tag rule: the in-code VERSION follows the tag.
        self.assertEqual(bg.VERSION, "0.1.21")
        self.assertIn("v0.1.21", ROADMAP.read_text(encoding="utf-8"))
        self.assertIn("v0.1.19", CHANGELOG.read_text(encoding="utf-8"))
        tracker = MILESTONES.read_text(encoding="utf-8")
        g11 = [line for line in tracker.splitlines() if "G11 —" in line]
        self.assertEqual(len(g11), 1)
        self.assertIn("✅", g11[0])
        g13 = [line for line in tracker.splitlines() if "G13 —" in line]
        self.assertEqual(len(g13), 1)
        self.assertIn("✅", g13[0])


if __name__ == "__main__":
    unittest.main()
