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
        match = re.search(r"(\d+) tests discovered", self.text)
        self.assertIsNotNone(match, "verification record must state a test count")
        stated = int(match.group(1))
        loader = unittest.TestLoader()
        suite = loader.discover(str(REPO / "tests"))
        self.assertEqual(suite.countTestCases(), stated)

    def test_shipped_corpora_evaluate_clean_on_this_runtime(self):
        # Corpus v1 predates the G25 rule entirely and corpus v7 (G26)
        # re-measures n11 with a revised label, so v1 still evaluates
        # clean. Corpora v2–v4 carry exactly the n11 mismatch: n11
        # documents download-then-run as a negative for the G9
        # direct-pipe rule, and the G25 rule closes that scope limit, so
        # the frozen manifests are untouched.
        for corpus, version, entries, tp, fp, precision in (
                ("v1", "1", 20, 9, 0, 1.0), ("v2", "2", 27, 11, 1, 11 / 12),
                ("v3", "3", 37, 16, 1, 16 / 17), ("v4", "4", 47, 21, 1, 21 / 22)):
            with self.subTest(corpus=corpus):
                result = bg.evaluate_corpus(str(REPO / "corpus" / corpus))
                self.assertEqual(result["corpus_version"], version)
                self.assertEqual(result["entries_evaluated"], entries)
                if corpus == "v1":
                    self.assertEqual(result["mismatches"], [])
                else:
                    self.assertEqual(len(result["mismatches"]), 1)
                    self.assertEqual(result["mismatches"][0]["id"], "n11-download-then-run")
                    self.assertEqual(result["mismatches"][0]["actual"],
                                     ["code.split_download_and_execute_candidate"])
                self.assertEqual(result["overall"]["true_positives"], tp)
                self.assertEqual(result["overall"]["false_positives"], fp)
                self.assertEqual(result["overall"]["precision"], precision)
                self.assertEqual(result["overall"]["recall"], 1.0)
        # Corpus v6's labels predate G25 and G27: n11 documents the G9
        # scope limit that G25 closes, and n29 documents the G23 scope
        # limit (a token under an X-Api-Key header) that G27 closes, so
        # v6 carries exactly those two expected mismatches against the
        # current rule set; the frozen manifest is untouched and corpus
        # v8 (G28) re-measured n29 with revised fixtures.
        with self.subTest(corpus="v6"):
            result = bg.evaluate_corpus(str(REPO / "corpus" / "v6"))
            self.assertEqual(result["corpus_version"], "6")
            self.assertEqual(result["entries_evaluated"], 67)
            self.assertEqual(len(result["mismatches"]), 2)
            self.assertEqual(result["mismatches"][0]["id"], "n11-download-then-run")
            self.assertEqual(result["mismatches"][0]["actual"],
                             ["code.split_download_and_execute_candidate"])
            self.assertEqual(result["mismatches"][1]["id"], "n29-curl-header-x-api-key")
            self.assertEqual(result["mismatches"][1]["actual"],
                             ["code.credential_in_other_header_candidate"])
            self.assertEqual(result["overall"]["true_positives"], 34)
            self.assertEqual(result["overall"]["false_positives"], 2)
            self.assertEqual(result["overall"]["precision"], 34 / 36)
            self.assertEqual(result["overall"]["recall"], 1.0)
        # Corpus v7's labels predate G27 and G29: n29 documents the G23
        # scope limit that G27 closes, and n35 documents the G25 scope
        # limit that G29 closes, so v7 carries exactly those two
        # expected mismatches against the current rule set; the frozen
        # manifest is untouched and corpus v8 (G28) re-measured n29 the
        # same way, while corpus v9 (G30) re-measured n35 the same way.
        with self.subTest(corpus="v7"):
            result = bg.evaluate_corpus(str(REPO / "corpus" / "v7"))
            self.assertEqual(result["corpus_version"], "7")
            self.assertEqual(result["entries_evaluated"], 77)
            self.assertEqual(len(result["mismatches"]), 2)
            self.assertEqual(result["mismatches"][0]["id"], "n29-curl-header-x-api-key")
            self.assertEqual(result["mismatches"][0]["actual"],
                             ["code.credential_in_other_header_candidate"])
            self.assertEqual(result["mismatches"][1]["id"], "n35-curl-remote-name-form")
            self.assertEqual(result["mismatches"][1]["actual"],
                             ["code.split_download_and_execute_remote_name_candidate"])
            self.assertEqual(result["overall"]["true_positives"], 40)
            self.assertEqual(result["overall"]["false_positives"], 2)
            self.assertEqual(result["overall"]["precision"], 40 / 42)
            self.assertEqual(result["overall"]["recall"], 1.0)
        # Corpus v5's labels predate G23 and G25: n25 documents the G21
        # scope limit (a literal token in an Authorization header) that
        # G23 now closes, and n11 documents the G9 scope limit that G25
        # now closes, so v5 carries exactly those two expected mismatches
        # against the current rule set; the frozen manifest is untouched
        # and corpus v6 (G24) re-measures n25 with revised fixtures while
        # corpus v7 (G26) re-measures n11 the same way.
        with self.subTest(corpus="v5"):
            result = bg.evaluate_corpus(str(REPO / "corpus" / "v5"))
            self.assertEqual(result["corpus_version"], "5")
            self.assertEqual(result["entries_evaluated"], 57)
            self.assertEqual(len(result["mismatches"]), 2)
            self.assertEqual(result["mismatches"][0]["id"], "n11-download-then-run")
            self.assertEqual(result["mismatches"][1]["id"], "n25-curl-header-token")
            self.assertEqual(result["overall"]["true_positives"], 27)
            self.assertEqual(result["overall"]["false_positives"], 2)
            self.assertEqual(result["overall"]["precision"], 27 / 29)
            self.assertEqual(result["overall"]["recall"], 1.0)
        # Corpus v8 (G28) re-measures n29 with a revised label and adds
        # ten fixtures for the G27 rule; its labels predate G29 and G31,
        # and two of them are scope limits those runs close: n35
        # documents a curl -O remote-name download-then-run as a
        # negative for the G25 explicit-output rule, and n40 documents
        # a token under a lowercase authorization: header as a negative
        # for both header rules, so v8 carries exactly those two expected
        # mismatches against the current rule set; the frozen manifest is
        # untouched and corpus v9 (G30) re-measured n35 the same way,
        # while corpus v10 (G32) re-measures n40 the same way.
        # Thirteen rules have defined per-rule rates in v8.
        with self.subTest(corpus="v8"):
            result = bg.evaluate_corpus(str(REPO / "corpus" / "v8"))
            self.assertEqual(result["corpus_version"], "8")
            self.assertEqual(result["entries_evaluated"], 87)
            self.assertEqual(len(result["mismatches"]), 2)
            self.assertEqual(result["mismatches"][0]["id"], "n35-curl-remote-name-form")
            self.assertEqual(result["mismatches"][0]["actual"],
                             ["code.split_download_and_execute_remote_name_candidate"])
            self.assertEqual(result["mismatches"][1]["id"], "n40-curl-header-lowercase-authorization")
            self.assertEqual(result["mismatches"][1]["actual"],
                             ["code.credential_in_header_or_url_candidate"])
            self.assertEqual(result["overall"]["true_positives"], 49)
            self.assertEqual(result["overall"]["false_positives"], 2)
            self.assertEqual(result["overall"]["precision"], 49 / 51)
            self.assertEqual(result["overall"]["recall"], 1.0)
        # Corpus v9 (G30) re-measures n35 with a revised label and adds
        # ten fixtures for the G29 rule; its labels predate G31, and one
        # of them is the scope limit G31 closes: n40 documents a token
        # under a lowercase authorization: header as a negative for both
        # header rules, so v9 carries exactly that one expected mismatch
        # against the current rule set; the frozen manifest is untouched
        # and corpus v10 (G32) re-measures n40 the same way. All fourteen
        # rules now have defined per-rule rates, and the G23 rule's
        # per-rule precision is 7/8 on that one firing.
        with self.subTest(corpus="v9"):
            result = bg.evaluate_corpus(str(REPO / "corpus" / "v9"))
            self.assertEqual(result["corpus_version"], "9")
            self.assertEqual(result["entries_evaluated"], 97)
            self.assertEqual(len(result["mismatches"]), 1)
            self.assertEqual(result["mismatches"][0]["id"], "n40-curl-header-lowercase-authorization")
            self.assertEqual(result["mismatches"][0]["actual"],
                             ["code.credential_in_header_or_url_candidate"])
            self.assertEqual(result["overall"]["true_positives"], 56)
            self.assertEqual(result["overall"]["false_positives"], 1)
            self.assertEqual(result["overall"]["precision"], 56 / 57)
            self.assertEqual(result["overall"]["recall"], 1.0)
        # Corpus v10 (G32) re-measures n40 with a revised label and adds
        # ten fixtures for the G31 rule; it evaluates clean against the
        # current rule set. All fourteen rules now have defined per-rule
        # rates with precision/recall 1.0, and the G23 rule's per-rule
        # precision is 1.0 on TP 13 (no longer 7/8 on the n40 firing).
        with self.subTest(corpus="v10"):
            result = bg.evaluate_corpus(str(REPO / "corpus" / "v10"))
            self.assertEqual(result["corpus_version"], "10")
            self.assertEqual(result["entries_evaluated"], 107)
            self.assertEqual(result["mismatches"], [])
            self.assertEqual(result["overall"]["true_positives"], 64)
            self.assertEqual(result["overall"]["false_positives"], 0)
            self.assertEqual(result["overall"]["precision"], 1.0)
            self.assertEqual(result["overall"]["recall"], 1.0)
        # Corpus v11 (G36) adds ten fixtures for the G35 non-http(s) URL
        # rule; it evaluates clean against the current rule set, and the
        # G23 rule's per-rule precision stays 1.0, now on TP 18.
        with self.subTest(corpus="v11"):
            result = bg.evaluate_corpus(str(REPO / "corpus" / "v11"))
            self.assertEqual(result["corpus_version"], "11")
            self.assertEqual(result["entries_evaluated"], 117)
            self.assertEqual(result["mismatches"], [])
            self.assertEqual(result["overall"]["true_positives"], 69)
            self.assertEqual(result["overall"]["false_positives"], 0)
            self.assertEqual(result["overall"]["precision"], 1.0)
            self.assertEqual(result["overall"]["recall"], 1.0)
        # Corpus v12 (G39) adds fifteen multi-file fixtures for the G37
        # cross-file correlation; against the current rule set it has
        # one documented mismatch — n64, whose ftp remote-name
        # download the G56 widening now correlates, so the correlation's
        # own precision is 7/8 on TP 7 / FP 1 / TN 7 (the frozen v12
        # manifest is untouched; corpus v18 (G57) re-measures n64 with
        # a revised label). The rule stats are unchanged from v11.
        with self.subTest(corpus="v12"):
            result = bg.evaluate_corpus(str(REPO / "corpus" / "v12"))
            self.assertEqual(result["corpus_version"], "12")
            self.assertEqual(result["entries_evaluated"], 132)
            self.assertEqual(len(result["mismatches"]), 1)
            self.assertEqual(result["mismatches"][0]["id"], "n64-split-ftp-remote-name")
            self.assertEqual(result["mismatches"][0]["expected"], "no_correlation")
            self.assertEqual(result["mismatches"][0]["actual"], "correlation")
            self.assertEqual(result["overall"]["true_positives"], 69)
            self.assertEqual(result["overall"]["false_positives"], 0)
            self.assertEqual(result["overall"]["precision"], 1.0)
            self.assertEqual(result["overall"]["recall"], 1.0)
            self.assertEqual(result["correlation"]["true_positives"], 7)
            self.assertEqual(result["correlation"]["false_positives"], 1)
            self.assertEqual(result["correlation"]["true_negatives"], 7)
            self.assertEqual(result["correlation"]["precision"], 7 / 8)
            self.assertEqual(result["correlation"]["recall"], 1.0)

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
        self.assertEqual(bg.VERSION, "0.1.61")
        self.assertIn("v0.1.61", ROADMAP.read_text(encoding="utf-8"))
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
