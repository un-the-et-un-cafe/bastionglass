"""G100 offline advisory age and review boundaries."""

import io
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from unittest.mock import patch

import bastionglass as bg


class SnapshotTests(unittest.TestCase):
    def observe(self, day):
        with patch.object(bg, "datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime.fromisoformat(day).replace(tzinfo=timezone.utc)
            rows = bg.runtime_observation()["advisories"]
            clock.now.assert_called_with(timezone.utc)
        self.assertEqual([r["component"] for r in rows], ["python", "expat", "openssl", "sqlite"])
        return rows

    def test_runtime_window(self):
        for day, expected in (("2026-12-07", "date_unknown"), ("2026-12-08", "current"),
                              ("2027-01-22", "current"), ("2027-01-23", "stale")):
            with self.subTest(day=day):
                for row in self.observe(day):
                    self.assertEqual(row["evidence_checked_on"], "2026-12-08")
                    self.assertEqual(row["snapshot_freshness"], "advisory_snapshot_" + expected)

    def test_skew_preserves_patch_scope(self):
        with patch.object(bg.sys, "version_info", (3, 12, 15)):
            future = self.observe("2026-12-07")
            current = self.observe("2026-12-08")
        self.assertEqual(future[0]["status"], "patch_status_review_required")
        for row, control in zip(future, current):
            self.assertEqual(row, dict(control, snapshot_freshness="advisory_snapshot_date_unknown"))

    def test_malformed_runtime_dates(self):
        fields = bg._snapshot_fields
        for bad in (None, 20261208, "", "2026-02-29", "2026-12-8", "2026-12- 8", "not-a-date"):
            with self.subTest(bad=bad), patch.object(bg, "_snapshot_fields", lambda _: fields(bad)):
                for row in bg.runtime_observation()["advisories"]:
                    self.assertEqual(row["snapshot_freshness"], "advisory_snapshot_date_unknown")

    def test_oversize_rejected_before_parsing(self):
        with patch.object(bg, "datetime") as clock:
            self.assertEqual(bg._snapshot_freshness("2026-12-08" + "x" * 1_000_000),
                             "advisory_snapshot_date_unknown")
            clock.strptime.assert_not_called()
            clock.now.assert_not_called()

    def test_cli_review_for_one_noncurrent_row(self):
        for day, expected in (("2026-12-07", 1), ("2026-12-08", 0),
                              ("2027-01-22", 0), ("2027-01-23", 1)):
            rows = self.observe(day)
            for row in rows:
                row["status"] = "no_older_version_flag_for_this_rule"
            for row in rows[:-1]:
                row["snapshot_freshness"] = "advisory_snapshot_current"
            report = {"complete": True, "candidate_findings": [], "runtime": {"advisories": rows},
                      "cross_file_correlations": {"correlations": []},
                      "cross_file_archive_correlations": {"correlations": []}}
            with self.subTest(day=day), patch.object(bg, "scan", return_value=report), redirect_stdout(io.StringIO()):
                self.assertEqual(bg.main(["--workspace", "/tmp/work", "--project", "project",
                                          "--file", "safe.py"]), expected)
