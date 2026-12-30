# SPDX-License-Identifier: Apache-2.0
"""G79 target retention, validation precedence and independent scan coverage."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g77 import CASES


def batch(fmt, start=0, count=4096):
    return "".join(fmt.format(f"{i:05x}") for i in range(start, start + count)).encode()


REMOTE = "curl -O https://example.invalid/{}\n"


class RejectedTargets(unittest.TestCase):
    def test_exact_cap_duplicates_and_misses(self):
        for correlate, fmt, tail in CASES:
            duplicate = batch(fmt if tail else REMOTE, count=1)
            files = [batch(fmt), duplicate * 2, f"sh 00000{tail}\nsh other{tail}".encode()]
            result = correlate(files)
            self.assertEqual([r["pairs"] for r in result["correlations"]], [1, 1])
            self.assertFalse(result["correlations_capped"])
            self.assertEqual(correlate(files[:2])["correlations"], [])

    def test_first_excess_stops_collection(self):
        for correlate, fmt, tail in CASES:
            files = [batch(fmt, i * 2048, 2048) for i in range(128)]
            self.assertEqual(sum(map(len, files)), 4194304 if tail else 3670016)
            add = bg._add_correlation_target
            calls = 0

            def counted(union, local, target):
                nonlocal calls
                calls += 1
                if calls == 4097:
                    self.assertEqual((len(union), len(local), target), (4096, 0, "01000"))
                add(union, local, target)

            with patch.object(bg, "_add_correlation_target", counted):
                with self.assertRaisesRegex(bg.BoundaryError, "^invalid_correlation$"):
                    correlate(files)
            self.assertEqual(calls, 4097)

    def test_overflow_in_one_file_and_remote_branch(self):
        for correlate, fmt, tail in CASES:
            for last in ([fmt] if tail else [fmt, REMOTE]):
                with self.assertRaisesRegex(bg.BoundaryError, "^invalid_correlation$"):
                    correlate([batch(fmt) + batch(last, 4096, 1)])

    def test_later_validation_wins(self):
        for correlate, fmt, _ in CASES:
            excess = batch(fmt, count=4097)
            full = bytes(b"x") * bg.MAX_FILE_BYTES
            for rest, reason in (([b"\xff"], "unsupported_encoding"),
                                 ([b"\0"], "unsupported_encoding"),
                                 ([full + b"x"], "file_limit"),
                                 ([full] * 16, "file_limit"),
                                 ([None], "invalid_correlation")):
                with patch.object(bg, "_add_correlation_target") as add:
                    with self.assertRaisesRegex(bg.BoundaryError, "^" + reason + "$"):
                        correlate([excess] + rest)
                    add.assert_not_called()

    def test_partial_scan_independent_overflow(self):
        keys = ["cross_file_correlations", "cross_file_archive_correlations"]
        with tempfile.TemporaryDirectory() as workspace:
            project = Path(workspace) / "project"
            project.mkdir()
            for i, (_, fmt, _) in enumerate(CASES):
                _, other, tail = CASES[1-i]
                data = [batch(fmt, count=4097), b"\xff", other.format("ok").encode(),
                        f"sh ok{tail}\n".encode()]
                names = [f"{j}.sh" for j in range(4)]
                for name, raw in zip(names, data):
                    (project / name).write_bytes(raw)
                report = bg.scan(workspace, "project", names)
                self.assertFalse(report["complete"])
                self.assertEqual(report["files"][1]["reason"], "unsupported_encoding")
                failed, good = report[keys[i]], report[keys[1-i]]
                for block in (failed, good):
                    self.assertTrue(block["partial"])
                    self.assertEqual(block["files_correlated"], [0, 2, 3])
                    self.assertFalse(block["correlations_capped"])
                self.assertEqual((failed["status"], failed["reason"], failed["correlations"]),
                                 ("not_correlated", "invalid_correlation", []))
                self.assertEqual(good["status"], "correlated")
                key = "extraction_file_index" if tail else "download_file_index"
                self.assertEqual(good["correlations"], [
                    {key: 2, "execution_file_index": 3, "pairs": 1,
                     "classification": "candidate_requires_review"}])
