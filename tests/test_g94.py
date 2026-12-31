# SPDX-License-Identifier: Apache-2.0
"""G94 repeated execution roots."""
import unittest

import bastionglass as bg
from test_g81 import scan


class ExecutionRoots(unittest.TestCase):
    def test_earliest_later_execution_and_resume(self):
        text = ("sh Kit/old\nunzip Kit.zip\nunzip Box.zip\nsh Kit/first\n"
                "unzip Box.zip\nsh Box/run\nsh Kit/last\n")
        matcher = dict(bg.RULES)["code.archive_extract_and_execute_candidate"]
        self.assertEqual([m.start("cmd") for m in matcher.finditer(text)],
                         [text.index("unzip Kit"), text.rindex("unzip Box")])

    def test_earlier_runs_and_similar_roots_do_not_pair(self):
        raw = b"sh Kit/run\n" * 4 + b"unzip Kit.zip\n" + b"sh Kit2/run\nsh kit/run\n" * 4
        self.assertEqual(bg.inspect_source(raw)["findings"], [])

    def test_incomplete_paths_do_not_count(self):
        source = b"unzip Kit.zip\n"
        runs = b"sh Kit/\nsh Kit//\nsh Kit/!\n" * 3
        self.assertEqual(bg.inspect_source(source + runs)["findings"], [])
        self.assertEqual(bg.correlate_cross_file_archive_extract_execute(
            [source, runs])["correlations"], [])

    def test_suppression_and_distinct_pair_counts(self):
        kit = b"unzip Kit.zip\n"
        both = kit + b"unzip Box.zip\n"
        runs = b"sh Kit/run\nsh Box/run\n" * 5
        report = scan([both, both, kit + runs, runs])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(report["cross_file_archive_correlations"]["correlations"],
                         [dict(extraction_file_index=i, execution_file_index=j, pairs=n,
                               classification="candidate_requires_review")
                          for i, j, n in ((0, 2, 1), (0, 3, 2), (1, 2, 1),
                                          (1, 3, 2), (2, 3, 1))])

    def test_repeated_runs_at_limits(self):
        raw = (b"unzip Kit.zip\n" + b"sh Kit/run\n" * 5120).ljust(bg.MAX_FILE_BYTES)
        files = [raw] * 16
        self.assertEqual(sum(map(len, files)), bg.MAX_TOTAL_BYTES)
        report = scan(files)
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 16)
        self.assertEqual(report["cross_file_archive_correlations"]["correlations"], [])
        with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
            bg.correlate_cross_file_archive_extract_execute(files + [b"x"])
