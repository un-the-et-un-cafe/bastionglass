# SPDX-License-Identifier: Apache-2.0
"""Duplicate commands at the local and cumulative source limits."""
import sys
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g81 import BLOCKS, RULES, scan

CASES = (("curl -o aa", "sh aa", 23831, 15420),
         ("wget https://x/aa", "sh aa", 14563, 10922),
         ("unzip aa", "sh aa/x", 29127, 15420))


class DuplicateCommands(unittest.TestCase):
    @unittest.skipUnless(sys.implementation.name == "cpython", "frame inspection")
    def test_retained_commands_without_execution(self):
        for (cmd, _, count, _), (_, _, rule) in zip(CASES, RULES):
            observed = []

            def record(targets, **kwargs):
                frame = sys._getframe(1).f_locals
                rows = frame.get("downloads", frame.get("extractions"))
                observed.append((len(rows), targets))
                return sorted(targets, **kwargs)

            text = ((cmd + "\n") * count).ljust(bg.MAX_FILE_BYTES)
            with patch.object(bg, "sorted", record, create=True):
                self.assertEqual(list(dict(bg.RULES)[rule].finditer(text)), [])
            self.assertEqual(observed, [(count, {"aa"})])

    def test_every_offset_and_resume(self):
        for (cmd, run, _, count), (_, _, rule) in zip(CASES, RULES):
            matcher = dict(bg.RULES)[rule]
            unit = cmd + "\n" + run + "\n"
            for limit in (bg.MAX_FILE_BYTES - 1, bg.MAX_FILE_BYTES):
                text = (unit * (limit // len(unit))).ljust(limit)
                group = "cmd" if cmd.startswith("unzip") else 0
                self.assertEqual([m.span(group) for m in matcher.finditer(text)],
                                 [(i * len(unit), i * len(unit) + len(cmd))
                                  for i in range(count)])
            text = (cmd + "\n") * 2 + run + "\n" + unit
            self.assertEqual([m.start(group) for m in matcher.finditer(text)],
                             [0, len(cmd) + 1 + len(unit)])

    def test_scan_limit_and_suppression(self):
        files = []
        for cmd, run, _, count in CASES:
            files.append(((cmd + "\n" + run + "\n") * count).encode().ljust(bg.MAX_FILE_BYTES))
        report = scan((files * 6)[:16] + [b"\xff"])
        self.assertEqual(report["bytes_read"], bg.MAX_TOTAL_BYTES)
        self.assertEqual(report["files"][-1]["reason"], "file_limit")
        self.assertEqual(report["candidate_findings"], 16)
        for i, item in enumerate(report["files"][:-1]):
            self.assertEqual(item["findings"], [dict(rule_id=RULES[i % 3][2],
                             matches=1000, matches_capped=True,
                             classification="candidate_requires_review")])
        for block in BLOCKS:
            self.assertTrue(report[block]["partial"])
            self.assertEqual(report[block]["correlations"], [])
            self.assertFalse(report[block]["correlations_capped"])

    def test_validation_before_matching(self):
        with patch.object(bg, "RULES", None):
            for cmd, _, count, _ in CASES:
                raw = ((cmd + "\n") * count).encode().ljust(bg.MAX_FILE_BYTES)
                for bad in (b"\xff", b"\x00"):
                    with self.assertRaisesRegex(bg.BoundaryError, "unsupported_encoding"):
                        bg.inspect_source(raw[:-1] + bad)
                    with self.assertRaisesRegex(bg.BoundaryError, "file_limit"):
                        bg.inspect_source(raw + bad)
