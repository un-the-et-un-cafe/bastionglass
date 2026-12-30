# SPDX-License-Identifier: Apache-2.0
"""G81 scan-level retention and independent coverage at the union boundary."""
import gc
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g77 import CASES
from test_g79 import REMOTE, batch
from test_g80 import patterns


BLOCKS = ("cross_file_correlations", "cross_file_archive_correlations")
RULES = ((0, CASES[0][1], "code.split_download_and_execute_candidate"),
         (0, REMOTE, "code.split_download_and_execute_remote_name_candidate"),
         (1, CASES[1][1], "code.archive_extract_and_execute_candidate"))


def scan(files):
    with tempfile.TemporaryDirectory() as workspace:
        project = Path(workspace) / "project"
        project.mkdir()
        names = [f"{i}.sh" for i in range(len(files))]
        for name, raw in zip(names, files):
            (project / name).write_bytes(raw)
        return bg.scan(workspace, "project", names)


class RejectedScan(unittest.TestCase):
    def test_partial_findings_and_independent_pair(self):
        for i, fmt, rule in RULES:
            _, other, suffix = CASES[1-i]
            raw = batch(fmt, count=4097) + f"sh 01000{CASES[i][2]}\n".encode()
            report = scan([raw, b"curl -o bad\n\xff", other.format("ok").encode(),
                           f"sh ok{suffix}\n".encode()])
            self.assertFalse(report["complete"])
            self.assertEqual(report["candidate_findings"], 1)
            self.assertEqual(report["files"][0]["findings"], [
                dict(rule_id=rule, matches=1, matches_capped=False,
                     classification="candidate_requires_review")])
            self.assertEqual(report["files"][1], dict(file_index=1,
                             status="not_scanned", reason="unsupported_encoding"))
            failed, good = report[BLOCKS[i]], report[BLOCKS[1-i]]
            for block in (failed, good):
                self.assertTrue(block["partial"])
                self.assertEqual(block["files_correlated"], [0, 2, 3])
                self.assertFalse(block["correlations_capped"])
            self.assertEqual((failed["status"], failed["reason"], failed["correlations"]),
                             ("not_correlated", "invalid_correlation", []))
            self.assertEqual(good["status"], "correlated")
            key = "extraction_file_index" if suffix else "download_file_index"
            self.assertEqual(good["correlations"], [
                {key: 2, "execution_file_index": 3, "pairs": 1,
                 "classification": "candidate_requires_review"}])

    @unittest.skipUnless(sys.implementation.name == "cpython" and
                         sys.version_info[:2] == (3, 12), "CPython 3.12 cache study")
    def test_retained_after_return(self):
        for i, fmt, rule in RULES:
            for sizes in ((2048, 2048), (2048, 2049), (4097,), (2048,) * 3):
                with self.subTest(rule=rule, sizes=sizes), patch.object(re, "_cache", {}), \
                        patch.object(re, "_cache2", {}):
                    self.check_cache(i, fmt, sizes)

    def check_cache(self, i, fmt, sizes):
        group = "root" if i else "name"
        original = re.compile
        events = []
        correlate = bg._correlate_scanned_files

        def record(pattern, *args, **kwargs):
            compiled = original(pattern, *args, **kwargs)
            if group in compiled.groupindex:
                events.append(len(pattern))
            return compiled

        def boundary(*args):
            events.append("union")
            return correlate(*args)

        files = [batch(fmt, j * 2048, n) for j, n in enumerate(sizes)]
        with patch.object(re, "compile", record), patch.object(bg, "_correlate_scanned_files", boundary):
            report = scan(files)
        gc.collect()
        accepted = sum(sizes) == 4096
        lengths = {2048: 4983, 2049: 4992, 4097: 9768}
        local = [lengths[n] + 30 * i for n in sizes]
        expected = local + ["union", "union"]
        if accepted:
            expected.insert(len(local) + i + 1, 9759 + 30 * i)
        self.assertEqual(events, expected)
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 0)
        block = report[BLOCKS[i]]
        self.assertFalse(block["partial"])
        self.assertEqual(block["status"], "correlated" if accepted else "not_correlated")
        cached = [p for p in patterns().values() if group in p.groupindex]
        self.assertEqual(len(cached), len(local) + accepted)
        targets = [f"{j:05x}" for j in range(sum(sizes))]
        runs = "".join(f"sh {name}{CASES[i][2]}\n" for name in targets)
        retained = [m[group] for p in cached if len(p.pattern) in local
                    for m in p.finditer(runs)]
        self.assertCountEqual(retained, targets)
