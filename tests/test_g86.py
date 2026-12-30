# SPDX-License-Identifier: Apache-2.0
"""G86 extraction command tokenization."""
import unittest

import bastionglass as bg
from test_g81 import scan
from test_g83 import MATCHER


class ExtractionTokens(unittest.TestCase):
    def test_whitespace_and_quote_edges(self):
        for sep in (" ", "\t", "\v", "\f", "\r\n", "\x1c", "\xa0", "\u2003"):
            command = sep.join(("", "'tar'", '"xzf"', "'aa.tar.gz\"", "'-C'", '"bb"', ""))
            self.assertEqual(bg._extraction_roots(command), {"bb"})
        # Quotes do not group whitespace-separated words.
        self.assertEqual(bg._extraction_roots('unzip "aa bb.zip"'), {"aa"})

    def test_option_order_and_stop(self):
        for command, root in (
            ("tar -xf aa '--file=bb.zip'", "bb"),
            ("unzip aa -d first '-d' last -d", "last"),
            ("unzip '--' bb.zip -l", "bb"),
            ("unzip aa -x '-l' -d bb", "bb"),
            ("tar --extract -f aa -- -C bb", "aa"),
        ):
            self.assertEqual(bg._extraction_roots(command), {root}, command)

    def test_negative_and_malformed(self):
        for command in ("", " \t", "'' unzip aa", "tar -tf aa", "tar xzf",
                        "unzip '' aa", "unzip a'b.zip", "unzip aa '-lp' -d bb",
                        "unzip aa -Z", "unzip aa -d '../bb'", "unzip\u200baa"):
            self.assertEqual(bg._extraction_roots(command), set(), command)

    def test_offsets_and_local_suppression(self):
        source = "unzip\t'aa.zip' -d \"bb\"\n"
        run = "sh bb/x\n"
        local = "π\n" + source + run
        self.assertEqual([m.start("cmd") for m in MATCHER.finditer(local)], [2])
        report = scan([source.encode(), local.encode(), run.encode()])
        self.assertEqual([len(f["findings"]) for f in report["files"]], [0, 1, 0])
        rows = report["cross_file_archive_correlations"]["correlations"]
        self.assertEqual([(r["extraction_file_index"], r["execution_file_index"])
                          for r in rows], [(0, 2), (1, 2)])

    def test_reuse_at_file_and_scan_limits(self):
        class Command(str):
            def split(self):
                self.words = super().split()
                return self.words

        command = Command(("unzip '-l' " + "'a' " * 65533).ljust(bg.MAX_FILE_BYTES))
        self.assertEqual(bg._extraction_roots(command), set())
        self.assertEqual(command.words[:2], ["unzip", "-l"])
        self.assertEqual(command.words.count("'a'"), 65533)
        files = [command.encode()] * 16
        self.assertEqual(sum(map(len, files)), bg.MAX_TOTAL_BYTES)
        report = scan(files)
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 0)
        self.assertEqual(report["cross_file_archive_correlations"]["correlations"], [])
        with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
            bg.correlate_cross_file_archive_extract_execute(files + [b"\xff"])
