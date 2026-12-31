# SPDX-License-Identifier: Apache-2.0
"""G104 archive separator retries and command compatibility."""
import itertools
import re
import time
import unittest
from unittest.mock import patch

import bastionglass as bg


OLD = re.compile(
    r"(?:^|[\r\n;&|]\s*|\bsudo\s+)(?:[A-Za-z0-9_.\-/]+/)?"
    r"(?P<cmd>(?:tar|unzip)\b[^\r\n;&|]*)"
)


class ArchiveWhitespace(unittest.TestCase):
    def test_order_and_original_spans(self):
        for prefix, space, tail in itertools.product(
            ("", " ", "echo ", "x;", "&", "||", "\r", "\n", "sudo ", "xsudo "),
            ("", "\t", "\r\n \n", "\v\f\u2003\n\xa0", "\n \n;\n"),
            ("tar xf A.tar", "/bin/unzip B.zip", "sudo tar xf A.tar",
             "tarball", "echo unzip B.zip", "unzip -d", "雪"),
        ):
            text = prefix + space + tail + "\n \necho x;\n /bin/tar xf C.tar"
            actual = list(bg._archive_commands(text))
            self.assertTrue(all(m.string is text for m in actual))
            self.assertEqual([m.regs for m in actual],
                             [m.regs for m in OLD.finditer(text)], repr(text))

    def test_failed_run_preserves_next_position(self):
        text = "\n \nsudo /bin/unzip B.zip; \n|\ntar xf A.tar"
        self.assertEqual([m.group() for m in bg._archive_commands(text)],
                         ["sudo /bin/unzip B.zip", "|\ntar xf A.tar"])

    def test_noncommands_do_not_reach_parser(self):
        raw = b"  tar xf A.tar\n \n echo unzip B.zip;\r\n tarball"
        with patch.object(bg, "_extraction_roots") as parse:
            bg.inspect_source(raw)
            bg.correlate_cross_file_archive_extract_execute([raw, b"sh A/run"])
            parse.assert_not_called()

    def test_local_and_split_reports(self):
        run = b"sh A/run\n"
        for command, count in ((b"tar xf A.tar", 1), (b"unzip A.zip", 1),
                               (b"tar xf", 0), (b"unzip -d", 0), (b"tar tf A.tar", 0)):
            raw = b"echo ok; \r\n\t\n" + command + b"\n"
            def reports():
                return (bg.inspect_source(raw + run),
                        bg.correlate_cross_file_archive_extract_execute([raw, run]))
            with patch.object(bg, "_ARCHIVE_COMMAND_RE", OLD):
                expected = reports()
            actual = reports()
            self.assertEqual(actual, expected)
            self.assertEqual(len(actual[0]["findings"]), count)
            self.assertEqual(len(actual[1]["correlations"]), count)

    def test_failed_run_consumed_once(self):
        blank = "\n \r\t" * 4096
        text = blank + "echo ok;tar xf A.tar"
        start = time.process_time()
        tokens = list(bg._ARCHIVE_COMMAND_RE.finditer(text))
        self.assertLess(time.process_time() - start, 2)
        self.assertEqual([m.span() for m in tokens],
                         [(0, len(blank)), (text.index(";"), len(text))])
        self.assertIsNone(tokens[0]["cmd"])
        self.assertEqual(tokens[1]["cmd"], "tar xf A.tar")
