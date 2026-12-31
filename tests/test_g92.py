# SPDX-License-Identifier: Apache-2.0
"""G92 incremental extraction words."""
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g81 import scan


class ExtractionTails(unittest.TestCase):
    def test_unicode_boundaries(self):
        separators = "".join(chr(i) for i in range(0x110000) if chr(i).isspace())
        command = separators.join(("", "'tar'", "xf", '"Kit.tar"', ""))
        self.assertEqual(list(bg._extraction_words(command)), command.split())
        self.assertEqual(bg._extraction_roots(command), {"Kit"})
        self.assertEqual(bg._extraction_roots("unzip\u200bKit.zip"), set())

    def test_consumed_flags_and_stop(self):
        for command in ("unzip -i '-l' -x '-Z' -- Kit.zip -p",
                        "unzip Kit.zip -- -d other", "tar xf Kit.tar -- -C other",
                        "unzip 'Kit other.zip' -qd Kit"):
            self.assertEqual(bg._extraction_roots(command), {"Kit"}, command)

    def test_missing_and_empty_operands(self):
        for option in ("-f", "--file", "-d", "-qd", "--directory"):
            command = "unzip --file=Kit.zip " + option
            self.assertEqual(bg._extraction_roots(command), {"Kit"})
        for command in ("unzip --file=Kit.zip -f ''", "tar '' xf Kit.tar",
                        "unzip -- '' Kit.zip", "unzip Kit.zip -qd '../bad"):
            self.assertEqual(bg._extraction_roots(command), set(), command)

    def test_local_and_split_after_stop(self):
        run = b"sh Kit/run\n"
        source = b"unzip -- Kit.zip -l\n"
        report = scan([source, source + run, b"unzip -Z Kit.zip\n", run])
        self.assertEqual(report["candidate_findings"], 1)
        rows = report["cross_file_archive_correlations"]["correlations"]
        self.assertEqual([(r["extraction_file_index"], r["execution_file_index"])
                          for r in rows], [(0, 3), (1, 3)])

    def test_words_visited_at_limits(self):
        original = bg._extraction_words
        counts = []

        def tracked(command, *bounds):
            counts.append(0)
            for word in original(command, *bounds):
                counts[-1] += 1
                yield word

        tail = b'"ab" ' * 52427
        files = [b"unzip -l " + tail, b"unzip aa " + tail] * 8
        self.assertEqual(sum(map(len, files)), bg.MAX_TOTAL_BYTES)
        with patch.object(bg, "_extraction_words", tracked):
            self.assertTrue(scan(files)["complete"])
            with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
                bg.inspect_source(files[0] + b"a")
        self.assertCountEqual(counts, [2, 52429] * 16)
