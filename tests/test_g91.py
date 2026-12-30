# SPDX-License-Identifier: Apache-2.0
"""G91 on-demand quote stripping in both extraction passes."""
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g81 import scan


class ExtractionQuotes(unittest.TestCase):
    def test_quoted_modes_and_operands(self):
        for command in ("'tar' 'xzf' 'Kit.tgz'", "tar '-xf' 'Kit.tar'",
                        "tar '--extract' '--file' 'Kit.tar'", "unzip '--' 'Kit.zip' '-l'",
                        "unzip 'A.zip' '-qd' 'Kit'", "unzip '--directory=Kit' '-d'",
                        "unzip\u2003'Kit other.zip'"):
            self.assertEqual(bg._extraction_roots(command), {"Kit"}, command)

    def test_consumption_and_replacement(self):
        for command in ("unzip 'Kit.zip' '-i' '-l'", "unzip '-x' '-p' 'Kit.zip'",
                        "tar 'xf' 'A.tar' '-f' 'Kit.tar'", "tar '-x' '-C' 'Kit' '-f' '-C'",
                        "unzip '--file=A.zip' '-f' 'Kit.zip' '--' 'B.zip'"):
            self.assertEqual(bg._extraction_roots(command), {"Kit"}, command)

    def test_empty_malformed_and_nonextracting(self):
        for command in ("tar 'xf' '' 'Kit.tar'", "unzip '--' '' Kit.zip",
                        "unzip 'Kit.zip' '-d' '../bad", "unzip 'Ki't.zip'",
                        "tar 'tf' 'Kit.tar'", "unzip 'Kit.zip' '-qZ'", "tar '-xf'"):
            self.assertEqual(bg._extraction_roots(command), set(), command)

    def test_local_suppression_and_split(self):
        run = b"sh Kit/run\n"
        report = scan([b"tar 'xf' 'Kit.tar'\n" + run, b"unzip '-i' '-l' 'Kit.zip'\n",
                       b"unzip '-p' 'Kit.zip'\n", run])
        self.assertEqual([len(f["findings"]) for f in report["files"]], [1, 0, 0, 0])
        rows = report["cross_file_archive_correlations"]["correlations"]
        self.assertEqual([(r["extraction_file_index"], r["execution_file_index"])
                          for r in rows], [(0, 3), (1, 3)])

    def test_unused_tail_at_limits(self):
        seen = []

        class Unused(str):
            def strip(self, chars):
                raise AssertionError("unused word stripped")

        class Command(str):
            def split(self):
                words = super().split()
                seen.append(words[1])
                words[-1] = Unused(words[-1])
                return words

        prefixes = ["unzip '-l' ", "unzip '-p' ", "unzip '-Z' ", "unzip '--' 'Kit.zip' "]
        files = [(prefix + '"' + 'a' * (bg.MAX_FILE_BYTES - len(prefix) - 2) + '"').encode()
                 for prefix in prefixes] * 4
        self.assertEqual(sum(map(len, files)), bg.MAX_TOTAL_BYTES)
        parse = bg._extraction_roots
        with patch.object(bg, "_extraction_roots", lambda cmd: parse(Command(cmd))):
            self.assertTrue(scan(files)["complete"])
            with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
                bg.inspect_source(files[0] + b"a")
        self.assertCountEqual(seen, [prefix.split()[1] for prefix in prefixes] * 8)
