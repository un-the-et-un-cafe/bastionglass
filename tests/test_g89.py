# SPDX-License-Identifier: Apache-2.0
"""G89 short-option precedence and allocation boundaries."""
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g81 import scan


class ExtractionOptions(unittest.TestCase):
    def test_tar_archive_precedence(self):
        for command, root in (
            ("tar -fx Kit.tar", "Kit"),
            ("tar -xf Kit.tar -f Other.tar", "Other"),
            ("tar xzf Kit.tar -xf -C out", "out"),
            ("tar -xf -C Kit.tar", None),
            ("tar -tf Kit.tar", None),
            ("tar -éxf Kit.tar", "Kit"),
        ):
            self.assertEqual(bg._extraction_roots(command), {root} if root else set(), command)

    def test_unzip_modes_win_over_arguments(self):
        for mode in "lpZ":
            for flags in (mode + "dxi", "ixd" + mode):
                command = f"unzip Kit.zip -{flags} out -d later"
                self.assertEqual(bg._extraction_roots(command), set(), command)
        for flags in ("qx", "qi", "ix"):
            self.assertEqual(bg._extraction_roots(f"unzip -{flags} -l Kit.zip"), {"Kit"})
        self.assertEqual(bg._extraction_roots("unzip Kit.zip -ixd out"), {"out"})

    def test_missing_arguments_and_stop(self):
        for command in ("tar -xf", "tar -1xf Kit.tar", "unzip -qi", "unzip Kit.zip -qd ../out"):
            self.assertEqual(bg._extraction_roots(command), set(), command)
        for command in ("unzip Kit.zip -qd", "unzip -- Kit.zip -ql", "tar -x -- Kit.tar -C out"):
            self.assertEqual(bg._extraction_roots(command), {"Kit"}, command)

    def test_local_and_split(self):
        run = b"sh Kit/run\n"
        report = scan([b"tar -fx Kit.tar\n" + run, b"unzip a.zip -qd Kit\n",
                       b"unzip Kit.zip -qdp out\n", run])
        self.assertEqual(report["candidate_findings"], 1)
        rows = report["cross_file_archive_correlations"]["correlations"]
        self.assertEqual([(r["extraction_file_index"], r["execution_file_index"])
                          for r in rows], [(0, 3), (1, 3)])

    def test_searches_at_limits(self):
        searches = []

        class Token(str):
            def strip(self, chars):
                return self

            def __getitem__(self, key):
                if isinstance(key, slice):
                    raise AssertionError("unexpected option slice")
                return super().__getitem__(key)

            def find(self, letter, start):
                searches.append((letter, start))
                return super().find(letter, start)

        class Command(str):
            def split(self):
                return [Token(word) if word.startswith("-") else word for word in super().split()]

        parse = bg._extraction_roots
        tar = b"tar -x" + b"a" * (bg.MAX_FILE_BYTES - 15) + b"f Kit.tar"
        unzip = b"unzip -l" + b"a" * (bg.MAX_FILE_BYTES - 8)
        files = [tar, unzip] * 8
        self.assertEqual(sum(map(len, files)), bg.MAX_TOTAL_BYTES)
        with patch.object(bg, "_extraction_roots", lambda cmd: parse(Command(cmd))):
            self.assertTrue(scan(files)["complete"])
            with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
                bg.inspect_source(unzip + b"a")
        self.assertCountEqual(searches, [(letter, 1) for letter in "xfl"] * 16)
