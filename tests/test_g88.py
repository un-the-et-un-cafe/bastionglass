# SPDX-License-Identifier: Apache-2.0
"""G88 suffix comparison against the full-lowercase reference."""
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g81 import scan


class ArchiveSuffix(unittest.TestCase):
    def test_unicode_reference(self):
        for stem in ("", "Ab.C", "İ" * 12, "AΣ", "AΣ́́́", "𐐀İKit"):
            for tail in (*bg._ARCHIVE_SUFFIXES, ".zİp", ".tar.zſt", ".Σ", ".unknown"):
                base = stem + tail.upper() if tail.isascii() else stem + tail
                expected = next((base[:-len(s)] for s in bg._ARCHIVE_SUFFIXES
                                 if base.lower().endswith(s)), base)
                self.assertEqual(bg._archive_stem("dir/" + base), expected)

    def test_first_match_only(self):
        with patch.object(bg, "_ARCHIVE_SUFFIXES", (".gz", ".tar.gz")):
            self.assertEqual(bg._archive_stem("Kit.Tar.GZ"), "Kit.Tar")
        self.assertEqual(bg._archive_stem("Kit.ZIP.Tar.GZ"), "Kit.ZIP")

    def test_invalid_and_unknown(self):
        for name in (".TAR.BZ2", "dir/", "İKit.ZIP", "Kit.zİp", "Kit.tar.zſt"):
            self.assertEqual(bg._extraction_roots("unzip " + name), set())
        self.assertEqual(bg._extraction_roots("unzip Kit.RAR"), {"Kit.RAR"})

    def test_case_and_suppression(self):
        cmd = b"tar -xf Kit.TaR.Bz2\n"
        run = b"sh Kit/x\n"
        report = scan([cmd, cmd + run, run, b"sh kit/x\n"])
        self.assertEqual(report["candidate_findings"], 1)
        rows = report["cross_file_archive_correlations"]["correlations"]
        self.assertEqual([(r["extraction_file_index"], r["execution_file_index"])
                          for r in rows], [(0, 2), (1, 2)])

    def test_lowercase_window_at_limits(self):
        sizes = []

        class Name(str):
            def __getitem__(self, key):
                return Name(super().__getitem__(key))

            def lower(self):
                sizes.append(len(self))
                return super().lower()

        stem = bg._archive_stem
        raw = b"unzip !" + b"A" * (bg.MAX_FILE_BYTES - 15) + b".TAR.BZ2"
        files = [raw] * 16
        self.assertEqual(sum(map(len, files)), bg.MAX_TOTAL_BYTES)
        with patch.object(bg, "_archive_stem", lambda name: stem(Name(name))):
            self.assertTrue(scan(files)["complete"])
            with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
                bg.inspect_source(raw + b"x")
        self.assertEqual(sizes, [8] * 32)
