# SPDX-License-Identifier: Apache-2.0
"""G87 archive basename storage and extraction fallback."""
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g81 import scan


class ArchiveBasename(unittest.TestCase):
    def test_suffixes_and_case(self):
        for prefix in ("", "/", "π//dir.tar/"):
            for suffix in bg._ARCHIVE_SUFFIXES:
                self.assertEqual(bg._archive_stem(prefix + "Kit.zip" + suffix.upper()),
                                 "Kit.zip")
        self.assertEqual(bg._archive_stem("a/b/Kit.unknown"), "Kit.unknown")

    def test_empty_and_invalid(self):
        for name in ("", "/", "a//", ".ZIP", "a/.TaR.Gz"):
            self.assertEqual(bg._archive_stem(name), "")
            self.assertEqual(bg._extraction_roots("unzip '" + name + "'"), set())
        for name in ("a/..", "a/.hidden.zip", "a/π.zip", "a/b\\c.zip"):
            self.assertEqual(bg._extraction_roots("tar -xf " + name), set())

    def test_directory_precedence_and_fallback(self):
        for directory, expected in (("././", {"Kit"}), ("out", {"out"}), ("../out", set())):
            self.assertEqual(bg._extraction_roots("tar -xf dir/Kit.tgz -C " + directory),
                             expected)
        self.assertEqual(bg._extraction_roots("unzip dir/ -d out"), {"out"})

    def test_local_suppression_and_cross_file_case(self):
        source = b"unzip dir//Kit.ZIP -d ./\n"
        run = b"sh Kit/x\n"
        report = scan([source, source + run, run, b"sh kit/x\n"])
        self.assertEqual([len(f["findings"]) for f in report["files"]], [0, 1, 0, 0])
        rows = report["cross_file_archive_correlations"]["correlations"]
        self.assertEqual([(r["extraction_file_index"], r["execution_file_index"])
                          for r in rows], [(0, 2), (1, 2)])

    def test_only_basename_sliced_at_limits(self):
        slices = []

        class Archive(str):
            def rsplit(self, *args):
                raise AssertionError("discarded prefix split")

            def __getitem__(self, key):
                slices.append(key)
                return super().__getitem__(key)

        stem = bg._archive_stem
        tail = b"/Kit.TAR.GZ"
        raw = b"unzip " + b"p" * (bg.MAX_FILE_BYTES - 6 - len(tail)) + tail
        files = [raw] * 16
        self.assertEqual(sum(map(len, files)), bg.MAX_TOTAL_BYTES)
        with patch.object(bg, "_archive_stem", lambda name: stem(Archive(name))):
            report = scan(files)
        self.assertTrue(report["complete"])
        self.assertEqual(slices, [slice(len(raw) - 6 - len(tail) + 1, None)] * 32)
        with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
            bg.inspect_source(raw + b"x")
