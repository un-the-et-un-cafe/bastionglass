# SPDX-License-Identifier: Apache-2.0
"""G85 parent components in literal extraction directories."""
import itertools
import unittest

import bastionglass as bg
from test_g81 import scan
from test_g84 import original


class ParentComponents(unittest.TestCase):
    def test_component_combinations(self):
        for parts in itertools.product(("", ".", "..", "...", "a", "a..", "..b", "a..b"), repeat=4):
            path = "/".join(parts)
            self.assertEqual(bg._normalize_extraction_root(path), original(path), path)

    def test_rejected_directories_never_fall_back(self):
        for path in ("..", "../a", "./a//..///", "a//..//b", "a/$x", "a/π", "a/..\nb"):
            self.assertIsNone(bg._normalize_extraction_root(path))
            if "\n" not in path:
                self.assertEqual(bg._extraction_roots("tar -xf aa.tar -C " + path), set())

    def test_literal_dotted_root_and_local_suppression(self):
        source = b"unzip aa -d a..b//.../..c/\n"
        run = b"sh a..b//.../..c/x\n"
        report = scan([source, source + run, run, run.replace(b"//", b"/")])
        self.assertEqual([len(f["findings"]) for f in report["files"]], [0, 1, 0, 0])
        rows = report["cross_file_archive_correlations"]["correlations"]
        self.assertEqual([(r["extraction_file_index"], r["execution_file_index"])
                          for r in rows], [(0, 2), (1, 2)])

    def test_file_limit_without_component_split(self):
        class Root(str):
            def rstrip(self, chars):
                return self

            def __getitem__(self, key):
                return Root(super().__getitem__(key))

            def split(self, *args):
                raise AssertionError("materialized components")

        path = Root("aa/" * 87377 + "b")
        self.assertEqual(len(path) + len("unzip aa -d "), bg.MAX_FILE_BYTES)
        self.assertEqual(bg._normalize_extraction_root(path), path)
        self.assertIsNone(bg._normalize_extraction_root(Root("aaaa/" + "aa/" * 87375 + "..")))

    def test_scan_limit_with_terminal_parent(self):
        raw = b"unzip aa -d aaaa/" + b"aa/" * 87375 + b".."
        files = [raw] * 16
        self.assertEqual(len(raw), bg.MAX_FILE_BYTES)
        self.assertEqual(sum(map(len, files)), bg.MAX_TOTAL_BYTES)
        report = scan(files)
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 0)
        self.assertEqual(report["cross_file_archive_correlations"]["correlations"], [])
        with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
            bg.correlate_cross_file_archive_extract_execute(files + [b"\xff"])
