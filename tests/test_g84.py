# SPDX-License-Identifier: Apache-2.0
"""G84 extraction prefix costs and equivalence with v0.1.78."""
import itertools
import re
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g81 import scan
from test_g83 import MATCHER, RULE


def original(directory):
    root = directory.rstrip("/")
    while root.startswith("./"):
        root = root[2:]
    root = root.lstrip("/")
    if root in ("", "."):
        return ""
    if ".." in root.split("/") or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.\-/]*", root):
        return None
    return root


class ExtractionPrefixes(unittest.TestCase):
    def test_slash_order_and_invalid_paths(self):
        for size in range(9):
            for parts in itertools.product("./a", repeat=size):
                path = "".join(parts)
                self.assertEqual(bg._normalize_extraction_root(path), original(path), path)
        for path in ("././$dir", "././a/../b", "././π", ".//./aa", "/./aa"):
            self.assertEqual(bg._extraction_roots("unzip aa.zip -d " + path), set())

    def test_stem_and_explicit_roots(self):
        for command in ("tar -xf aa.tar.gz -C ", "unzip aa.zip -d "):
            for path in ("///", "././", "././//", ".//."):
                self.assertEqual(bg._extraction_roots(command + path), {"aa"})
            self.assertEqual(bg._extraction_roots(command + "././//bb//cc///"), {"bb//cc"})

    def test_nested_offsets_counts_and_suppression(self):
        unit = "unzip aa -d ././\ntar -xf bb -C ././aa/sub/\nsh aa/sub/x\n"
        texts = ["π\neval(x)\n" + unit * n for n in (1000, 1001)]
        files = [s.encode() for s in texts] + [b"sh aa/sub/x\nsh aa/sub"]

        def snapshot():
            report = scan(files)
            return ([[m.regs for m in MATCHER.finditer(s)] for s in texts],
                    report["files"], report["cross_file_archive_correlations"])

        with patch.object(bg, "_normalize_extraction_root", original):
            expected = snapshot()
        actual = snapshot()
        self.assertEqual(actual, expected)
        registers, records, block = actual
        for i in range(2):
            self.assertEqual(len(registers[i]), 1000 + i)
            self.assertEqual(registers[i][0][1][0], texts[i].index("tar"))
            first, second = records[i]["findings"]
            self.assertEqual((first["rule_id"], second["rule_id"]),
                             ("code.dynamic_execution_candidate", RULE))
            self.assertEqual((second["matches"], second["matches_capped"]), (1000, bool(i)))
        self.assertEqual(block["correlations"], [
            {"extraction_file_index": i, "execution_file_index": 2, "pairs": 2,
             "classification": "candidate_requires_review"}
            for i in range(2)])

    def test_single_slice_at_file_limit(self):
        slices = []

        class Directory(str):
            def rstrip(self, chars):
                return Directory(super().rstrip(chars))

            def __getitem__(self, key):
                value = super().__getitem__(key)
                if isinstance(key, slice):
                    slices.append(len(value))
                return value

        path = Directory("./" * ((bg.MAX_FILE_BYTES - 22) // 2) + "bb")
        self.assertEqual(bg._normalize_extraction_root(path), "bb")
        self.assertEqual(slices, [2])

    def test_scan_limit_and_validation_precedence(self):
        raw = b"unzip aa -d " + b"./" * ((bg.MAX_FILE_BYTES - 22) // 2) + b"bb\nsh bb/x"
        files = [raw] * (bg.MAX_TOTAL_BYTES // len(raw))
        self.assertEqual(sum(map(len, files)), bg.MAX_TOTAL_BYTES)
        normalize = bg._normalize_extraction_root
        with patch.object(bg, "_normalize_extraction_root", wraps=normalize) as calls:
            report = scan(files)
            self.assertEqual(calls.call_count, 2 * len(files))
            self.assertTrue(report["complete"])
            self.assertEqual(report["cross_file_archive_correlations"]["correlations"], [])
            calls.reset_mock()
            for inputs, error in ((files + [b"\xff"], "file_limit"),
                                  ([raw, b"\xff"], "unsupported_encoding")):
                with self.assertRaisesRegex(bg.BoundaryError, "^" + error + "$"):
                    bg.correlate_cross_file_archive_extract_execute(inputs)
            calls.assert_not_called()
