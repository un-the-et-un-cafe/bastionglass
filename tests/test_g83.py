# SPDX-License-Identifier: Apache-2.0
"""G41 compact roots compared with the original per-command sets."""
import itertools
import sys
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g81 import scan

RULE = "code.archive_extract_and_execute_candidate"
MATCHER = dict(bg.RULES)[RULE]


def original_storage(value):
    # Restore the parser's set at the G41 conversion site only.
    return value if isinstance(value, set) else tuple(value)


class ArchiveStorage(unittest.TestCase):
    def test_ordered_registers_and_findings(self):
        lines = ("unzip aa.zip", "tar -xf aa.tar -C ./aa/sub", "sh aa/sub/x",
                 "source aa/x", "unzip aa -d ../bad", "unzip aa -d /")

        def snapshot(text):
            return ([m.regs for m in MATCHER.finditer(text)],
                    bg.inspect_source(text.encode())["findings"])

        for sequence in itertools.product(lines, repeat=4):
            text = "π\neval(x)\n" + "\n".join(sequence)
            with patch.object(bg, "tuple", original_storage, create=True):
                expected = snapshot(text)
            self.assertEqual(snapshot(text), expected, sequence)

    def test_nested_fallback_and_resume(self):
        commands = "unzip aa\nunzip bb -d aa/sub\n"
        for path, winner in (("aa/sub/x", 9), ("aa/sub", 0)):
            text = commands + "sh " + path + "\nunzip cc\nsh cc/y"
            self.assertEqual([m.start("cmd") for m in MATCHER.finditer(text)],
                             [winner, text.rindex("unzip")])
        for bad in ("$dir", "../aa", "bad+path"):
            self.assertEqual(list(MATCHER.finditer(f"unzip aa -d {bad}\nsh aa/x")), [])

    def test_retained_rows_at_limit(self):
        merge = bg._merge_later_executions
        observed = []

        def record(rows, events, key, group):
            observed.append((len(rows), sum(sys.getsizeof(rs, 0) for _, rs in rows)))
            self.assertTrue(all(type(rs) is tuple and rs == ("aa",) for _, rs in rows))
            return merge(rows, events, key, group)

        count = bg.MAX_FILE_BYTES // 9
        with patch.object(bg, "_merge_later_executions", record):
            self.assertEqual(list(MATCHER.finditer(("unzip aa\n" * count).ljust(bg.MAX_FILE_BYTES))), [])
        self.assertEqual(observed[0][0], count)
        if sys.implementation.name == "cpython":
            self.assertLess(observed[0][1], count * sys.getsizeof({"aa"}))

    def test_scan_caps_order_and_local_suppression(self):
        unit = b"unzip aa\nsh aa/x\n"
        files = [b"eval(x)\n" + unit * n for n in (1000, 1001)] + [b"sh aa/x"]
        with patch.object(bg, "tuple", original_storage, create=True):
            old = scan(files)
        report = scan(files)
        self.assertEqual(report["files"], old["files"])
        for i in range(2):
            findings = report["files"][i]["findings"]
            self.assertEqual([f["rule_id"] for f in findings],
                             ["code.dynamic_execution_candidate", RULE])
            self.assertEqual((findings[1]["matches"], findings[1]["matches_capped"]),
                             (1000, bool(i)))
        key = "cross_file_archive_correlations"
        self.assertEqual(report[key], old[key])
        self.assertEqual([(r["extraction_file_index"], r["execution_file_index"])
                          for r in report[key]["correlations"]], [(0, 2), (1, 2)])

    def test_validation_precedes_root_parsing(self):
        raw = b"unzip aa\n".ljust(bg.MAX_FILE_BYTES)
        with patch.object(bg, "_extraction_roots") as parse:
            for bad in (b"\xff", b"\0"):
                with self.assertRaisesRegex(bg.BoundaryError, "^unsupported_encoding$"):
                    bg.inspect_source(raw[:-1] + bad)
                with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
                    bg.inspect_source(raw + bad)
            parse.assert_not_called()
