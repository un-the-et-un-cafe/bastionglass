# SPDX-License-Identifier: Apache-2.0
"""Cross-file execution work and equivalence against the G76 flat unions."""
import re
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g76 import branch_budget, flat

CASES = ((bg.correlate_cross_file_download_execute, "curl -o {}\n", ""),
         (bg.correlate_cross_file_archive_extract_execute, "unzip {}.zip\n", "/x"))


def commands(fmt, indices):
    return "".join(fmt.format("shared" + f"{i:04d}"[::-1]) for i in indices).encode()


def observe(correlate, files):
    """Record the actual scans, including ordered whole and capture spans."""
    compile_pattern = re.compile
    scans = []

    class Pattern:
        def __init__(self, pattern):
            self.pattern = compile_pattern(pattern)

        def finditer(self, text):
            matches = list(self.pattern.finditer(text))
            scans.append([(m.regs, m.group(1)) for m in matches])
            return iter(matches)

    with patch.object(re, "compile", side_effect=Pattern) as compiled:
        report = correlate(files)
        compiled.assert_called_once()
        assert len(scans) == len(files)
        return report, scans, compiled.call_args.args[0]


class CrossFileCosts(unittest.TestCase):
    def compare(self, correlate, files):
        with patch.object(bg, "_execution_literals", flat):
            old = observe(correlate, files)
        new = observe(correlate, files)
        self.assertEqual(new[:2], old[:2])
        return new, old[2]

    def test_failed_choices(self):
        for correlate, fmt, tail in CASES:
            for n, before, after in ((512, 5833, 2297), (1024, 11465, 3905),
                                     (2048, 22729, 9857), (4096, 45257, 13953)):
                miss = ("sh shared0000z" + tail + "\n").encode()
                files = [commands(fmt, range(n))] + [miss * (n // 64)] * 64
                (report, scans, pattern), old = self.compare(correlate, files)
                self.assertFalse(report["correlations"])
                self.assertFalse(any(scans))
                extra = 30 if tail else 0
                self.assertEqual((len(old), len(pattern)), (before + extra, after + extra))

    def test_simultaneous_caps(self):
        for correlate, fmt, tail in CASES:
            source = commands(fmt, range(bg.MAX_CORRELATION_NAMES))
            files = [source.ljust(bg.MAX_FILE_BYTES, b"#")]
            miss = ("sh shared0000z" + tail + "\n").encode()
            sizes = [31206] * 126 + [204]
            files.extend((miss * (size // len(miss))).ljust(size, b"#") for size in sizes)
            self.assertEqual(len(files), bg.MAX_FILES)
            self.assertEqual(sum(map(len, files)), bg.MAX_TOTAL_BYTES)
            report, scans, pattern = observe(correlate, files)
            self.assertFalse(report["correlations"])
            self.assertFalse(any(scans))
            digits = pattern.split(">shared")[1].split(")/" if tail else ")(?=")[0]
            attempts = sum(raw.count(miss) for raw in files)
            self.assertEqual(attempts, 231222 if tail else 262093)
            self.assertLessEqual(branch_budget(digits) * attempts, 40 * attempts)

    def test_order_suppression_and_truncation(self):
        for correlate, fmt, tail in CASES:
            sources = [commands(fmt, range(i, 4096, 64)) for i in range(64)]
            runs = "".join("sh shared" + f"{i:04d}"[::-1] + tail + "\n"
                           for i in range(128)).encode()
            files = sources + [runs] * 64
            files[0] += runs
            (report, _, _), _ = self.compare(correlate, files)
            self.assertTrue(report["correlations_capped"])
            self.assertEqual(len(report["correlations"]), bg.MAX_CORRELATIONS)
            self.assertEqual([r["pairs"] for r in report["correlations"]], [2] * 1000)

    def test_literal_degenerate_and_fallback(self):
        for correlate, fmt, tail in CASES:
            for bad in ("", ".", "*", "[x]", "(a)"):
                files = [fmt.format(bad).encode(), ("sh x" + tail).encode()]
                self.assertFalse(correlate(files)["correlations"])
            source = (fmt.format("a.b-c") + fmt.format("a.b")).encode()
            runs = f"π\nsh axb-c{tail}\nsh a.b-c{tail}; source a.b{tail}\n"
            (_, scans, _), _ = self.compare(correlate, [source, runs.encode()])
            self.assertEqual([name for _, name in scans[1]], ["a.b-c", "a.b"])
        files = [b"unzip a.zip -d lib", b"unzip b.zip -d lib/sub",
                 b"sh lib/sub/x\nsh lib/sub/.hidden\n"]
        (_, scans, _), _ = self.compare(CASES[1][0], files)
        self.assertEqual([name for _, name in scans[2]], ["lib/sub", "lib"])
