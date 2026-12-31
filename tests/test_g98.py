# SPDX-License-Identifier: Apache-2.0
"""G98 common-prefix boundaries in execution patterns."""
import re
import unittest

import bastionglass as bg
from test_g77 import CASES, observe


def targets(count, shared):
    for i in range(count):
        digits = f"{i:04d}"[::-1]
        yield "p" * 48 + digits if shared else digits + "p" * 48


class ExecutionPrefixes(unittest.TestCase):
    def test_order_after_long_escaped_prefix(self):
        stem = "a." * 48
        names = [stem + s for s in ("z.b", "b.x", "z.a", "z", "")]
        self.assertEqual(bg._execution_literals(names),
                         re.escape(stem) + r"(?:z(?:\.(?:b|a)|)|b\.x|)")

    def test_depth_stop_after_consumed_prefix(self):
        stem = "p" * 128
        names = [stem + s for s in ("ab.z", "ab.a", "ab", "a")]
        self.assertEqual(bg._execution_literals(names, 31, len(stem)),
                         r"a(?:b\.z|b\.a|b|)")

    def test_archive_fallback_capture_and_report(self):
        root = "p" * 80
        files = [f"unzip x.zip -d {root}{suffix}\n".encode()
                 for suffix in ("", "/sub", "/sun")]
        files.append(f"π\nsh {root}/sub/.bad\n".encode())
        report, scans, _ = observe(CASES[1][0], files)
        self.assertEqual([(regs[1], name) for regs, name in scans[-1]],
                         [((5, 85), root)])
        self.assertEqual(report["correlations"], [
            dict(extraction_file_index=0, execution_file_index=3, pairs=1,
                 classification="candidate_requires_review")])

    def test_divergent_malformed_paths_at_file_limit(self):
        names = list(targets(4200, False))
        text = "".join(f"curl -o {name}\n" for name in names)
        text += f"sh {names[0]}/\nsh {names[-1]}.old\nsh ./\n"
        raw = text.encode().ljust(bg.MAX_FILE_BYTES, b"#")
        self.assertEqual(bg.inspect_source(raw)["findings"], [])
        with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
            bg.inspect_source(raw + b"x")

    def test_shared_union_suppression_and_overflow(self):
        names = list(targets(bg.MAX_CORRELATION_NAMES, True))
        for correlate, fmt, tail in CASES:
            sources = ["".join(map(fmt.format, part)).encode()
                       for part in (names[:2048], names[2048:])]
            runs = (fmt.format(names[0]) + f"sh {names[0]}{tail}\n"
                    + f"sh {names[-1]}{tail}\n").encode()
            rows = correlate(sources + [runs])["correlations"]
            self.assertEqual([(r["execution_file_index"], r["pairs"]) for r in rows],
                             [(2, 1)])
            with self.assertRaisesRegex(bg.BoundaryError, "^invalid_correlation$"):
                correlate(sources + [runs, fmt.format("extra").encode()])
