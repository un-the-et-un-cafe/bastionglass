# SPDX-License-Identifier: Apache-2.0
"""G96 literal grouping order and report boundaries."""
import string
import unittest

import bastionglass as bg
from test_g77 import CASES, observe
from test_g81 import RULES


def targets(shared):
    alphabet = string.ascii_letters + string.digits
    return [f"shared{i:05d}" if shared else
            "".join(alphabet[i // k % 62] for k in (1, 62, 3844))
            for i in range(bg.MAX_CORRELATION_NAMES)]


class LiteralGrouping(unittest.TestCase):
    def test_first_seen_branches_and_empty_last(self):
        self.assertEqual(bg._execution_literals(["x.z2", "x.a1", "x.z1", "x."]),
                         r"x\.(?:z(?:2|1)|a1|)")

    def test_shorter_root_capture_offsets(self):
        files = [b"unzip a.zip -d lib", b"unzip b.zip -d lib/sub",
                 "π\nsh lib/sub/x\nsh lib/sub/.hidden\n".encode()]
        report, scans, _ = observe(CASES[1][0], files)
        self.assertEqual([(regs[1], name) for regs, name in scans[2]],
                         [((5, 12), "lib/sub"), ((18, 21), "lib")])
        self.assertEqual([row["pairs"] for row in report["correlations"]], [1, 1])

    def test_near_misses_and_incomplete_paths(self):
        for archive, fmt, rule in RULES:
            text = fmt.format("x.a") + fmt.format("x.ab")
            text += "sh x.ab.old\nsh xZa/x\nsh x.a/\nsh x.ab/!\n"
            self.assertFalse(list(dict(bg.RULES)[rule].finditer(text)))

    def test_file_limit(self):
        for shared in (True, False):
            names = targets(shared)
            for archive, fmt, rule in RULES:
                text = "".join(map(fmt.format, names)) + "sh " + names[-1]
                raw = (text + ("/x" if archive else "") + "\n").encode().ljust(bg.MAX_FILE_BYTES, b"#")
                self.assertEqual(bg.inspect_source(raw)["findings"], [
                    dict(rule_id=rule, matches=1, matches_capped=False,
                         classification="candidate_requires_review")])
                with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
                    bg.inspect_source(raw + b"x")

    def test_union_limit_and_local_suppression(self):
        for shared in (True, False):
            names = targets(shared)
            for correlate, fmt, tail in CASES:
                source = "".join(map(fmt.format, names)).encode()
                runs = (fmt.format(names[0]) + f"sh {names[0]}{tail}\n"
                        + f"sh {names[-1]}{tail}\n").encode()
                report = correlate([source, runs])
                self.assertEqual([r["pairs"] for r in report["correlations"]], [1])
                self.assertFalse(report["correlations_capped"])
                with self.assertRaisesRegex(bg.BoundaryError, "^invalid_correlation$"):
                    correlate([source, runs, fmt.format("extra").encode()])
