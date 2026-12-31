# SPDX-License-Identifier: Apache-2.0
"""G95 ordered execution buckets across all three same-file matchers."""
import unittest

import bastionglass as bg
from test_g81 import BLOCKS, RULES, scan


def sample(archive, fmt, count):
    names = [f"r{i:04d}" for i in range(count)]
    commands = "".join(map(fmt.format, names))
    suffix = "/x" if archive else ""
    runs = "".join(f"sh {names[i % count]}{suffix}\n" for i in range(4096))
    return (commands + runs).encode().ljust(bg.MAX_FILE_BYTES)


class ExecutionBuckets(unittest.TestCase):
    def test_stale_first_and_resume_before_next_hit(self):
        for archive, fmt, rule in RULES:
            a, b = fmt.format("aa"), fmt.format("bb")
            run = "sh aa/x\n" if archive else "sh aa\n"
            other = run.replace("aa", "bb")
            prefix = "π\n" + run * 3
            middle = a + b + run
            text = prefix + middle + b + other + run
            group = "cmd" if archive else 0
            self.assertEqual([m.start(group) for m in dict(bg.RULES)[rule].finditer(text)],
                             [len(prefix), len(prefix + middle)])

    def test_only_stale_or_similar(self):
        for archive, fmt, rule in RULES:
            run = "sh aa/x\n" if archive else "sh aa\n"
            text = run * 4 + fmt.format("aa") + run.replace("aa", "aaa") * 4
            self.assertEqual(list(dict(bg.RULES)[rule].finditer(text)), [])

    def test_incomplete_executions(self):
        for archive, fmt, rule in RULES:
            text = fmt.format("aa") + ("sh aa/\nsh aa/!\n" * 8)
            self.assertEqual(list(dict(bg.RULES)[rule].finditer(text)), [])

    def test_distinct_and_repeated_at_file_limit(self):
        for archive, fmt, rule in RULES:
            for count in (1, 4096):
                raw = sample(archive, fmt, count)
                self.assertEqual(len(raw), bg.MAX_FILE_BYTES)
                self.assertEqual(bg.inspect_source(raw)["findings"], [
                    dict(rule_id=rule, matches=1, matches_capped=False,
                         classification="candidate_requires_review")])
                with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
                    bg.inspect_source(raw + b"x")

    def test_mixed_scan_limit_and_local_suppression(self):
        cases = [sample(i, fmt, n) for i, fmt, _ in RULES for n in (1, 4096)]
        report = scan((cases * 3)[:16] + [b"x"])
        self.assertEqual(report["bytes_read"], bg.MAX_TOTAL_BYTES)
        self.assertEqual(report["files"][-1]["reason"], "file_limit")
        self.assertEqual(report["candidate_findings"], 16)
        for block in BLOCKS:
            self.assertTrue(report[block]["partial"])
            self.assertEqual(report[block]["correlations"], [])
