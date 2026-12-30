# SPDX-License-Identifier: Apache-2.0
"""G78 success costs and G77 set-join reference."""
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g77 import CASES


def old_rows(sources, executions, key):
    by_target = {}
    for i, targets in enumerate(sources):
        for target in targets:
            by_target.setdefault(target, set()).add(i)
    pairs = {}
    for j, runs in enumerate(executions):
        for target in runs:
            if j not in by_target[target]:
                for i in sorted(by_target[target]):
                    pairs.setdefault((i, j), set()).add(target)
    rows = [{key: i, "execution_file_index": j, "pairs": len(values),
             "classification": "candidate_requires_review"}
            for (i, j), values in sorted(pairs.items())]
    return rows[:1000], len(rows) > 1000


class DensePairs(unittest.TestCase):
    def test_dense_reference_and_partial_suppression(self):
        for correlate, fmt, tail in CASES:
            src = [fmt.format(f"t{i}").encode() for i in range(32)]
            runs = "".join(f"sh t{i}{tail}\n" for i in range(32)).encode()
            files = [b"".join(src) * 2] * 64 + [runs * 2 + src[i % 32] for i in range(64)]
            with patch.object(bg, "_correlation_rows", old_rows):
                expected = correlate(files)
            report = correlate(files)
            self.assertEqual(report, expected)
            self.assertEqual([r["pairs"] for r in report["correlations"]], [31] * 1000)
            self.assertTrue(report["correlations_capped"])

    def test_manifest_caps(self):
        for correlate, fmt, tail in CASES:
            def batch(pattern, n):
                return "".join(pattern.format(f"{i:03x}") for i in range(n)).encode()

            files = ([batch(fmt, 4096)] + [batch(fmt, 2048)] * 63
                     + [batch("sh {}" + tail + "\n", 2048)] * 64)
            left = bg.MAX_TOTAL_BYTES - sum(map(len, files))
            for i, raw in enumerate(files):
                pad = min(left, bg.MAX_FILE_BYTES - len(raw))
                files[i] += b"#" * pad
                left -= pad
            self.assertEqual((len(files), len(files[0]), left), (128, 262144, 0))
            with patch.object(bg, "sorted", wraps=sorted, create=True) as sort:
                report = correlate(files)
            self.assertEqual([len(c.args[0]) for c in sort.call_args_list], [4096])
            key = "extraction_file_index" if tail else "download_file_index"
            self.assertEqual(report["correlations"], [
                {key: k // 64, "execution_file_index": 64 + k % 64,
                 "pairs": 2048, "classification": "candidate_requires_review"}
                for k in range(1000)])
            self.assertTrue(report["correlations_capped"])

    def test_maximum_file_pairs_and_overflow(self):
        checks = []

        class Targets(set):
            def __and__(self, other):
                checks.append(1)
                return super().__and__(other)

        sources = [Targets([i]) for i in range(128)]
        executions = [set(range(128)) - {i} for i in range(128)]
        with patch.object(bg, "sorted", create=True) as sort:
            rows, capped = bg._correlation_rows(sources, executions, "source")
            sort.assert_not_called()
        self.assertEqual((len(rows), capped, len(checks)), (1000, True, 1009))
        self.assertEqual((rows, capped), old_rows(sources, executions, "source"))
        exact = bg._correlation_rows([{1}] * 25 + [set()] * 40, [set()] * 25 + [{1}] * 40, "source")
        self.assertEqual((len(exact[0]), exact[1]), (1000, False))

    def test_misses(self):
        for correlate, fmt, tail in CASES:
            files = [fmt.format("a.b").encode()] * 64 + [(f"sh axb{tail}\n" * 128).encode()] * 64
            with patch.object(bg, "_correlation_rows", wraps=bg._correlation_rows) as join:
                report = correlate(files)
            self.assertFalse(any(join.call_args.args[1]))
            self.assertEqual(report["correlations"], [])
            self.assertFalse(report["correlations_capped"])

    def test_literal_and_degenerate(self):
        for correlate, fmt, tail in CASES:
            src = "".join(fmt.format(t) for t in ("a.b", ".", "*", "[x]", "(a)", ""))
            runs = "".join(f"sh {t}{tail}\n" for t in ("axb", "x", "a", "a.b", "a.b"))
            report = correlate([src.encode()] * 40 + [runs.encode()] * 40)
            self.assertEqual([r["pairs"] for r in report["correlations"]], [1] * 1000)
