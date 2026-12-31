# SPDX-License-Identifier: Apache-2.0
"""G97 nested execution literals and storage boundaries."""
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g77 import CASES, observe


def nested(count):
    return (["a" * i for i in range(1, 33)] +
            ["a" * 32 + f"{i:05d}" for i in range(count - 32)])


class LiteralSuffixes(unittest.TestCase):
    def test_depth_stop_and_order(self):
        names = ["a" * i for i in range(35, 0, -1)]
        self.assertEqual(bg._execution_literals(names),
                         "a(?:" * 32 + "aaa|aa|a" + "|)" * 32)

    def test_nested_groups_reuse_names(self):
        names = ["p.z.b", "p.z.a", "p.x", "p.z", "p."]
        with patch.object(bg, "_execution_literals", wraps=bg._execution_literals) as build:
            self.assertEqual(build(names), r"p\.(?:z(?:\.(?:b|a)|)|x|)")
        originals = set(map(id, names))
        for call in build.call_args_list[1:]:
            self.assertTrue(all(id(name) in originals for name in call.args[0]))

    def test_nested_fallback_and_offsets(self):
        files = [f"unzip x.zip -d {name}\n".encode()
                 for name in ("lib", "lib/sub", "lib/sub/bin")]
        files.append("π\nsh lib/sub/bin/x\nsh lib/sub/bin/.bad\n".encode())
        report, scans, _ = observe(CASES[1][0], files)
        self.assertEqual([(regs[1], name) for regs, name in scans[-1]],
                         [((5, 16), "lib/sub/bin"), ((22, 29), "lib/sub")])
        self.assertEqual([row["pairs"] for row in report["correlations"]], [1, 1])

    def test_malformed_and_near_misses_at_file_limit(self):
        names = nested(5500)
        text = "".join("curl -o " + name + "\n" for name in names)
        text += f"sh {names[-1]}.old\nsh {names[-2]}/\nsh \n"
        raw = text.encode().ljust(bg.MAX_FILE_BYTES, b"#")
        self.assertEqual(bg.inspect_source(raw)["findings"], [])
        with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
            bg.inspect_source(raw + b"x")

    def test_depth_stop_union_and_suppression(self):
        names = nested(bg.MAX_CORRELATION_NAMES)
        for correlate, fmt, tail in CASES:
            source = "".join(map(fmt.format, names)).encode()
            runs = (fmt.format(names[-2]) + f"sh {names[-2]}{tail}\n"
                    + f"sh {names[-1]}{tail}\n").encode()
            report = correlate([source, runs])
            self.assertEqual([row["pairs"] for row in report["correlations"]], [1])
            self.assertFalse(report["correlations_capped"])
            with self.assertRaisesRegex(bg.BoundaryError, "^invalid_correlation$"):
                correlate([source, runs, fmt.format("extra").encode()])
