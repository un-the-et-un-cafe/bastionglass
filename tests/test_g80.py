# SPDX-License-Identifier: Apache-2.0
"""G80 observations of CPython's shared regex caches, isolated from other tests."""
import gc
import re
import sys
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g77 import CASES
from test_g79 import REMOTE, batch


def patterns():
    return {p.pattern: p for cache in (re._cache, re._cache2)
            for p in cache.values() if "(?P<" in p.pattern}


@unittest.skipUnless(sys.implementation.name == "cpython" and
                     sys.version_info[:2] == (3, 12), "CPython 3.12 cache study")
class Retention(unittest.TestCase):
    def setUp(self):
        for name in ("_cache", "_cache2"):
            self.enterContext(patch.object(re, name, {}))

    def test_same_file_and_union_reuse(self):
        for correlate, fmt, tail in (*CASES, (CASES[0][0], REMOTE, "")):
            name = "private80" + str(len(patterns())) + ".sh"
            source = fmt.format(name).rstrip() + ("?omit80" if fmt == REMOTE else "")
            run = "sh " + name + tail
            before = patterns()
            raw = (source + "\n").encode()
            report = bg.inspect_source(raw + run.encode())
            self.assertEqual(len(report["findings"]), 1)
            gc.collect()
            new = patterns().keys() - before.keys()
            self.assertEqual(len(new), 1)
            key = new.pop()
            self.assertIn(re.escape(name), key)
            self.assertNotIn("omit80", key)
            self.assertNotIn("example", key)
            compiled = patterns()[key]
            result = correlate([raw, run.encode()])
            self.assertEqual(result["correlations"][0]["pairs"], 1)
            self.assertNotIn(name, repr((report, result)))
            self.assertIs(patterns()[key], compiled)
            self.assertEqual(len(patterns()), len(before) + 1)

    def test_empty_and_invalid(self):
        for correlate, fmt, _ in CASES:
            self.assertEqual(correlate([b"sh private80"])["correlations"], [])
            with self.assertRaisesRegex(bg.BoundaryError, "^unsupported_encoding$"):
                correlate([fmt.format("private80").encode(), b"\xff"])
            self.assertFalse(patterns())

    def test_cap_repeat_and_rejection(self):
        for correlate, fmt, tail in CASES:
            for j in range(2):
                raw = "".join(fmt.format(f"q{j:03x}{i:03x}") for i in range(4096)).encode()
                before = patterns()
                correlate([raw])
                key, = patterns().keys() - before.keys()
                self.assertEqual(len(key), 9791 if tail else 9761)
                compiled = patterns()[key]
                correlate([raw])
                with self.assertRaisesRegex(bg.BoundaryError, "^invalid_correlation$"):
                    correlate([raw, batch(fmt, 8192, 1)])
                self.assertIs(patterns()[key], compiled)
                self.assertEqual(len(patterns()), len(before) + 1)

    def test_shared_eviction(self):
        correlate, fmt, _ = CASES[0]
        for i in range(513):
            correlate([fmt.format(f"private80{i:03d}").encode()])
            if i == 0:
                first, = patterns()
            if i in (255, 256, 511, 512):
                self.assertEqual(len(re._cache2), 256)
                self.assertEqual(len(patterns()), min(i + 1, 512))
                self.assertEqual(first in patterns(), i < 512)
