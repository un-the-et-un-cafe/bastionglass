# SPDX-License-Identifier: Apache-2.0
"""G99 cold execution pattern compilation and warm reuse."""
import gc
import re
import tracemalloc
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g98 import targets


def sample(union, shared):
    names = list(targets(bg.MAX_CORRELATION_NAMES if union else 4200, shared))
    source = "".join(f"curl -o {name}\n" for name in names).encode()
    run = f"\nsh {names[-1]}\n".encode()
    if union:
        return [source.ljust(bg.MAX_FILE_BYTES, b"#"), run]
    return [source.ljust(bg.MAX_FILE_BYTES - len(run), b"#") + run]


def scan(files):
    if len(files) == 1:
        return bg.inspect_source(files[0])["findings"]
    return bg.correlate_cross_file_download_execute(files)["correlations"]


def measure(union, shared):
    """Standalone study only. Run in a fresh interpreter with tracing off."""
    files = sample(union, shared)
    build, compile_pattern = bg._execution_literals, re.compile
    readings = []

    def start(names):
        # Restore the original for recursive calls.
        bg._execution_literals = build
        gc.collect()
        tracemalloc.start()
        return build(names)

    def finish(pattern, flags=0):
        if "(?P<name>" not in pattern:
            return compile_pattern(pattern, flags)
        builder = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        gc.collect()
        tracemalloc.start()
        compiled = compile_pattern(pattern, flags)
        peak = tracemalloc.get_traced_memory()[1]
        gc.collect()
        retained = tracemalloc.get_traced_memory()[0]
        tracemalloc.stop()
        assert compile_pattern(pattern, flags) is compiled
        readings.append((len(pattern), *builder, peak, retained, peak - retained))
        return compiled

    re.purge()
    try:
        with patch.object(bg, "_execution_literals", start), patch.object(re, "compile", finish):
            rows = scan(files)
    finally:
        tracemalloc.stop()
    assert len(readings) == len(rows) == 1
    assert rows[0]["pairs" if union else "matches"] == 1
    return readings[0]


class ColdPatterns(unittest.TestCase):
    def test_shared_file_limit(self):
        files = sample(False, True)
        self.assertEqual(len(files[0]), bg.MAX_FILE_BYTES)
        self.assertEqual(scan(files), [dict(rule_id="code.split_download_and_execute_candidate",
                                            matches=1, matches_capped=False,
                                            classification="candidate_requires_review")])
        with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
            scan([files[0] + b"x"])

    def test_divergent_union_limit(self):
        files = sample(True, False)
        self.assertEqual(scan(files), [dict(download_file_index=0, execution_file_index=1,
                                            pairs=1, classification="candidate_requires_review")])
        with self.assertRaisesRegex(bg.BoundaryError, "^invalid_correlation$"):
            scan(files + [b"curl -o extra\n"])

    def test_literal_near_misses(self):
        self.assertEqual(scan([b"curl -o a.b\ncurl -o a.c\n", b"sh axb\nsh a.c.old\n"]), [])

    def test_incomplete_execution(self):
        self.assertEqual(scan([b"curl -o foo\ncurl -o food\nsh ./\nsh foo/\nsh "]), [])

    def test_file_union_reuse_and_local_suppression(self):
        compile_pattern = re.compile
        seen = []

        def record(pattern, flags=0):
            compiled = compile_pattern(pattern, flags)
            if "(?P<name>" in pattern:
                seen.append(compiled)
            return compiled

        source = b"curl -o item99.sh\ncurl -o item99\n"
        run = b"sh item99.sh\n"
        with patch.object(re, "compile", record):
            self.assertEqual(scan([source + run])[0]["matches"], 1)
            self.assertEqual(scan([source, source + run]), [])
        self.assertEqual(len(seen), 2)
        self.assertIs(seen[0], seen[1])
