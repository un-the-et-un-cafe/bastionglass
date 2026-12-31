# SPDX-License-Identifier: Apache-2.0
"""G90 inline extraction values and deferred copies."""
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g81 import scan


class InlineValues(unittest.TestCase):
    def test_empty_values_and_stop(self):
        for command in ("tar -x --file= A.tar", "tar --file= -xf B.tar",
                        "unzip A.zip --file= -- B.zip"):
            self.assertEqual(bg._extraction_roots(command), set(), command)
        for command in ("unzip A.zip -d out --directory=", "tar -x --file=A.tar -- -C out",
                        "unzip --file= --directory=A", "tar --file= -xf -C A"):
            self.assertEqual(bg._extraction_roots(command), {"A"}, command)

    def test_replacement_and_consumption(self):
        for command in ("tar xf B.tar '--file=A.tar'", "tar -x --file=B.tar --file A.tar",
                        "unzip --directory=B -qd A", "unzip -d B --directory=./A/",
                        "unzip --file=A.zip -qi --directory=B", "unzip --file=A.zip -x -l",
                        "tar -x --file=A.tar -f", "unzip --directory=A -d"):
            self.assertEqual(bg._extraction_roots(command), {"A"}, command)

    def test_invalid_and_literal_arguments(self):
        for command in ("unzip --file=A.zip --directory=../x", "tar -t --directory=A",
                        "unzip --file=A.zip -p", "unzip --directory=A -Z",
                        "tar -x --file=A.tar -f --file=B.tar",
                        "unzip --directory=A -d --directory=B", "unzip --file==A.zip"):
            self.assertEqual(bg._extraction_roots(command), set(), command)

    def test_local_and_split(self):
        run = b"sh Kit/run\n"
        report = scan([b"tar -x --file=A.tar --file=Kit.tar\n" + run,
                       b"unzip --file=B.zip --directory=Kit\n",
                       b"unzip --directory=Kit -l\n", run])
        self.assertEqual(report["candidate_findings"], 1)
        rows = report["cross_file_archive_correlations"]["correlations"]
        self.assertEqual([(r["extraction_file_index"], r["execution_file_index"])
                          for r in rows], [(0, 3), (1, 3)])

    def test_discarded_slices_at_limits(self):
        seen = []

        class Token(str):
            def strip(self, chars):
                return self

            def __getitem__(self, key):
                if isinstance(key, slice):
                    raise AssertionError("discarded inline value copied")
                return super().__getitem__(key)

        original = bg._extraction_words

        def tracked(command, *bounds):
            words = original(command, *bounds)
            yield next(words)
            inline = next(words)
            yield Token(inline)
            option = next(words)
            seen.append((inline.index("="), option))
            yield option
            yield from words

        files = []
        for prefix, replacement in ((b"unzip --file=", b" -f Kit.zip"),
                                    (b"unzip --directory=", b" -d Kit")):
            for tail in (replacement, b" -l"):
                files.append(prefix + b"a" * (bg.MAX_FILE_BYTES - len(prefix + tail)) + tail)
        files *= 4
        self.assertEqual(sum(map(len, files)), bg.MAX_TOTAL_BYTES)
        with patch.object(bg, "_extraction_words", tracked):
            self.assertTrue(scan(files)["complete"])
            with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
                bg.inspect_source(files[0] + b"a")
        self.assertCountEqual(seen, [(6, "-f"), (6, "-l"), (11, "-d"), (11, "-l")] * 8)
