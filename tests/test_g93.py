# SPDX-License-Identifier: Apache-2.0
"""G93 bounded extraction command spans."""
import unittest
from unittest.mock import patch

import bastionglass as bg
from test_g81 import scan


class ExtractionSpans(unittest.TestCase):
    def test_original_offsets_and_resume(self):
        text = "雪; sudo /bin/tar xf Kit.tar && sh Kit/run; unzip Box.zip; sh Box/run"
        matcher = dict(bg.RULES)["code.archive_extract_and_execute_candidate"]
        matches = list(matcher.finditer(text))
        self.assertEqual([m.span("cmd") for m in matches],
                         [(text.index("tar"), text.index("&&")),
                          (text.index("unzip"), text.index("; sh Box"))])
        self.assertTrue(all(m.string is text for m in matches))

    def test_separators_exclude_later_options(self):
        for sep in ("\r", "\n", ";", "&", "|", "&&", "||"):
            text = "echo ok" + sep + "/bin/unzip Kit.zip" + sep + " -l"
            match = bg._ARCHIVE_COMMAND_RE.search(text)
            self.assertEqual(bg._extraction_roots(text, *match.span("cmd")), {"Kit"}, sep)

    def test_missing_operands_cannot_borrow_next_command(self):
        for command in ("tar xf", "unzip --", "tar -xf ''", "unzip -d out"):
            text = "echo ok; " + command + "| Kit.zip\nsh Kit/run\n"
            self.assertEqual(bg.inspect_source(text.encode())["findings"], [], command)

    def test_embedded_local_and_split_reports(self):
        source = b"echo ok; /bin/unzip Kit.zip|cat\n"
        run = b"sh Kit/run\n"
        report = scan([source, source + run, b"echo ok; unzip -l Kit.zip", run])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(report["cross_file_archive_correlations"]["correlations"],
                         [dict(extraction_file_index=i, execution_file_index=3, pairs=1,
                               classification="candidate_requires_review")
                          for i in (0, 1)])

    def test_both_passes_bound_words_at_limits(self):
        original = bg._extraction_words
        seen = []

        def tracked(text, start, end):
            seen.append((len(text), start, end))
            return original(text, start, end)

        raw = b"x;unzip -l ".ljust(bg.MAX_FILE_BYTES - 1, b"a") + b"|"
        files = [raw] * 16
        self.assertEqual(sum(map(len, files)), bg.MAX_TOTAL_BYTES)
        with patch.object(bg, "_extraction_words", tracked):
            self.assertTrue(scan(files)["complete"])
            with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
                bg.inspect_source(raw + b"a")
        self.assertEqual(seen, [(len(raw), 2, len(raw) - 1)] * 32)
