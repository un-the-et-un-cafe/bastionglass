# SPDX-License-Identifier: Apache-2.0
"""G75 ordered merge regression and operation budgets."""
import itertools
from pathlib import Path
import unittest
from unittest.mock import patch

import bastionglass as bg

ROOT = Path(__file__).resolve().parents[1]
DOWNLOAD = bg._SplitDownloadAndExecute()
ARCHIVE = bg._ArchiveExtractAndExecute()
CASES = ((DOWNLOAD, "curl -o a https://x/a\n", "sh b\n", 9708),
         (ARCHIVE, "unzip a.zip\n", "sh b/x\n", 13796))


def previous(commands, executions, target_group, command_group):
    events = [(m.start(), m.end(), m.group(target_group)) for m in executions]
    resume = cursor = 0
    for command, targets in commands:
        if command.start(command_group) < resume:
            continue
        while cursor < len(events) and events[cursor][0] < command.end(command_group):
            cursor += 1
        for _, end, target in events[cursor:]:
            if target in targets:
                yield command
                resume = end
                break


class MergeTests(unittest.TestCase):
    def compare(self, matcher, text):
        def snapshot():
            return ([m.regs for m in matcher.finditer(text)],
                    bg.inspect_source(text.encode())["findings"])
        with patch.object(bg, "_merge_later_executions", previous):
            expected = snapshot()
        self.assertEqual(snapshot(), expected, text)
        return [regs[0] for regs in expected[0]]

    def test_order_offsets_and_resume(self):
        for matcher, a, launch, _ in CASES:
            b, run_a = a.replace("a", "b"), launch.replace("b", "a")
            for lines in itertools.product((a, b, run_a, launch), repeat=4):
                self.compare(matcher, "".join(lines))
            text = "π\n" + a + b + launch + run_a + a + run_a
            expected = [(2, 11), (56, 65)] if matcher is DOWNLOAD else [(1, 13), (39, 51)]
            self.assertEqual(self.compare(matcher, text), expected)
            self.assertEqual(self.compare(matcher, run_a + a + launch), [])
            self.assertEqual(len(self.compare(matcher, a * 128 + b + launch * 128)), 1)

    def test_root_selection_and_exact_names(self):
        text = "unzip a.zip -d lib\nunzip b.zip -d lib/sub\nsh lib/sub/x\n"
        self.assertEqual(self.compare(ARCHIVE, text), [(18, 41)])
        self.assertEqual(next(ARCHIVE.finditer(text)).span("cmd"), (19, 41))
        for cmd in ("tar -xf a.tar -C out", "unzip a.zip -d out"):
            self.assertFalse(self.compare(ARCHIVE, cmd + "\nsh a/x\n"))
            self.assertTrue(self.compare(ARCHIVE, cmd + "\nsource out/x\n"))
        self.assertTrue(self.compare(ARCHIVE, "unzip a.zip -d .\n. a/x\n"))
        self.assertFalse(self.compare(DOWNLOAD, "wget -O a url\nsh a.old\n"))

    def test_malformed(self):
        for text in ("curl -o", "wget -O ?\nsh a\n", "unzip\nsh a/x\n",
                     "tar -xf", "unzip a.zip -d ../bad\nsh a/x\n"):
            for matcher, *_ in CASES:
                self.assertFalse(self.compare(matcher, text))

    def test_near_cap(self):
        for matcher, a, launch, limit in CASES:
            for n in (512, 1024, 2048, limit):
                text = a * n + a.replace("a", "b") + launch * n
                self.assertLessEqual(len(text), bg.MAX_FILE_BYTES)
                span = (22*n, 22*n+9) if matcher is DOWNLOAD else (12*n-1, 12*n+11)
                self.assertEqual([m.span() for m in matcher.finditer(text)], [span])
            self.assertLess(bg.MAX_FILE_BYTES - len(text), len(a + launch))
            findings = bg.inspect_source(((a + launch.replace("b", "a")) * 1001).encode())["findings"]
            self.assertEqual([(f["matches"], f["matches_capped"]) for f in findings], [(1000, True)])

    def test_index_work(self):
        class Key(str):
            calls = 0

            def __hash__(self):
                Key.calls += 1
                return super().__hash__()

            def __eq__(self, other):
                Key.calls += 1
                return super().__eq__(other)

        class Event:
            def group(self, group):
                return Key("b")

            def span(self):
                return (4, 5)

            def start(self, group):
                return 0

            def end(self, group):
                return 1

        for target, group, n in (("name", 0, 9708), ("root", "cmd", 13796)):
            commands = [(Event(), (Key("a"),)) for _ in range(n)] + [(Event(), (Key("b"),))]
            Key.calls = 0
            result = list(bg._merge_later_executions(commands, [Event()] * n, target, group))
            self.assertEqual(result, [commands[-1][0]])
            self.assertGreaterEqual(Key.calls, n)
            self.assertLessEqual(Key.calls, 5*n + 2)

    def test_frozen_and_benign(self):
        files = sorted((ROOT / "fixtures/benign").glob("b*"))
        self.assertEqual(len(files), 64)
        raw = [p.read_bytes() for p in files]

        def snapshot():
            return ([bg.evaluate_corpus(str(ROOT / "corpus" / f"v{i}"))["mismatches"]
                     for i in range(1, 21)], [bg.inspect_source(b)["findings"] for b in raw],
                    bg.correlate_cross_file_download_execute(raw)["correlations"],
                    bg.correlate_cross_file_archive_extract_execute(raw)["correlations"])

        with patch.object(bg, "_merge_later_executions", previous):
            original = snapshot()
        self.assertEqual(snapshot(), original)
        self.assertEqual([(p.name[:3], f["rule_id"], f["matches"])
                          for p, findings in zip(files, original[1]) for f in findings],
                         [("b04", "code.split_download_and_execute_candidate", 1)])
        self.assertEqual(original[2:], ([], []))
