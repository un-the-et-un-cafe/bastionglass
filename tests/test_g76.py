# SPDX-License-Identifier: Apache-2.0
"""G76 execution alternations and differential checks."""
from pathlib import Path
import re
import unittest
from unittest.mock import patch

import bastionglass as bg

ROOT = Path(__file__).resolve().parents[1]
CASES = ((bg._SplitDownloadAndExecute(), "curl -o {}", ""),
         (bg._SplitDownloadAndExecuteRemoteName(), "wget https://x/{}", ""),
         (bg._ArchiveExtractAndExecute(), "unzip {}.zip", "/x"))


def flat(targets):
    return "|".join(map(re.escape, targets))


def workload(fmt, tail, n):
    commands = "".join(fmt.format("shared" + f"{i:04d}"[::-1]) + "\n" for i in range(n))
    return commands + ("sh shared0000z" + tail + "\n") * n


def branch_budget(pattern):
    """Walk the digit-only study expression. Sum widths on its widest path."""
    prefix, group, rest = pattern.partition("(?:")
    if not group:
        assert prefix.isdigit()
        return 0
    assert rest.endswith(")")
    depth = start = 0
    branches = []
    for i, char in enumerate(rest):
        if depth == 0 and char in "|)":
            branches.append(rest[start:i])
            start = i + 1
        depth += (char == "(") - (char == ")")
    assert len({b[0] for b in branches}) == len(branches)
    return len(branches) + max(map(branch_budget, branches))


class ExecutionCosts(unittest.TestCase):
    def compare(self, matcher, text):
        def snapshot():
            return [m.regs for m in matcher.finditer(text)], bg.inspect_source(text.encode())["findings"]
        with patch.object(bg, "_execution_literals", flat):
            old = snapshot()
        self.assertEqual(snapshot(), old)
        return old[0]

    def test_many_targets_and_resume(self):
        for matcher, fmt, tail in CASES:
            text = "π\n" + workload(fmt, tail, 1024)
            text += "sh shared0000" + tail + "\n" + fmt.format("shared1000") + "\n"
            text += "source ./shared1000" + tail + "\n"
            self.assertEqual(len(self.compare(matcher, text)), 2)

    def test_failed_launches(self):
        for matcher, fmt, tail in CASES:
            for n, size in zip((512, 1024, 2048, 4096), (2297, 3905, 9857, 13953)):
                text = workload(fmt, tail, n)
                for builder, length in ((flat, 11*n+201), (bg._execution_literals, size)):
                    with patch.object(bg, "_execution_literals", builder), patch.object(
                            re, "compile", wraps=re.compile) as compile_re:
                        self.assertEqual(list(matcher.finditer(text)), [])
                        self.assertEqual(compile_re.call_count, 1)
                        self.assertEqual(len(compile_re.call_args.args[0]), length + (30 if tail else 0))

    def test_cap(self):
        for matcher, fmt, tail in CASES:
            n = bg.MAX_FILE_BYTES // len(workload(fmt, tail, 1))
            text = workload(fmt, tail, n).ljust(bg.MAX_FILE_BYTES)
            self.assertEqual(len(text.encode()), bg.MAX_FILE_BYTES)
            with patch.object(re, "compile", wraps=re.compile) as compiled:
                self.assertEqual(list(matcher.finditer(text)), [])
                compiled.assert_called_once()
                pattern = compiled.call_args.args[0]
            literals = pattern.split("(?P<" + ("root" if tail else "name") + ">shared")[1]
            literals = literals.split(")/" if tail else ")(?=")[0]
            self.assertLessEqual(n * branch_budget(literals), 40*n)

    def test_literal_and_degenerate(self):
        for matcher, fmt, tail in CASES:
            base = fmt.format("a.b-c") + "\n" + fmt.format("a.b") + "\n"
            self.assertFalse(self.compare(matcher, base + "sh axb-c" + tail))
            self.assertTrue(self.compare(matcher, base + "sh a.b-c" + tail))
            for bad in ("", ".", "[x]", "*", "(a)"):
                self.assertFalse(self.compare(matcher, fmt.format(bad) + "\nsh x" + tail))
        for suffix in ("x", ".hidden", ""):
            text = "unzip a.zip -d lib\nunzip b.zip -d lib/sub\nsh lib/sub/" + suffix
            regs = self.compare(CASES[-1][0], text)
            self.assertEqual(regs[0][0][0], 18 if suffix == "x" else 0)
        targets = ["a" * i for i in range(700, 0, -1)]
        self.assertEqual(re.fullmatch(bg._execution_literals(targets), "a"*699).end(), 699)

    def test_frozen_and_benign(self):
        files = sorted((ROOT / "fixtures/benign").glob("b*"))
        self.assertEqual(len(files), 64)
        raw = [p.read_bytes() for p in files]

        def snapshot():
            return ([bg.evaluate_corpus(str(ROOT / "corpus" / f"v{i}"))["mismatches"]
                     for i in range(1, 21)], [bg.inspect_source(b)["findings"] for b in raw],
                    bg.correlate_cross_file_download_execute(raw)["correlations"],
                    bg.correlate_cross_file_archive_extract_execute(raw)["correlations"])

        with patch.object(bg, "_execution_literals", flat):
            original = snapshot()
        self.assertEqual(snapshot(), original)
        self.assertEqual([(p.name[:3], f["rule_id"], f["matches"])
                          for p, findings in zip(files, original[1]) for f in findings],
                         [("b04", "code.split_download_and_execute_candidate", 1)])
        self.assertEqual(original[2:], ([], []))
