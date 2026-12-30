# SPDX-License-Identifier: Apache-2.0
"""Compare the G74 index with the previous ordered suffix search."""
import itertools
import unittest
from unittest.mock import patch

import bastionglass as bg

Matcher = bg._SplitDownloadAndExecuteRemoteName
A = "wget https://x/a\n"
B = "wget https://x/b\n"


def previous(downloads, executions):
    events = [(m.start(), m.end(), m.group("name")) for m in executions]
    resume = cursor = 0
    for download, name in downloads:
        if download.start() < resume:
            continue
        while cursor < len(events) and events[cursor][0] < download.end():
            cursor += 1
        for _, end, target in events[cursor:]:
            if target == name:
                yield download
                resume = end
                break


class RemoteMerge(unittest.TestCase):
    def compare(self, text):
        def snapshot():
            return ([m.span() for m in Matcher().finditer(text)],
                    bg.inspect_source(text.encode())["findings"])
        with patch.object(Matcher, "_merge", staticmethod(previous)):
            expected = snapshot()
        self.assertEqual(snapshot(), expected, text)
        return expected[0]

    def test_order_and_non_overlap(self):
        for lines in itertools.product((A, B, "sh a\n", "./b\n"), repeat=4):
            self.compare("".join(lines))
        text = "π\n" + A + B + "sh b\nsh a\n" + B + "source b\n"
        self.assertEqual(self.compare(text), [(2, 18), (46, 62)])

    def test_stale_and_wrong_names(self):
        self.assertEqual(self.compare("sh a\n" + A + "sh b\n"), [])
        self.assertEqual(self.compare(B + "sh b\n" + B + "sh b\n"), [(0, 16), (22, 38)])

    def test_malformed_names(self):
        for url in ("https://x", "ftp://x/", "https://x/a%20", "C://x/a"):
            self.assertEqual(self.compare(f"curl -O {url}\nsh a\n"), [])

    def test_near_cap(self):
        for n in (512, 1024, 2048, 11914):
            fetch = A * n + B
            launch = "sh b\n" * n
            text = fetch + launch
            self.assertLessEqual(len(text), bg.MAX_FILE_BYTES)
            self.assertEqual([m.span() for m in Matcher().finditer(text)],
                             [(17 * n, 17 * n + 16)])
            pairs = bg.correlate_cross_file_download_execute(
                [fetch.encode(), launch.encode()])["correlations"]
            self.assertEqual([p["pairs"] for p in pairs], [1])
        self.assertLess(bg.MAX_FILE_BYTES - len(text), 22)

    def test_index_work(self):
        # Count key operations including failed lookups, independently of CPU speed.
        class Key(str):
            calls = 0

            def __hash__(self):
                Key.calls += 1
                return super().__hash__()

            def __eq__(self, other):
                Key.calls += 1
                return super().__eq__(other)

        class Event:
            def group(self, name):
                return Key("b")

            def span(self):
                return (4, 5)

            def start(self):
                return 0

            def end(self):
                return 1

        for n in (512, 1024, 2048, 11914):
            Key.calls = 0
            downloads = [(Event(), Key("a")) for _ in range(n)] + [(Event(), Key("b"))]
            self.assertEqual(list(Matcher._merge(downloads, [Event()] * n)), [downloads[-1][0]])
            self.assertGreaterEqual(Key.calls, n)
            self.assertLessEqual(Key.calls, 5 * n + 2)
