import json
import re
import tempfile
import unittest
from pathlib import Path

import bastionglass as bg


# These scripts are scanner input only. The tests never execute them.
PAIR_CASES = (
    ("code", "{source}\n", "sh {target}\n", True),
    ("full-line sh", "{source}\n", "# sh {target}\n", True),
    ("full-line bash", "{source}\n", "# bash {target}\n", True),
    ("full-line direct mention", "{source}\n", "# then run ./{target}\n", False),
    ("direct code", "{source}\n", "./{target}\n", True),
    ("trailing comment", "{source}\n", "echo ready # sh {target}\n", True),
    ("comment in source file", "# {source}\n", "sh {target}\n", (True, False)),
    ("comments in both files", "# {source}\n", "# sh {target}\n", (True, False)),
    ("execution comment in source file", "{source}\n# sh {target}\n", "echo ready\n", False),
    ("name only", "{source}\n", "# run {target} later\n", False),
    ("quoted prose", "{source}\n", "echo '# sh {target} later'\n", True),
    ("quoted hash then code", "{source}\n", "echo '#'; sh {target}\n", True),
    ("URL fragment then code", "{source}\n", "echo https://example.invalid/#doc; sh {target}\n", True),
    ("heredoc data", "{source}\n", "cat <<'EOF'\n# sh {target}\nEOF\n", True),
    ("heredoc data then code", "{source}\n", "cat <<'EOF'\n# notes\nEOF\nsh {target}\n", True),
    ("no-op", "{source}\n", ": sh {target}\n", True),
    ("echo", "{source}\n", "echo sh {target}\n", True),
    ("commented source spelling", "{source}\n", "# source {target}\n", False),
    ("source code", "{source}\n", "source {target}\n", True),
)

PAIR_KINDS = (
    ("curl https://example.invalid/tool -o setup.sh", "setup.sh",
     bg.correlate_cross_file_download_execute, "cross_file_correlations",
     "download_file_index", "code.split_download_and_execute_candidate"),
    ("tar -xzf tool.tar.gz", "tool/setup.sh",
     bg.correlate_cross_file_archive_extract_execute,
     "cross_file_archive_correlations", "extraction_file_index",
     "code.archive_extract_and_execute_candidate"),
)


def strip_full_line_hash(raw):
    return re.sub(rb"(?m)^[ \t]*#[^\r\n]*", b"", raw)


def strip_hash_suffix(raw):
    return re.sub(rb"#[^\r\n]*", b"", raw)


def expected_pair(index_key, source_index, fires):
    if not fires:
        return []
    return [{index_key: source_index, "execution_file_index": 1 - source_index,
             "pairs": 1, "classification": "candidate_requires_review"}]


class G65CommentAwareness(unittest.TestCase):
    def setUp(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory(prefix="bastionglass-g65-"))
        self.workspace = Path(workspace)
        self.project = self.workspace / "project"
        self.project.mkdir()

    def check_paths(self, raws, correlate, scan_key, expected_pairs, expected_rules):
        names = []
        for index, raw in enumerate(raws):
            name = f"study-{index}.sh"
            (self.project / name).write_bytes(raw)
            names.append(name)

        self.assertEqual(correlate(raws)["correlations"], expected_pairs)
        findings = [bg.inspect_source(raw)["findings"] for raw in raws]
        self.assertEqual([[item["rule_id"] for item in result] for result in findings],
                         expected_rules)
        report = bg.scan(str(self.workspace), "project", names)
        self.assertTrue(report["complete"])
        self.assertEqual([item["findings"] for item in report["files"]], findings)
        for key in ("cross_file_correlations", "cross_file_archive_correlations"):
            self.assertEqual(report[key]["status"], "correlated")
            self.assertEqual(report[key]["correlations"], expected_pairs if key == scan_key else [])

    def test_g65_comment_pairs_in_both_manifest_orders(self):
        for kind, (source, target, correlate, scan_key, index_key, rule) in enumerate(PAIR_KINDS):
            for label, first, second, fires in PAIR_CASES:
                raws = [line.format(source=source, target=target).encode()
                        for line in (first, second)]
                if isinstance(fires, tuple):
                    fires = fires[kind]
                rules = [[rule], []] if label == "execution comment in source file" else [[], []]
                for source_index in (0, 1):
                    with self.subTest(kind=scan_key, case=label, source_index=source_index):
                        step = 1 if source_index == 0 else -1
                        self.check_paths(raws[::step], correlate, scan_key,
                                         expected_pair(index_key, source_index, fires),
                                         rules[::step])

    def test_g65_single_file_comment_pairs(self):
        for kind, (source, target, correlate, scan_key, _, rule) in enumerate(PAIR_KINDS):
            for label, raw in (
                ("code", f"{source}\nsh {target}\n"),
                ("both commented", f"# {source}\n# sh {target}\n"),
                ("commented execution", f"{source}\n# sh {target}\n"),
            ):
                with self.subTest(kind=scan_key, case=label):
                    rules = [] if label == "both commented" and kind == 1 else [rule]
                    self.check_paths([raw.encode()], correlate, scan_key, [], [rules])

    def test_g65_hash_stripping_controls(self):
        cases = (
            ("code", True, True),
            ("full-line sh", False, False),
            ("quoted prose", True, False),
            ("quoted hash then code", True, False),
            ("URL fragment then code", True, False),
            ("heredoc data", False, False),
            ("heredoc data then code", True, True),
            ("trailing comment", True, False),
            ("no-op", True, True),
            ("echo", True, True),
        )
        inputs = {label: (first, second) for label, first, second, _ in PAIR_CASES}
        for source, target, correlate, scan_key, index_key, _ in PAIR_KINDS:
            for label, survives_full_line, survives_suffix in cases:
                for transform, survives in ((strip_full_line_hash, survives_full_line),
                                            (strip_hash_suffix, survives_suffix)):
                    raws = [transform(line.format(source=source, target=target).encode())
                            for line in inputs[label]]
                    for source_index in (0, 1):
                        with self.subTest(kind=scan_key, case=label, transform=transform.__name__,
                                          source_index=source_index):
                            step = 1 if source_index == 0 else -1
                            self.check_paths(raws[::step], correlate, scan_key,
                                             expected_pair(index_key, source_index, survives),
                                             [[], []])

    def test_g65_original_corpus_pairs(self):
        for version, kind in zip((12, 14), PAIR_KINDS):
            _, _, correlate, scan_key, _, _ = kind
            corpus = Path(bg.__file__).parent / "corpus" / f"v{version}"
            entries = json.loads((corpus / "manifest.json").read_text())["entries"][-15:]
            self.assertEqual(len(entries), 15)
            for entry in entries:
                raws = [(corpus / "fixtures" / name).read_bytes() for name in entry["files"]]
                prefix = entry["id"].split("-", 1)[0]
                fires = entry["expected_outcome"] == "correlation" or prefix == "n64"
                for ordered in (raws, raws[::-1]):
                    with self.subTest(entry=entry["id"], reversed=ordered is not raws):
                        pairs = correlate(ordered)["correlations"]
                        self.assertEqual(bool(pairs), fires)
                        rules = [[item["rule_id"] for item in bg.inspect_source(raw)["findings"]]
                                 for raw in ordered]
                        self.check_paths(ordered, correlate, scan_key, pairs, rules)

    def test_g65_documented_fragment_detection_lost_by_blanket_stripping(self):
        root = Path(bg.__file__).parent / "corpus" / "v20" / "fixtures"
        raw = (root / "p29-curl-url-fragment-sk.sh").read_bytes()
        _, _, correlate, scan_key, _, _ = PAIR_KINDS[0]
        self.check_paths([raw], correlate, scan_key, [],
                         [["code.credential_in_header_or_url_candidate"]])
        self.check_paths([strip_hash_suffix(raw)], correlate, scan_key, [], [[]])
