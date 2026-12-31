import re
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import bastionglass as bg

# Inert scanner inputs. No archive or shell command is executed.
STEM = "tool-1.2.3"
TARGET = f"{STEM}/install.sh"
RULE = "code.archive_extract_and_execute_candidate"
KEY = "cross_file_archive_correlations"
EXTRACTIONS = ("tar -xzf tool-1.2.3.tar.gz", "unzip tool-1.2.3.zip")
PATHS = (
    ("bare stem", f"sh {TARGET}", f"sh other-1.0/install.sh"),
    ("dot slash stem", f"sh ./{TARGET}", "sh ./other-1.0/install.sh"),
    ("absolute stem", f"sh /{TARGET}", "sh /other-1.0/install.sh"),
    ("one absolute prefix", f"sh /opt/{TARGET}", "sh /opt/other-1.0/install.sh"),
    ("several absolute prefixes", f"sh /opt/vendor/{TARGET}", "sh /opt/vendor/other-1.0/install.sh"),
    ("one relative prefix", f"sh ./build/{TARGET}", "sh ./build/other-1.0/install.sh"),
    ("bare relative prefix", f"sh build/{TARGET}", "sh build/other-1.0/install.sh"),
    ("several relative prefixes", f"sh ./build/vendor/{TARGET}", "sh ./build/vendor/other-1.0/install.sh"),
    ("repeated stem", f"sh {STEM}/{TARGET}", f"sh {STEM}-old/{STEM}-old/install.sh"),
    ("direct execution", f"./build/{TARGET}", "./build/other-1.0/install.sh"),
    ("source execution", f"source ./build/{TARGET}", "source ./build/other-1.0/install.sh"),
    ("unrelated same stem", f"sh /opt/vendor/{TARGET}", f"sh /srv/cache/{TARGET}"),
    ("stem substring", f"sh ./build/{TARGET}", f"sh ./build/{STEM}-old/install.sh"),
)
WRAPPERS = (
    ("direct", "{}", True),
    ("xargs", "xargs {}", False),
    ("xargs replacement", "xargs -I{{}} {} {{}}", False),
    ("time", "time {}", False),
    ("sudo xargs", "sudo xargs {}", False),
    ("sh -c", 'sh -c "{}"', False),
    ("bash -c", "bash -c '{}'", False),
    ("substitution", "echo $({})", False),
    ("backticks", "echo `{}`", False),
    ("subshell", "({})", False),
    ("quoted subshell", "sh -c '({})'", False),
    ("env", "env {}", False),
    ("nice", "nice {}", False),
    ("sudo", "sudo {}", True),
    ("echo operand", "echo {}", False),
    ("quoted text", "printf '%s\\n' '{}'", False),
    ("quoted literal separator", "printf '%s\\n' 'example; {} example'", True),
)

# Study-only contrast. Keep the extraction option parser and target boundary.
TOKEN_ANYWHERE = re.compile(r"\b(?P<cmd>(?:tar|unzip)\b[^\r\n;&|]*)")


class PrefixPattern:
    def __getattr__(self, name):
        return getattr(re, name)

    def compile(self, pattern, *args, **kwargs):
        if "(?P<root>" in pattern:
            pattern = pattern.replace("(?P<root>", r"(?:[A-Za-z0-9_.-]+/)*(?P<root>")
        return re.compile(pattern, *args, **kwargs)


CONTROLS = (
    ("printf '%s\\n' tool-1.2.3.tar.gz", f"sh {TARGET}"),
    ("tar -cf tool-1.2.3.tar.gz", f"sh {TARGET}"),
    ("echo tool.tar -xf tool-1.2.3.tar.gz", f"sh {TARGET}"),
    ("tar -xzf other-1.0.tar.gz", f"sh {TARGET}"),
    ("unzip other-1.0.zip", f"sh {TARGET}"),
    (EXTRACTIONS[0], "sh /opt/vendor/install.sh"),
    ("tar -xzf tool-1.2.3.tar.gz -C /opt/vendor", f"sh /opt/vendor/{TARGET}"),
    ("unzip tool-1.2.3.zip -d /opt/vendor", f"sh /opt/vendor/{TARGET}"),
    ("tar -xzf tool-1.2.3.tar.gz -C /opt/vendor", f"sh /opt/other/{TARGET}"),
    ("unzip tool-1.2.3.zip -d /opt/vendor", f"sh /opt/other/{TARGET}"),
)


class G66ArchivePathCoverage(unittest.TestCase):
    def setUp(self):
        workspace = self.enterContext(TemporaryDirectory(prefix="bastionglass-g66-"))
        self.project = Path(workspace) / "project"
        self.project.mkdir()

    def observe(self, extraction, execution):
        project = self.project
        raws = [(line + "\n").encode() for line in (extraction, execution)]
        joined = b"".join(raws)
        findings = bg.inspect_source(joined)["findings"]
        (project / "joined.sh").write_bytes(joined)
        same = bg.scan(str(project.parent), project.name, ["joined.sh"])
        self.assertTrue(same["complete"])
        self.assertEqual(same["files"][0]["findings"], findings)
        self.assertEqual(same[KEY]["correlations"], [])
        names = ["extract.sh", "execute.sh"]
        for name, raw in zip(names, raws):
            (project / name).write_bytes(raw)
        for i in (0, 1):
            ordered = raws if i == 0 else raws[::-1]
            correlation = bg.correlate_cross_file_archive_extract_execute(ordered)
            pairs = correlation["correlations"]
            expected = [{"extraction_file_index": i, "execution_file_index": 1 - i,
                         "pairs": 1, "classification": "candidate_requires_review"}] if pairs else []
            self.assertEqual(pairs, expected)
            report = bg.scan(str(project.parent), project.name, names if i == 0 else names[::-1])
            self.assertTrue(report["complete"])
            self.assertEqual(report[KEY]["correlations"], pairs)
            self.assertEqual(report[KEY]["status"], "correlated")
            self.assertEqual(report["cross_file_correlations"]["correlations"], [])
            self.assertEqual([item["findings"] for item in report["files"]], [[], []])
            if i == 0:
                cross = bool(pairs)
            else:
                self.assertEqual(bool(pairs), cross)
        return tuple(item["rule_id"] for item in findings), cross

    def check_case(self, extraction, execution, fires):
        self.assertEqual(self.observe(extraction, execution), ((RULE,) if fires else (), fires))

    def test_g66_archive_intermediate_paths(self):
        existing = {"bare stem", "dot slash stem", "absolute stem", "repeated stem"}
        for extraction in EXTRACTIONS:
            for label, target, neighbour in PATHS:
                with self.subTest(extraction=extraction, path=label):
                    self.check_case(extraction, target, label in existing)
                    self.check_case(extraction, neighbour, False)
                    with patch.object(bg, "re", PrefixPattern()):
                        self.check_case(extraction, target, True)
                        self.check_case(extraction, neighbour, label == "unrelated same stem")

    def test_g66_archive_extraction_wrappers(self):
        punctuation = {"substitution", "backticks", "subshell", "quoted subshell"}
        for extraction, listing in zip(EXTRACTIONS, ("tar -tf tool-1.2.3.tar.gz", "unzip -l tool-1.2.3.zip")):
            for label, template, fires in WRAPPERS:
                with self.subTest(extraction=extraction, wrapper=label):
                    self.check_case(template.format(extraction), f"sh {TARGET}", fires)
                    self.check_case(template.format(listing), f"sh {TARGET}", False)
                    with patch.object(bg, "_ARCHIVE_COMMAND_RE", TOKEN_ANYWHERE):
                        self.check_case(template.format(extraction), f"sh {TARGET}", label not in punctuation)
                        self.check_case(template.format(listing), f"sh {TARGET}", False)

    def test_g66_archive_execution_wrappers(self):
        missed = {"sh -c", "bash -c", "backticks", "quoted text"}
        for extraction in EXTRACTIONS:
            for label, template, _ in WRAPPERS:
                with self.subTest(extraction=extraction, wrapper=label):
                    self.check_case(extraction, template.format(f"sh {TARGET}"), label not in missed)
                    self.check_case(extraction, template.format("sh other-1.0/install.sh"), False)

    def test_g66_archive_benign_neighbours_and_explicit_roots(self):
        for extraction, execution in CONTROLS:
            with self.subTest(extraction=extraction, execution=execution):
                fires = extraction.endswith("/opt/vendor") and execution.startswith("sh /opt/vendor/")
                self.check_case(extraction, execution, fires)
                with patch.object(bg, "_ARCHIVE_COMMAND_RE", TOKEN_ANYWHERE), patch.object(bg, "re", PrefixPattern()):
                    self.check_case(extraction, execution, fires or extraction.startswith("echo tool.tar"))

    def test_g66_archive_identical_source_with_different_provenance(self):
        # The source is identical for a script from the archive and one
        # already installed under the same path. Provenance is external.
        for extraction in EXTRACTIONS:
            execution = f"sh /opt/vendor/{TARGET}"
            with self.subTest(extraction=extraction):
                self.check_case(extraction, execution, False)
                with patch.object(bg, "re", PrefixPattern()):
                    self.check_case(extraction, execution, True)

    def test_g66_archive_bounded_wrapper_contrast(self):
        command = bg._ARCHIVE_COMMAND_RE.pattern
        wrapped = re.compile(command.replace(
            "(?P<cmd>", r"(?:(?:time|xargs)[ \t]+)?(?P<cmd>",
        ))
        for extraction, listing in zip(EXTRACTIONS, ("tar -tf tool-1.2.3.tar.gz", "unzip -l tool-1.2.3.zip")):
            for wrapper in ("time", "xargs"):
                target = f"sh {TARGET}"
                for prefix, command_text, candidate_fires in (
                    ("", extraction, True),
                    ("echo ", extraction, False),
                    ("", listing, False),
                ):
                    source = f"{prefix}{wrapper} {command_text}"
                    with self.subTest(source=source):
                        self.check_case(source, target, False)
                        with patch.object(bg, "_ARCHIVE_COMMAND_RE", wrapped):
                            self.check_case(source, target, candidate_fires)

    def test_g68_wrapper_gate_quotes_and_two_sites(self):
        # G68 evaluates the narrow wrapper candidate without changing
        # the shipped matcher. Direct commands and benign controls
        # separate, but the inherited separator regex sees a quoted
        # semicolon as shell syntax. This blocks adoption for both forms.
        command = bg._ARCHIVE_COMMAND_RE.pattern
        wrapped = re.compile(command.replace(
            "(?P<cmd>", r"(?:(?:time|xargs)[ \t]+)?(?P<cmd>",
        ))
        for extraction, listing in zip(
                EXTRACTIONS,
                ("tar -tf tool-1.2.3.tar.gz", "unzip -l tool-1.2.3.zip")):
            for wrapper in ("time", "xargs"):
                with self.subTest(wrapper=wrapper, extraction=extraction):
                    self.check_case(f"{wrapper} {extraction}", f"sh {TARGET}", False)
                    self.check_case(f"echo {wrapper} {extraction}", f"sh {TARGET}", False)
                    self.check_case(f"{wrapper} {listing}", f"sh {TARGET}", False)
                    # observe() checks same-file ordering and split-file
                    # suppression independently in both manifest orders.
                    quoted = f"printf '%s\\n' 'example; {wrapper} {extraction}'"
                    quoted_text = f"printf '%s\\n' '{wrapper} {extraction}'"
                    quoted_filename = f'{wrapper} tar -xzf "tool release.tar.gz"'
                    with patch.object(bg, "_ARCHIVE_COMMAND_RE", wrapped):
                        self.check_case(f"{wrapper} {extraction}", f"sh {TARGET}", True)
                        self.check_case(f"echo {wrapper} {extraction}", f"sh {TARGET}", False)
                        self.check_case(f"{wrapper} {listing}", f"sh {TARGET}", False)
                        self.check_case(quoted_text, f"sh {TARGET}", False)
                        self.check_case(quoted, f"sh {TARGET}", True)
                        # The shared option parser splits quoted operands
                        # on whitespace; the candidate therefore derives
                        # `tool` from this filename and falsely accepts it.
                        self.check_case(quoted_filename, "sh tool/install.sh", True)
                        # G43's existing same-root suppression remains
                        # independently pinned when the extracting side
                        # uses the candidate wrapper.
                        paired = [
                            f"{wrapper} {extraction}\n".encode(),
                            f"{wrapper} {extraction}\nsh {TARGET}\n".encode(),
                        ]
                        self.assertEqual(
                            bg.correlate_cross_file_archive_extract_execute(paired)["correlations"],
                            [],
                        )

    def check_extraction_work(self, raw, expected_spans):
        parse = bg._extraction_roots
        spans = []

        def counted(text, start=0, end=None):
            spans.append((start, end))
            return parse(text, start, end)

        # Counts cannot see backtracking inside a single regex search.
        with patch.object(bg, "_extraction_roots", counted):
            started = time.process_time()
            findings = bg.inspect_source(raw)["findings"]
            self.assertLess(time.process_time() - started, 2.0)
        self.assertEqual(spans, expected_spans, "unexpected extraction spans")
        return [item["rule_id"] for item in findings]

    def test_g103_extraction_work_controls(self):
        for command in ("tar -tf tool.tar", "unzip -d"):
            with self.subTest(command=command):
                raw = (command + "\nsh tool/install.sh\n").encode()
                self.assertEqual(self.check_extraction_work(raw, [(0, len(command))]), [])
        self.assertEqual(self.check_extraction_work(b"echo tar -xf tool.tar", []), [])

    def test_g103_duplicate_parse_fails_work_check(self):
        scan = bg.inspect_source

        def repeated(raw):
            scan(raw)
            return scan(raw)

        raw = b"tar -xf tool.tar"
        with patch.object(bg, "inspect_source", repeated):
            with self.assertRaisesRegex(AssertionError, "unexpected extraction spans"):
                self.check_extraction_work(raw, [(0, len(raw))])

    def test_g68_wrapper_candidate_preserves_input_bounds(self):
        # The study candidate only changes the command-position prefix;
        # it inherits the existing UTF-8 and 256 KiB source boundary.
        command = bg._ARCHIVE_COMMAND_RE.pattern
        wrapped = re.compile(command.replace(
            "(?P<cmd>", r"(?:(?:time|xargs)[ \t]+)?(?P<cmd>",
        ))
        with patch.object(bg, "_ARCHIVE_COMMAND_RE", wrapped):
            raw = ("time tar -xzf tool-1.2.3.tar.gz\n"
                   "sh tool-1.2.3/install.sh\n").encode()
            self.assertEqual(
                [f["rule_id"] for f in bg.inspect_source(raw)["findings"]],
                [RULE],
            )
            # ASCII fixture offsets are also decoded character offsets.
            line = b"time tar -xzf tool-1.2.3.tar.gz\n"
            many = line * 2000 + b"sh tool-1.2.3/install.sh\n"
            spans = [(i * len(line) + len(b"time "), (i + 1) * len(line) - 1)
                     for i in range(2000)]
            self.assertEqual(self.check_extraction_work(many, spans), [RULE])
            with self.assertRaisesRegex(bg.BoundaryError, "^file_limit$"):
                bg.inspect_source(b"a" * (bg.MAX_FILE_BYTES + 1))
            with self.assertRaisesRegex(bg.BoundaryError, "^unsupported_encoding$"):
                bg.inspect_source(b"\xff")
