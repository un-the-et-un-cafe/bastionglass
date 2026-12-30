"""Local qualification probes only. No collector or scan integration."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

import bastionglass as bg

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus/adapter-events/v1"
DATA = json.loads((CORPUS / "cases.json").read_text())
CLAIMS = ("finding_ids", "events_by_type", "events_by_severity", "total_count")


def document(rows):
    events = []
    for row in rows:
        fields = row.copy()
        repeat = fields.pop("repeat", 1)
        events.extend([DATA["event"] | fields] * repeat)
    return json.dumps({"schema": "bastionglass.adapter-event.v1", "adapter": "fixture@1",
                       "events": events}, separators=(",", ":")).encode()


def report(raw, complete=True):
    try:
        result = bg.analyze_adapter_events(raw, source_complete=complete)
    except bg.BoundaryError as exc:
        result = failure(str(exc))
    return json.dumps(result, indent=2, sort_keys=True)


def failure(reason):
    return {"partial": True, "reason": reason, "security_verdict": "not_provided"}


def read_probe(path, stopped, after_chunk):
    """Test driver for one local fixture. No run state survives a failure."""
    try:
        with path.open("rb", buffering=0) as stream:
            before = os.fstat(stream.fileno())
            raw = bytearray()
            while not stopped():
                chunk = stream.read(min(128, bg.MAX_ADAPTER_DOCUMENT_BYTES + 1 - len(raw)))
                if not chunk:
                    break
                raw.extend(chunk)
                after_chunk()
                if len(raw) > bg.MAX_ADAPTER_DOCUMENT_BYTES:
                    return json.dumps(failure("invalid_adapter_document"))
            if stopped():
                return json.dumps(failure("disabled_by_owner"))
            after = os.fstat(stream.fileno())
            if (before.st_size != len(raw) or before.st_ctime_ns != after.st_ctime_ns
                    or not os.path.samestat(after, path.stat())):
                return json.dumps(failure("adapter_interrupted"))
            if raw:
                return report(bytes(raw))
    except PermissionError:
        return json.dumps(failure("adapter_permission_denied"))
    except (KeyboardInterrupt, InterruptedError):
        return json.dumps(failure("adapter_interrupted"))
    except OSError:
        pass
    return json.dumps(failure("adapter_unavailable"))


class Qualification(unittest.TestCase):
    def test_measurement(self):
        scores = {rule: [0, 0, 0, 0] for rule in "AB"}
        missed, extra, dropped = [], [], 0
        for name, rows, labels, reason in DATA["cases"]:
            raw = document(rows)
            if name == "oversize":
                raw = raw.ljust(65537)
            result = json.loads(report(raw))
            self.assertEqual(result["reason"], reason, name)
            self.assertEqual(result["partial"], reason != "observed")
            if result["partial"]:
                for key in CLAIMS:
                    self.assertIsNone(result.get(key))
            dropped += result.get("events_dropped_over_cap", 0)
            actual = set(result.get("finding_ids") or [])
            self.assertLessEqual(actual, scores.keys())
            for rule in scores:
                # TP, FP, FN, TN, one decision per document and rule.
                scores[rule][2 * (rule not in actual) + (rule not in labels)] += 1
            if set(labels) - actual:
                missed.append(name)
            if actual - set(labels):
                extra.append(name)
        self.assertEqual(dropped, 1)
        self.assertEqual(extra, ["unsupported-claim"])
        self.assertEqual(missed, ["missing-claim", "forbidden", "disabled", "cap", "oversize"])
        self.assertEqual(scores, {"A": [1, 0, 3, 6], "B": [1, 1, 2, 6]})
        for rule, (tp, fp, fn, _) in scores.items():
            self.assertEqual((tp / (tp + fp), tp / (tp + fn)),
                             {"A": (1, 1/4), "B": (1/2, 1/3)}[rule])

    def test_privacy(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "privacy"

        def run(raw):
            path.write_bytes(raw)
            return json.loads(read_probe(path, lambda: False, lambda: None))

        keys = json.loads((CORPUS / "forbidden.json").read_text())
        self.assertEqual(keys, sorted(bg.ADAPTER_FORBIDDEN_EVENT_KEYS))
        for key in keys:
            for spelling, value in ((key, "PRIVATE"), (key.upper(), None)):
                with self.subTest(field=spelling):
                    result = run(document([{"finding_id": "PREFIX"},
                                           {spelling: value, "finding_id": "PRIVATE"}]))
                    self.assertEqual(result, {
                        "schema": "bastionglass.adapter-summary.v1", "source": "synthetic",
                        "adapter": "fixture@1", "adapter_status": "incomplete",
                        "partial": True, "reason": "adapter_event_forbidden_field",
                        "events_accepted": 1, "events_rejected_forbidden_field": 1,
                        "events_dropped_over_cap": 0, "events_not_processed_after_disable": 0,
                        "live_telemetry_connected": False, "retained_after_report": False,
                        "security_verdict": "not_provided", **dict.fromkeys(CLAIMS)})
                    raw = json.loads(document([]))
                    raw[spelling] = value
                    self.assertEqual(run(json.dumps(raw).encode()),
                                     failure("invalid_adapter_document"))

    def test_combined_losses(self):
        raw = document([{"finding_id": "A"}, {"repeat": 4, "token": None}, {"repeat": 252}])
        result = json.loads(report(raw, False))
        self.assertEqual(result["reason"], "adapter_disabled_forbidden_fields")
        self.assertEqual(result["events_rejected_forbidden_field"], 4)
        self.assertEqual(result["events_not_processed_after_disable"], 251)
        self.assertEqual(result["events_dropped_over_cap"], 1)
        for key in CLAIMS:
            self.assertIsNone(result[key])

    def test_incomplete_source(self):
        raw = document([{"finding_id": "A"}])
        for flag in (False, None, 1):
            result = json.loads(report(raw, flag))
            self.assertEqual(result["reason"], "source_scan_incomplete")
            for key in CLAIMS:
                self.assertIsNone(result[key])
        self.assertEqual(json.loads(report(raw))["finding_ids"], ["A"])


class LocalIO(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "input"
        self.path.write_bytes(document([{"finding_id": "PRIVATE"}] * 4))

    def test_denial(self):
        self.path.chmod(0)
        # Drop root privileges in an isolated test child before the real open.
        code = """
import os, sys
from test_g69 import Path, read_probe
if os.geteuid() == 0 and os.access(sys.argv[1], os.R_OK):
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
print(read_probe(Path(sys.argv[1]), lambda: False, lambda: None))
"""
        output = subprocess.check_output([sys.executable, "-c", code, str(self.path)],
                                         cwd=ROOT, env=dict(os.environ, PYTHONPATH="tests"))
        self.assertEqual(json.loads(output), failure("adapter_permission_denied"))

    def test_replace_during_read(self):
        replacement = self.path.with_name("other")
        replacement.write_bytes(self.path.read_bytes())
        def swap():
            if replacement.exists():
                replacement.replace(self.path)
        self.assertEqual(json.loads(read_probe(self.path, lambda: False, swap)),
                         failure("adapter_interrupted"))

    def test_interrupt(self):
        previous = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, previous)
        output = read_probe(self.path, lambda: False, lambda: signal.raise_signal(signal.SIGINT))
        self.assertEqual(json.loads(output), failure("adapter_interrupted"))

    def test_owner_stop(self):
        chunks = []
        output = read_probe(self.path, lambda: bool(chunks), lambda: chunks.append(1))
        self.assertEqual(chunks, [1])
        self.assertEqual(json.loads(output), failure("disabled_by_owner"))

    def test_read_results(self):
        def run():
            return json.loads(read_probe(self.path, lambda: False, lambda: None))
        self.assertEqual(run()["reason"], "observed")
        for data, reason in ((b"{", "invalid_adapter_document"),
                             (document([]).ljust(65537), "invalid_adapter_document"),
                             (b"", "adapter_unavailable")):
            self.path.write_bytes(data)
            self.assertEqual(run(), failure(reason))
        self.path.unlink()
        self.assertEqual(run(), failure("adapter_unavailable"))
