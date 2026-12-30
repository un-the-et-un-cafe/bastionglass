# SPDX-License-Identifier: Apache-2.0
"""BastionGlass: bounded local observations, never a security verdict."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import sqlite3
import stat
import sys
import ssl
from xml.parsers import expat

VERSION = "0.1.86"
MAX_FILES = 128
MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 4 * 1024 * 1024
MAX_PATH_BYTES = 512
MAX_TRAFFIC_BYTES = 64 * 1024
MAX_EVENTS = 256
MAX_CORRELATIONS = 1000
# Distinct downloaded filenames the cross-file correlation (G37) will
# build one execution alternation over. A manifest naming more distinct
# downloaded files than this is rejected instead of correlating, so a
# hostile manifest cannot force a giant alternation: 128 files at the
# 256 KiB cap could otherwise name hundreds of thousands of files.
MAX_CORRELATION_NAMES = 4096
ALLOWED_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rs", ".c", ".h", ".java", ".kt", ".swift", ".md", ".txt", ".json", ".toml", ".yml", ".yaml", ".css", ".html", ".sh", ".bash"}
BLOCKED_NAMES = {"credentials", "secrets", "passwords", "id_rsa", "id_ed25519", "authorized_keys", "known_hosts", "config.json", "token.json", "tokens.json", "credentials.json", "secrets.json", "package-lock.json"}
# Known secret-token shapes, shared by the G21 credential-in-data rule and
# the G23 credential-in-header-or-URL rule: sk- (8+ chars), GitHub
# <redacted> Slack xox[baprs]-, AWS AKIA + 16 chars, a PEM
# private-key marker. A shape is a candidate only — it says nothing about
# the value's validity or the destination's trustworthiness.
_SECRET_TOKEN_SHAPE = (
    r"(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|"
    r"ghu_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|ghr_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|"
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)"
)


# Download half of the G25 split download-and-execute rule: a curl/wget
# fetch naming the file it is saved to. Single-line only, so this pass is
# linear in the input.
_SPLIT_DOWNLOAD_RE = re.compile(
    r"\b(?:curl\b[^\r\n]*?\s(?:--output|-o)\s*=?\s*[\"']?"
    r"|wget\b[^\r\n]*?\s(?:--output-document|-O)\s*=?\s*[\"']?)"
    r"(?:\./|/)?([A-Za-z0-9_][A-Za-z0-9_.\-/]*)"
)

# Remote-name downloads: curl -O/--remote-name saves under the URL's last
# path segment, and plain wget with no -O/--output-document does the same.
# The URL token excludes shell metacharacters (;, &, |, <, >, )) so a
# same-line "&& sh setup.sh" does not get glued onto the URL; the query
# and fragment are stripped when the local name is derived (G29). The
# URL may use any scheme of two or more characters (G56, 2 Dec 2026 —
# http(s), ftp, file and custom schemes such as s3: curl supports schemes
# beyond HTTP(S), so a remote-name download over ftp:// or file:// now
# fires, closing the http(s)-only narrowness recorded in
# docs/MAINTENANCE.md). A one-character "scheme" (a drive-letter-like
# C://) is not a URL scheme and does not fire.
_SPLIT_DOWNLOAD_REMOTE_NAME_RE = re.compile(
    r"\b(?:curl\b[^\r\n]*?\s(?:-O|--remote-name)(?![-\w])"
    r"|wget\b(?![^\r\n]*?\s(?:--output-document|-O)(?![-\w]))[^\r\n]*?)"
    r"\s+[\"']?([A-Za-z][A-Za-z0-9+.-]{1,}://[^\s\"'\r\n;&|<>)]+)[\"']?"
)


def _remote_name_from_url(url):
    """Local filename a remote-name download saves under, or None.

    The name is the URL's last path segment with any query or fragment
    stripped. A URL with no path segment (host only, or a trailing slash)
    has no local name, and a segment outside the plain filename set
    (URL-encoded or otherwise unusual names) is not covered — both are
    documented narrownesses, not claims of full coverage.
    """
    path = url.split("?", 1)[0].split("#", 1)[0]
    rest = path.split("://", 1)[1] if "://" in path else path
    if "/" not in rest:
        return None
    name = rest.rsplit("/", 1)[1]
    if not name or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.\-]*", name):
        return None
    return name


# Require a delimiter after the full name or extracted-tree path.
# A word boundary alone also accepts the dot in setup.sh.old.
_EXECUTION_TARGET_END = r"(?=$|[\s;|&<>()])"


def _execution_literals(targets, depth=0):
    """Factor distinct longest-first literals without changing prefix priority."""
    # Bound regex nesting even for a long chain of successively longer paths.
    if len(targets) == 1 or depth == 32:
        return "|".join(re.escape(target) for target in targets)
    prefix = os.path.commonprefix(targets)
    groups = {}
    for target in targets:
        suffix = target[len(prefix):]
        groups.setdefault(suffix[:1], []).append(suffix)
    # Different initial characters cannot compete. An empty suffix comes
    # last, so the regex can still fall back to a shorter archive root.
    branches = [_execution_literals(group, depth + 1) for group in groups.values()]
    return re.escape(prefix) + "(?:" + "|".join(branches) + ")"


def _merge_later_executions(commands, executions, target_group, command_group):
    """Pair each eligible command with its earliest later matching execution."""
    by_target = {}
    for execution in executions:
        by_target.setdefault(execution.group(target_group), []).append(execution.span())
    for spans in by_target.values():
        spans.reverse()

    resume_after = 0
    for command, targets in commands:
        if command.start(command_group) < resume_after:
            continue
        earliest = None
        for target in targets:
            spans = by_target.get(target)
            # Command ends increase, so discarded starts cannot qualify later.
            while spans and spans[-1][0] < command.end(command_group):
                spans.pop()
            if spans and (earliest is None or spans[-1] < earliest):
                earliest = spans[-1]
        if earliest is not None:
            yield command
            resume_after = earliest[1]


class _SplitDownloadAndExecute:
    """Two-pass matcher for the split download-and-execute rule (G25).

    A single regex for this rule is quadratic in the number of download
    lines: the lazy cross-line gap ``[\\s\\S]*?`` is re-expanded from
    every download start while the execution branches are retried at
    every gap position, so a file of 40 download lines costs ~0.18 s
    and 2,000 lines (still under the 256 KiB cap) costs over 90 s —
    measured 2 Dec 2026 on this VM. This matcher instead does two
    passes collecting downloads and executions of the downloaded names,
    then indexes execution spans for the merge. It keeps the RULES contract (a ``finditer``
    method over the same bounded UTF-8 text, no imports, no file reads,
    no network calls, no subprocess use) and mirrors ``re.finditer``
    non-overlapping semantics: after a download is matched to its
    execution, scanning resumes after that execution. Downloaded names
    are alternated longest-first, so when two downloaded names are
    prefix-related (``setup.sh`` and ``setup.sh.old``) the executed file
    resolves to the exact target before a delimiter (G62).
    """

    def finditer(self, text):
        downloads = list(_SPLIT_DOWNLOAD_RE.finditer(text))
        if not downloads:
            return
        names = sorted({m.group(1) for m in downloads}, key=len, reverse=True)
        # The (?<![\w.]) guard keeps the shell keyword from matching
        # inside a filename: without it, the "sh" in "setup.sh" followed
        # by a newline and "./setup.sh" would match as a shell invocation
        # and swallow the real execution (the false match starts inside
        # the download line, so the merge below would skip it).
        execution_re = re.compile(
            r"(?:\b(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?<![\w.])(?:sh|bash|zsh|dash)\s+(?:\./|/)?"
            r"|(?:^|\n|;\s*|&&\s*|\|\|\s*)(?:\./|/)?"
            r"|(?:^|\n|;\s*|&&\s*|\|\|\s*)(?:source\s+|\.\s+)(?:\./|/)?)"
            r"(?P<name>" + _execution_literals(names) + r")" + _EXECUTION_TARGET_END
        )
        commands = ((download, (download.group(1),)) for download in downloads)
        yield from _merge_later_executions(commands, execution_re.finditer(text), "name", 0)


class _SplitDownloadAndExecuteRemoteName:
    """Two-pass matcher for the split download-and-execute remote-name rule (G29).

    The remote-name sibling of the G25 shape: ``curl -O``/``--remote-name``
    and plain ``wget`` with no ``-O`` save under the URL's last path segment,
    so the local name is implicit in the command rather than named by it —
    the G25 rule's documented scope limit. The matcher reuses the G25
    two-pass shape. The indexed merge is expected linear in the event
    count, excluding execution pattern construction and matching. A
    download whose URL has no usable local name (host only, trailing slash,
    URL-encoded segment) contributes no name and is skipped, never matched
    against a guessed name. It keeps the RULES contract (a ``finditer``
    method over the same bounded UTF-8 text, no imports, no file reads,
    no network calls, no subprocess use) and mirrors ``re.finditer``
    non-overlapping semantics: after a download is matched to its
    execution, scanning resumes after that execution.
    """

    def finditer(self, text):
        downloads = []
        for match in _SPLIT_DOWNLOAD_REMOTE_NAME_RE.finditer(text):
            name = _remote_name_from_url(match.group(1))
            if name is not None:
                downloads.append((match, name))
        if not downloads:
            return
        names = sorted({name for _, name in downloads}, key=len, reverse=True)
        # The (?<![\w.]) guard keeps the shell keyword from matching
        # inside a filename: without it, the "sh" in "setup.sh" followed
        # by a newline and "./setup.sh" would match as a shell invocation
        # and swallow the real execution (the false match starts inside
        # the download line, so the merge below would skip it). Same
        # guard as the G25 matcher above.
        execution_re = re.compile(
            r"(?:\b(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?<![\w.])(?:sh|bash|zsh|dash)\s+(?:\./|/)?"
            r"|(?:^|\n|;\s*|&&\s*|\|\|\s*)(?:\./|/)?"
            r"|(?:^|\n|;\s*|&&\s*|\|\|\s*)(?:source\s+|\.\s+)(?:\./|/)?)"
            r"(?P<name>" + _execution_literals(names) + r")" + _EXECUTION_TARGET_END
        )
        yield from self._merge(downloads, execution_re.finditer(text))

    @staticmethod
    def _merge(downloads, executions):
        # Reverse each name's ordered spans so stale entries pop in O(1).
        # Download ends increase, so a discarded span can never qualify later.
        by_name = {}
        for execution in executions:
            by_name.setdefault(execution.group("name"), []).append(execution.span())
        for spans in by_name.values():
            spans.reverse()

        resume_after = 0
        for download, name in downloads:
            if download.start() < resume_after:
                continue
            spans = by_name.get(name)
            while spans and spans[-1][0] < download.end():
                spans.pop()
            if spans:
                yield download
                resume_after = spans[-1][1]


# Archive-extraction half of the G41 archive-extract-and-execute rule:
# a tar/unzip command at a command position (line start, after a shell
# separator, after sudo, or under an explicit path). Single-line
# segments only, so this pass is linear in the input. The command
# position matters: ".tar.gz" filenames are everywhere in installer
# scripts, and a bare \btar\b would match inside them.
_ARCHIVE_COMMAND_RE = re.compile(
    r"(?:^|[\r\n;&|]\s*|\bsudo\s+)(?:[A-Za-z0-9_.\-/]+/)?"
    r"(?P<cmd>(?:tar|unzip)\b[^\r\n;&|]*)"
)

# Archive suffixes stripped to derive the extracted tree's stem
# directory (longest first, so ".tar.gz" wins over ".tar").
_ARCHIVE_SUFFIXES = (".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar.zst", ".tzst", ".tar.lz4", ".tlz4", ".tar", ".zip")
_MAX_ARCHIVE_SUFFIX = max(map(len, _ARCHIVE_SUFFIXES))


def _archive_stem(archive):
    """Directory stem of an archive filename, or the bare basename.

    The stem is the basename with a known archive suffix stripped; a
    name with no known suffix keeps its full basename. The caller
    validates the stem against the plain-path charset.
    """
    base = archive[archive.rfind("/") + 1:]
    # Lowercase never deletes characters. Context can change Greek sigma,
    # but neither lowercase form matches our ASCII suffixes.
    lower = base[-_MAX_ARCHIVE_SUFFIX:].lower()
    for suffix in _ARCHIVE_SUFFIXES:
        if lower.endswith(suffix):
            return base[: -len(suffix)]
    return base


_ROOT_SLASHES = re.compile(r"/+")


def _normalize_extraction_root(directory):
    """A literal extraction directory as a relative root, or None.

    Returns "" for "." or "/" (extraction lands in the working
    directory or the filesystem root, so the archive stem still names
    the tree) and None when the directory is not a usable literal path
    (a variable, a parent reference, or characters outside the
    plain-path set) — the location is then unknown, not guessed.
    """
    root = directory.rstrip("/")
    # Skip the prefix by index to avoid copying every remaining suffix.
    start = 0
    while root.startswith("./", start):
        start += 2
    slashes = _ROOT_SLASHES.match(root, start)
    if slashes:
        start = slashes.end()
    root = root[start:]
    if root in ("", "."):
        return ""
    # Match both component boundaries without materializing every segment.
    if root == ".." or root.startswith("../") or root.endswith("/..") or "/../" in root:
        return None
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.\-/]*", root):
        return None
    return root


def _extraction_roots(command):
    """Execution-tree roots an archive-extraction command implies.

    Parses one tar/unzip command (text starts at the command word) and
    returns the set of path roots under which the executed script must
    sit: the archive stem directory when the archive extracts into the
    working directory, or the explicit -C/-d directory when one is
    given. An empty set means the command is not an extraction to a
    known tree — list/create modes (tar -t/-c, unzip -l/-p/-Z), a stdin
    archive, a variable or unusable directory, or an archive whose stem
    is not a plain path segment.
    """
    # Split before stripping. Quotes never group words or remove empty slots.
    tokens = command.split()

    def stripped(position):
        # Release the raw word when replacing it with a potentially large value.
        tokens[position] = tokens[position].strip("\"'")
        return tokens[position]

    program = stripped(0) if tokens else None
    if program not in ("tar", "unzip"):
        return set()
    extract = program == "unzip"
    archive = None
    directory = None
    # Keep inline tokens intact until needed. Even an empty inline value
    # occupies its slot. Separate arguments are always literal tokens.
    archive_start = directory_start = 0
    index = 1
    while index < len(tokens):
        token = stripped(index)
        if index == 1 and program == "tar" and re.fullmatch(r"x[A-Za-z]*", token):
            # Old-style bare mode: tar xzf archive.tar.gz
            extract = True
            if "f" in token and index + 1 < len(tokens):
                archive = stripped(index + 1)
                index += 2
            else:
                index += 1
            continue
        if token == "--":
            if archive is None and index + 1 < len(tokens):
                archive = stripped(index + 1)
            break
        if token in ("-f", "--file"):
            if index + 1 < len(tokens):
                archive = stripped(index + 1)
                archive_start = 0
            index += 2
            continue
        if token.startswith("--file="):
            archive = token
            archive_start = len("--file=")
            index += 1
            continue
        if token in ("-C", "--directory", "-d"):
            if index + 1 < len(tokens):
                directory = stripped(index + 1)
                directory_start = 0
            index += 2
            continue
        if token.startswith("--directory="):
            directory = token
            directory_start = len("--directory=")
            index += 1
            continue
        if token == "--extract":
            extract = True
            index += 1
            continue
        if token.startswith("--"):
            index += 1
            continue
        if token.startswith("-") and len(token) > 1 and token[1].isalpha():
            if program == "tar":
                if token.find("x", 1) != -1:
                    extract = True
                if token.find("f", 1) != -1 and archive is None and index + 1 < len(tokens):
                    archive = stripped(index + 1)
                    index += 2
                    continue
            else:
                # unzip: -l lists, -p pipes to stdout, -Z is zipinfo —
                # none extracts to disk. -d/-x/-i take a following argument.
                if any(token.find(letter, 1) != -1 for letter in "lpZ"):
                    return set()
                if any(token.find(letter, 1) != -1 for letter in "dxi") and index + 1 < len(tokens):
                    if token.find("d", 1) != -1:
                        directory = stripped(index + 1)
                        directory_start = 0
                    index += 2
                    continue
            index += 1
            continue
        if archive is None:
            archive = token
        index += 1
    if not extract:
        return set()
    if directory is not None:
        if directory_start:
            directory = directory[directory_start:]
        root = _normalize_extraction_root(directory)
        if root is None:
            return set()
        if root:
            return {root}
    if archive is None:
        return set()
    if archive_start:
        archive = archive[archive_start:]
    stem = _archive_stem(archive)
    if not stem or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.\-]*", stem):
        return set()
    return {stem}


class _ArchiveExtractAndExecute:
    """Two-pass matcher for the archive-extraction-then-execution rule (G41).

    An archive extraction (tar -x, unzip) in the same file as a later
    execution of a script from the extracted tree through a shell,
    direct execution, or source/dot. This is the Evoke
    installer-decrypts-archive-then-runs chain from the G37 design §7,
    which the download matchers miss because extracting a bundled
    archive is not a curl/wget download. The executed script's name is
    not derivable from the extraction command (it sits inside the
    archive), so the matcher derives the extracted tree's root instead
    — the archive stem directory, or the explicit -C/-d directory —
    and matches executions under that root, with the G25/G29 execution
    shape built once over the root union (longest-first). It reuses the
    G25 two-pass shape (one pass collecting extractions, one
    collecting executions under the roots, then an indexed merge)
    and keeps the RULES contract (a finditer
    method over the same bounded UTF-8 text, no imports, no file reads,
    no network calls, no subprocess use) and mirrors re.finditer
    non-overlapping semantics: after an extraction is matched to its
    execution, scanning resumes after that execution.
    """

    def finditer(self, text):
        extractions = []
        for match in _ARCHIVE_COMMAND_RE.finditer(text):
            roots = _extraction_roots(match.group("cmd"))
            if roots:
                # Keep every command, but only iterate its roots after parsing.
                extractions.append((match, tuple(roots)))
        if not extractions:
            return
        roots_all = sorted({root for _, roots in extractions for root in roots}, key=len, reverse=True)
        # The (?<![\w.]) guard keeps the shell keyword from matching
        # inside a filename: without it, the "sh" in "setup.sh" followed
        # by a newline and "./setup.sh" would match as a shell invocation
        # and swallow the real execution (the false match starts inside
        # the extraction line, so the merge below would skip it). Same
        # guard as the G25/G29 matchers.
        execution_re = re.compile(
            r"(?:\b(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?<![\w.])(?:sh|bash|zsh|dash)\s+(?:\./|/)?"
            r"|(?:^|\n|;\s*|&&\s*|\|\|\s*)(?:\./|/)?"
            r"|(?:^|\n|;\s*|&&\s*|\|\|\s*)(?:source\s+|\.\s+)(?:\./|/)?)"
            r"(?P<root>" + _execution_literals(roots_all) + r")/"
            r"[A-Za-z0-9_][A-Za-z0-9_.\-/]*" + _EXECUTION_TARGET_END
        )
        yield from _merge_later_executions(extractions, execution_re.finditer(text), "root", "cmd")


RULES = (
    ("secret.private_key_marker", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("secret.literal_credential_candidate", re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|password|client[_-]?secret)\s*[=:]\s*['\"][^'\"\r\n]{12,256}['\"]")),
    ("code.dynamic_execution_candidate", re.compile(r"\b(?:eval|exec)\s*\(")),
    ("code.shell_execution_candidate", re.compile(r"\bshell\s*=\s*True\b|\bos\.system\s*\(")),
    ("code.unsafe_deserialization_candidate", re.compile(r"\bpickle\.(?:load|loads)\s*\(")),
    ("code.tls_verification_disabled_candidate", re.compile(r"\bverify\s*=\s*False\b|_create_unverified_context\s*\(")),
    # Download-and-pipe-to-shell: a remote fetch whose output is executed without
    # a local file ever existing (curl/wget piped straight into a shell). A
    # candidate only: legitimate installers use this pattern too, and the rule
    # says nothing about the URL's trustworthiness. Deliberately narrow: the
    # download must be curl/wget and the pipe target a shell interpreter, so
    # "curl ... | jq" and "echo ... | sh" do not fire. G9, 28 Nov 2026.
    ("code.remote_pipe_to_shell_candidate", re.compile(r"\b(?:curl|wget)\b[^\r\n|]*\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:sh|bash|zsh|dash)\b")),
    # Environment/secret exfiltration: an environment dump or a secret file
    # sent toward a network tool, or a secret file posted as curl/wget data
    # (env/printenv piped to curl/wget/nc/ncat/socat; cat of a .env, key,
    # credentials/secrets file or /etc/passwd|shadow piped the same way;
    # curl/wget -d/--data/--upload-file/-T of such a file). A candidate
    # only: "env | curl" without a data flag does not itself transmit stdin,
    # and legitimate diagnostics pipe env output to local tools — the rule
    # flags the exfiltration shape, not a proven leak, and says nothing
    # about the destination's trustworthiness. Deliberately narrow:
    # "env | grep", "cat .env | head", "curl -d @payload.json" and
    # "set | curl" do not fire. G13, 28 Nov 2026.
    ("code.env_exfiltration_candidate", re.compile(
        r"(?:\b(?:env|printenv)\b[^\r\n|]*\|\s*(?:sudo\s+)?(?:curl|wget|nc|ncat|socat)\b"
        r"|\bcat\s+[^\r\n|]*?(?:\.env\b|id_rsa|id_ed25519|credentials|secrets|/etc/passwd|/etc/shadow|\.pem\b)[^\r\n|]*\|\s*(?:sudo\s+)?(?:curl|wget|nc|ncat|socat)\b"
        r"|\b(?:curl|wget)\b[^\r\n|]*?(?:-d|--data(?:-binary)?|--upload-file|-T|--post-file)\s+@(?:[^\s'\"]*?(?:\.env\b|id_rsa|id_ed25519|credentials|secrets|/etc/passwd|/etc/shadow|\.pem\b)))"
    )),
    # Encoded payload to shell: a base64 decode whose output is piped
    # straight into a shell interpreter. This is the encoded sibling of the
    # G9 pipe-to-shell shape — "curl ... | base64 -d | sh" hides the
    # execution step from the G9 pattern, which requires the pipe target
    # after curl/wget to be a shell directly. A candidate only: legitimate
    # tooling decodes payloads too, and the rule says nothing about the
    # decoded content or the source's trustworthiness. Deliberately narrow:
    # the decode must be base64 -d/--decode (incl. "openssl base64 -d")
    # and the pipe target a shell, so "echo ... | base64" (encode only),
    # "base64 -d file" (decode to stdout) and "base64 -d | grep" do not
    # fire. Combined flags such as "-di" are not matched — a documented
    # narrowness, not a claim of full coverage. G16, 30 Nov 2026.
    ("code.encoded_payload_to_shell_candidate", re.compile(
        r"(?:\|\s*)?\bbase64\s+(?:-d|--decode)\b[^\r\n|]*\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:sh|bash|zsh|dash)\b"
    )),
    # Literal credential/token posted as network data: a curl/wget data
    # flag (-d/--data/--data-raw/--data-binary/--data-ascii/--data-urlencode,
    # wget --post-data) whose value — quoted or unquoted — contains a known
    # secret-token shape (sk-, GitHub ghp_/gho_/ghu_/ghs_/ghr_/github_pat_,
    # Slack xox[baprs]-, AWS AKIA, a PEM private-key marker). This is the
    # last uncovered half of the x03 poisoned-setup case: the pipe-to-shell
    # half is covered by G9 and the env-dump half by G13; a literal token in
    # "curl -d" was the remaining recorded gap. A candidate only: the rule
    # flags the exfiltration shape, not a proven leak, and says nothing
    # about the destination's trustworthiness. Deliberately narrow: the
    # token must sit inside the data value, so "@file" references
    # (curl -d @payload.json, curl -d @.env — G13 covers the secret-file
    # case) do not fire under this rule, and tokens in an Authorization
    # header or in the URL do not fire under this rule either (the G23
    # rule covers those contexts); too-short lookalikes ("sk-abc") do not
    # fire. A literal PEM marker in
    # the data also fires secret.private_key_marker; both findings are
    # candidates and both are reported. G21, 2 Dec 2026.
    ("code.credential_in_network_data_candidate", re.compile(
        r"\b(?:curl|wget)\b[^\r\n]*?(?:-d|--data(?:-raw|-binary|-ascii|-urlencode)?|--post-data)\s*=?\s*"
        r"(?:\"[^\r\n\"]*?" + _SECRET_TOKEN_SHAPE + r"[^\r\n\"]*\""
        r"|'[^\r\n']*?" + _SECRET_TOKEN_SHAPE + r"[^\r\n']*'"
        r"|[^\s\"'\r\n]*?" + _SECRET_TOKEN_SHAPE + r"[^\s\r\n]*)"
    )),
    # Literal credential/token in a header or URL: a curl/wget
    # Authorization/Cookie header value (-H/--header, quoted or unquoted)
    # or the request URL containing a known secret-token shape (the same
    # shapes as G21). This is the second context G21 deliberately left
    # uncovered: the threat-model "Source → findings" row recorded
    # headers and URLs as missed until now. A candidate only: the rule
    # flags the exfiltration shape, not a proven leak, and says nothing
    # about the destination's trustworthiness. Deliberately narrow:
    # variable references ($TOKEN, ${TOKEN}) and too-short lookalikes
    # ("sk-abc") do not fire; only Authorization and Cookie headers are
    # covered (other header names, e.g. X-Api-Key, are covered by the
    # G27 rule); the URL alternative covers any scheme of two or more
    # characters (G35, 2 Dec 2026 — http(s), ftp, file and custom
    # schemes such as s3: curl supports schemes beyond HTTP(S), and -L
    # follows redirects without validating each destination, so a token
    # in an ftp:// or file:// URL now fires). A one-character "scheme"
    # (a drive-letter-like C://) is not a URL scheme and does not fire.
    # The Authorization/Cookie header-name match is case-insensitive
    # (HTTP header names are case-insensitive), so a lowercase
    # "authorization:" header fires this rule (G31, 2 Dec 2026 — it
    # previously fired neither rule). The URL alternative is
    # position-aware (G48, 2 Dec 2026 — see docs/G48-STUDY.md): a token
    # fires in the userinfo (before the first "/"), in the query or
    # fragment (after the first "?" or "#"), or as the whole final path
    # segment (optionally after a ":" — the dict:// "d:<key>" form), but
    # NOT as a non-final path segment or as a substring inside a longer
    # segment: those are the benign shapes the old any-substring match
    # flagged (a release path such as /releases/sk-…/package.tar.gz, a
    # filename such as report-sk-….pdf). A literal PEM marker in a
    # header also fires secret.private_key_marker; both findings are
    # candidates and both are reported. G23, 2 Dec 2026.
    ("code.credential_in_header_or_url_candidate", re.compile(
        r"\b(?:curl|wget)\b[^\r\n]*?(?:-H|--header)\s*=?\s*[\"']?(?i:Authorization|Cookie)\s*:\s*[^\"'\r\n]*?" + _SECRET_TOKEN_SHAPE +
        r"|\b(?:curl|wget)\b[^\r\n]*?[A-Za-z][A-Za-z0-9+.-]{1,}://(?:[^/\s\"'#?]*?" + _SECRET_TOKEN_SHAPE +
        r"|[^?\s\"']*?[?#][^\s\"']*?" + _SECRET_TOKEN_SHAPE +
        r"|[^\s\"'#?]*?(?:/|:)" + _SECRET_TOKEN_SHAPE + r"(?:/(?=[?#\s\"']|$)|(?=[?#\s\"']|$)))"
    )),
    # Split download-and-execute: a remote fetch saved to a file (curl -o /
    # --output, wget -O / --output-document) in the same file as a later
    # execution of that same file — a shell running it, or the file
    # executed directly (an optional "chmod +x" step in between changes
    # nothing: the run is the trigger, not the chmod). This is the
    # documented G9 scope limit (corpus n11): splitting the download and
    # the execution across two steps evades single-command classifiers —
    # the observed evasion in the Convex backend skill issue #64
    # (27 Nov 2026), where the skill coached the agent to split download
    # and execution across two Bash calls. A candidate only: legitimate
    # installers download-then-run too, and the rule says nothing about
    # the URL's trustworthiness. Deliberately narrow: the download must
    # name the file explicitly (curl's -O remote-name form is covered by
    # the G29 rule, not this one), and
    # the execution must name the same file in the same scanned file, so
    # a download alone, an execution alone, and downloading one file
    # while running another do not fire; the direct-execution branch
    # requires the file at a command position (line start, ";", "&&" or
    # "||"), so "cat setup.sh" or "tar -xzf setup.sh" after a download
    # do not fire. A leading "./" or "/" on the downloaded name is
    # normalised away on both sides, so "-o ./setup.sh" followed by
    # "sh setup.sh" still matches. Implemented as a two-pass matcher
    # (_SplitDownloadAndExecute above), not a single regex: the single
    # regex form was quadratic in the number of download lines. G25,
    # 2 Dec 2026.
    ("code.split_download_and_execute_candidate", _SplitDownloadAndExecute()),
    # Split download-and-execute, remote-name form: a remote fetch saved
    # under the remote name (curl -O/--remote-name, or plain wget with
    # no -O/--output-document) in the same file as a later execution of
    # that same file — a shell running it, or the file executed directly,
    # with an optional "chmod +x" step in between. This closes the scope
    # limit G25 deliberately left open: the threat-model "Source →
    # findings" row recorded curl -O remote-name downloads as missed
    # until now. A candidate only: legitimate installers download-then-
    # run too, and the rule says nothing about the URL's
    # trustworthiness. Deliberately narrow: the URL may use any scheme
    # of two or more characters (G56, 2 Dec 2026 — http(s), ftp, file
    # and custom schemes such as s3: curl supports schemes beyond
    # HTTP(S), so a remote-name download over ftp:// or file:// now
    # fires, closing the http(s)-only narrowness G29 left open; a
    # one-character "scheme" (a drive-letter-like C://) is not a URL
    # scheme and does not fire) and its last path segment must be a
    # plain filename (query and fragment are stripped; a host-only URL,
    # a trailing slash, or a URL-encoded segment has no usable local
    # name and does not fire); options between -O and the URL, curl
    # --remote-name-all, and curl -OJ are not covered; the execution
    # must name the same file in the same scanned file, so a download alone, an execution alone, and
    # downloading one file while running another do not fire. Implemented
    # as a two-pass matcher (_SplitDownloadAndExecuteRemoteName above),
    # not a single regex: the single regex form was quadratic in the
    # number of download lines. G29, 2 Dec 2026.
    ("code.split_download_and_execute_remote_name_candidate", _SplitDownloadAndExecuteRemoteName()),
    # Archive extraction then execution: an archive extraction (tar -x,
    # unzip) in the same file as a later execution of a script from the
    # extracted tree — a shell running it, or the script executed
    # directly, with an optional "chmod +x" step in between. This is the
    # Evoke installer-decrypts-archive-then-runs chain from the G37
    # design §7, which the download matchers miss because extracting a
    # bundled archive is not a curl/wget download. A candidate only:
    # legitimate installers extract-then-run too, and the rule says
    # nothing about the archive's trustworthiness. Deliberately narrow:
    # the executed script must sit under the extracted tree's root —
    # the archive stem directory (tool-1.2.3/ for tool-1.2.3.tar.gz) or
    # the explicit -C/-d directory — so an extraction followed by an
    # unrelated execution, by inspection (cat/ls/tar -t), or by a
    # top-level file does not fire; tar -c/-t and unzip -l/-p/-Z are not
    # extractions; a variable -C/-d directory and an execution through
    # sh -c, source or "." are not covered; an extraction split across
    # scanned files is not a rule finding (the G37 correlation covers
    # the download half only). Implemented as a two-pass matcher
    # (_ArchiveExtractAndExecute above), not a single regex: the single
    # regex form would be quadratic in the number of extraction lines.
    # G41, 2 Dec 2026.
    ("code.archive_extract_and_execute_candidate", _ArchiveExtractAndExecute()),
    # Literal credential/token under another header name: a curl/wget
    # header (-H/--header, quoted or unquoted) whose name is not
    # Authorization or Cookie and whose value contains a known
    # secret-token shape (the same shapes as G21/G23, shared as
    # _SECRET_TOKEN_SHAPE). This closes the scope limit G23 deliberately
    # left open: the threat-model "Source → findings" row recorded
    # tokens under other header names as missed until now. A candidate
    # only: the rule flags the exfiltration shape, not a proven leak,
    # and says nothing about the destination's trustworthiness.
    # Deliberately narrow: variable references ($TOKEN, ${TOKEN}) and
    # too-short lookalikes do not fire; the Authorization/Cookie
    # exclusion is case-insensitive (HTTP header names are
    # case-insensitive), and the G23 rule's own header-name match is
    # case-insensitive too (G31), so a lowercase "authorization:"
    # header fires the G23 rule, not this one. A literal PEM marker in
    # another header also fires secret.private_key_marker; both findings
    # are candidates and both are reported. G27, 2 Dec 2026.
    ("code.credential_in_other_header_candidate", re.compile(
        r"\b(?:curl|wget)\b[^\r\n]*?(?:-H|--header)\s*=?\s*[\"']?(?!(?i:Authorization|Cookie)\s*:)[A-Za-z][A-Za-z0-9_-]*\s*:\s*[^\"'\r\n]*?" + _SECRET_TOKEN_SHAPE
    )),
)
COVERAGE = {
    "live_network_capture": "not_implemented",
    "tls_payload_inspection": "not_implemented",
    "host_runtime_and_kernel": "unknown",
    "provider_connector_traffic": "not_observed",
    "malware_execution_detection": "not_established_by_static_scan",
    "advisory_feed": "curated_snapshot_not_complete_or_live",
    "external_reporting": "disabled",
}


ADVISORY_SNAPSHOT_MAX_AGE_DAYS = 45

# G54: raised from 64 KiB. The frozen v16 manifest is 65,063 bytes, so a
# v17 manifest carrying the ten new G52-residual entries (69,662 bytes)
# cannot be read under the old bound; the corpus grows ~4 KiB per version
# and the declared maximum is 256 entries, which at current per-entry
# sizes needs ~118 KiB. The read stays bounded, single-link and
# fstat-checked; only the ceiling moves.
MAX_CORPUS_MANIFEST_BYTES = 128 * 1024
MAX_CORPUS_ENTRIES = 256
CORPUS_CATEGORIES = {"positive", "negative", "poisoned-instruction", "malformed", "resource-bound"}
CORPUS_LIMITS = (
    "Synthetic fixtures only; scores measure the shipped rules on the labeled "
    "cases in this corpus version, not production efficacy. Poisoned-instruction "
    "cases are known gaps: no shipped rule detects untrusted text as instruction."
)

# Phase-2 adapter-event harness (G19, test-only). The G7 design in
# docs/ADAPTERS.md fixes this contract: exact schema
# "bastionglass.adapter-event.v1", metadata fields only, forbidden fields
# reject the whole event, executable fields are schema violations, over-cap
# events are dropped and counted, never silently lost. The harness validates
# synthetic documents only: no adapter is wired into scan(), no CLI flag
# ingests adapter documents, no telemetry is connected, and the function
# returns aggregates alone — it retains nothing after the summary is emitted.
MAX_ADAPTER_DOCUMENT_BYTES = 64 * 1024
MAX_ADAPTER_EVENTS = 256
ADAPTER_FORBIDDEN_FIELD_THRESHOLD = 3
ADAPTER_EVENT_TYPES = {"file_observed", "finding_reported", "runtime_observed", "adapter_status"}
ADAPTER_SEVERITIES = {"info", "review_required", "unknown"}
ADAPTER_ALLOWED_EVENT_KEYS = {"observed_at", "adapter", "event_type", "path", "content_sha256", "finding_id", "severity", "count"}
# Fixed forbidden-field set, checked case-insensitively: any key that names
# executable content (ADAPTERS.md §6.2), message/session content, credentials,
# file contents beyond a hash, personal data or network payloads (ADAPTERS.md
# §7.2). A forbidden key rejects the whole event with a fixed code and is
# counted, never echoed — even when its value is null, because the field
# itself must not exist. Any other unknown key is not a forbidden field; it
# is an extra field and the whole document is rejected as malformed.
ADAPTER_FORBIDDEN_EVENT_KEYS = {
    "command", "exec", "script", "args", "env", "cwd", "shell", "url", "endpoint",
    "message", "prompt", "conversation", "session", "transcript", "body", "content",
    "token", "secret", "credentials", "password", "api_key", "apikey", "private_key",
    "cookie", "authorization", "environment",
    "file_contents", "source", "excerpt", "diff",
    "username", "email", "real_name", "device_id", "location",
    "payload", "headers", "ip", "hostname", "ip_address",
}
ADAPTER_IDENTITY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}@[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
ADAPTER_TIMESTAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)", re.ASCII)


def _snapshot_freshness(evidence_checked_on: object, today=None) -> str:
    """An audited advisory snapshot is current only while its evidence is fresh.

    The snapshot ships with the tool (no network access by design), so its
    audited versions are the latest audited set only until the evidence ages
    out; past the limit the snapshot reports itself stale instead of silently
    pinning old versions.
    """
    try:
        checked = datetime.strptime(evidence_checked_on, "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return "advisory_snapshot_date_unknown"
    today = today or datetime.now(timezone.utc).date()
    return "advisory_snapshot_stale" if (today - checked).days > ADVISORY_SNAPSHOT_MAX_AGE_DAYS else "advisory_snapshot_current"


class BoundaryError(Exception):
    """Fixed-code failure. Never include untrusted values or OS error text."""


def reject(code: str) -> None:
    raise BoundaryError(code) from None


def relative_parts(value: str) -> tuple[str, ...]:
    if not isinstance(value, str) or not value:
        reject("invalid_path")
    try:
        if len(value.encode("utf-8")) > MAX_PATH_BYTES:
            reject("invalid_path")
    except UnicodeEncodeError:
        reject("invalid_path")
    parts = value.split("/")
    if len(parts) > 12 or any(not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,100}", p) for p in parts):
        reject("invalid_path")
    if any(p.lower() in BLOCKED_NAMES or p.lower().startswith(("secret", "credential", "password")) for p in parts):
        reject("excluded_path")
    return tuple(parts)


def _directory_flags() -> int:
    if not all(hasattr(os, flag) for flag in ("O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC")) or os.open not in os.supports_dir_fd:
        reject("unsupported_platform")
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def workspace_parts(path: str) -> tuple[str, ...]:
    """Validate an explicit absolute workspace path; return its components.

    Pure check: no filesystem access. A workspace is a named directory at
    least two components deep. Under a home root it must sit at least one
    level below the account directory (/home/<user>/<workspace>), so /home
    itself and a bare home root never qualify. System roots never qualify.
    """
    if not isinstance(path, str) or not path.startswith("/") or path in ("/", "/home", "/tmp", "/workspace"):
        reject("invalid_workspace")
    parts = relative_parts(path[1:])
    # relative_parts already rejects dot components; restate the rule here so
    # the workspace boundary holds even if the component charset ever loosens.
    if any(part.startswith(".") for part in parts):
        reject("invalid_workspace")
    if parts[0] in {"proc", "sys", "dev", "etc", "root"}:
        reject("invalid_workspace")
    if len(parts) < (3 if parts[0] == "home" else 2):
        reject("invalid_workspace")
    return parts


@contextmanager
def open_workspace(path: str):
    """Open an explicit absolute workspace component-by-component without links."""
    parts = workspace_parts(path)
    fd = None
    try:
        fd = os.open("/", _directory_flags())
        for part in parts:
            child = os.open(part, _directory_flags(), dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    except OSError:
        reject("workspace_unavailable")
    finally:
        if fd is not None:
            os.close(fd)


@contextmanager
def open_project(workspace_fd: int, project: str):
    parts = relative_parts(project)
    fd = os.dup(workspace_fd)
    try:
        for part in parts:
            child = os.open(part, _directory_flags(), dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    except OSError:
        reject("project_unavailable")
    finally:
        os.close(fd)


def read_source(project_fd: int, relative: str, limit: int = MAX_FILE_BYTES, *, accounting: list[int] | None = None) -> bytes:
    parts = relative_parts(relative)
    if PurePosixPath(parts[-1]).suffix.lower() not in ALLOWED_SUFFIXES:
        reject("unsupported_file_type")
    if type(limit) is not int or not 0 <= limit <= MAX_FILE_BYTES:
        reject("invalid_read_limit")
    directory = os.dup(project_fd)
    fd = None
    try:
        for part in parts[:-1]:
            child = os.open(part, _directory_flags(), dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=directory)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            reject("non_regular_or_linked_file")
        if before.st_size > limit:
            reject("file_limit")
        chunks = []
        count = 0
        while count < limit:
            chunk = os.read(fd, min(65536, limit - count))
            if not chunk:
                break
            chunks.append(chunk)
            count += len(chunk)
            if accounting is not None:
                accounting[0] += len(chunk)
            if count > limit:
                reject("file_limit")
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            reject("file_changed_during_read")
        if count != before.st_size:
            reject("incomplete_file_read")
        return b"".join(chunks)
    except OSError:
        reject("file_unavailable")
    finally:
        if fd is not None:
            os.close(fd)
        os.close(directory)


def inspect_source(raw: bytes) -> dict:
    if not isinstance(raw, bytes) or len(raw) > MAX_FILE_BYTES:
        reject("file_limit")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        reject("unsupported_encoding")
    if "\x00" in text:
        reject("unsupported_encoding")
    findings = []
    for rule_id, pattern in RULES:
        count = sum(1 for _ in pattern.finditer(text))
        if count:
            findings.append({"rule_id": rule_id, "matches": min(count, 1000), "matches_capped": count > 1000, "classification": "candidate_requires_review"})
    return {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw), "findings": findings}


def _add_correlation_target(union, local, target):
    # All files have passed validation. Never stage an oversized file set.
    if len(union) == MAX_CORRELATION_NAMES and target not in union:
        reject("invalid_correlation")
    union.add(target)
    local.add(target)


def _correlation_rows(sources, executions, source_key):
    """Visit distinct file pairs in report order, stopping at the first overflow."""
    rows = []
    for source, targets in enumerate(sources):
        if not targets:
            continue
        for execution, runs in enumerate(executions):
            if not runs:
                continue
            count = len(targets & runs)
            if count:
                if len(rows) == MAX_CORRELATIONS:
                    return rows, True
                rows.append({source_key: source, "execution_file_index": execution,
                             "pairs": count, "classification": "candidate_requires_review"})
    return rows, False


def correlate_cross_file_download_execute(files):
    """Report download/execution pairs split across scanned files (G37).

    Design: docs/G37-DESIGN.md. The G25/G29 matchers see one scanned file
    at a time, so a download saved in one file and executed in another is
    still missed by every shipped rule. This function correlates the two
    halves across a manifest: for each file it collects the names saved by
    explicit-output downloads (curl -o/--output, wget -O/--output-document)
    and remote-name downloads (curl -O/--remote-name, plain wget), and the
    names executed in that file (a shell running the file, direct
    execution, or source/dot at a command position); a name downloaded in one
    file and executed in a different file is one candidate pair. A
    candidate only: the same filename in two unrelated scripts is the
    documented false-positive cost, and a matching name is not the same
    file — the correlation never compares bytes or hashes, never reads a
    file, makes no network call and spawns no subprocess. It is a pure
    function over caller-supplied bytes (one entry per scanned file, in
    manifest order); since G40 it is wired into scan(), which correlates
    the files it inspected and reports the block under
    `cross_file_correlations` (design §5). A pair is reported only when
    the execution file does not itself download the same name: that
    execution is already covered by the G25/G29 rules on that file, so
    the correlation only reports pairs the rules miss. Correlations
    carry file indices and a pair count only — no filenames or matching
    text are ever echoed, keeping the report redaction invariant.
    Distinct downloaded names are capped at MAX_CORRELATION_NAMES (4096);
    a manifest naming more is rejected instead of correlating.
    """
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        reject("invalid_correlation")
    total = 0
    texts = []
    for raw in files:
        if not isinstance(raw, bytes):
            reject("invalid_correlation")
        if len(raw) > MAX_FILE_BYTES:
            reject("file_limit")
        total += len(raw)
        if total > MAX_TOTAL_BYTES:
            reject("file_limit")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            reject("unsupported_encoding")
        if "\x00" in text:
            reject("unsupported_encoding")
        texts.append(text)
    sources = []
    union = set()
    for text in texts:
        names = set()
        sources.append(names)
        for match in _SPLIT_DOWNLOAD_RE.finditer(text):
            _add_correlation_target(union, names, match.group(1))
        for match in _SPLIT_DOWNLOAD_REMOTE_NAME_RE.finditer(text):
            name = _remote_name_from_url(match.group(1))
            if name is not None:
                _add_correlation_target(union, names, name)
    executions = []
    if union:
        # The execution pattern is the G25/G29 shape, built once over the
        # union of downloaded names (longest-first, as in the matchers) and
        # run over every file: a generic filename capture here would let a
        # bare shell keyword swallow the next line's real execution (the
        # direct-execution branch matches "\nsh" as an executed file named
        # "sh", consuming the keyword the shell branch needed). Sharing
        # the matchers' shape keeps the execution-target boundary and
        # source/dot command positions consistent with same-file findings.
        names = sorted(union, key=len, reverse=True)
        execution_re = re.compile(
            r"(?:\b(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?<![\w.])(?:sh|bash|zsh|dash)\s+(?:\./|/)?"
            r"|(?:^|\n|;\s*|&&\s*|\|\|\s*)(?:\./|/)?"
            r"|(?:^|\n|;\s*|&&\s*|\|\|\s*)(?:source\s+|\.\s+)(?:\./|/)?)"
            r"(?P<name>" + _execution_literals(names) + r")" + _EXECUTION_TARGET_END
        )
        for local, text in zip(sources, texts):
            # Suppress each locally sourced target for ALL sources (G40/G43).
            executions.append({m.group("name") for m in execution_re.finditer(text)} - local)
    correlations, capped = _correlation_rows(sources, executions, "download_file_index")
    return {
        "schema": "bastionglass.cross-file-correlation.v1",
        "correlations": correlations,
        "correlations_capped": capped,
        "security_verdict": "not_provided",
    }


def correlate_cross_file_archive_extract_execute(files):
    """Report extraction/execution pairs split across scanned files (G43).

    Design: docs/G43-DESIGN.md. The G41 matcher sees one scanned file
    at a time, so an archive extracted in one file and a script from the
    extracted tree executed in another is still missed by every shipped
    rule. This function correlates the two halves across a manifest:
    for each file it collects the extraction-tree roots implied by its
    archive extractions (tar -x, unzip — the archive stem directory, or
    the explicit -C/-d directory, via the same _extraction_roots helper
    the G41 rule uses), and the roots executed in that file (a shell
    running a script under a root, direct execution, or source/dot at
    a command position); a root extracted in one file and executed under
    in a different file is one candidate pair. A candidate only: the
    same root name in two unrelated scripts is the documented
    false-positive cost, and a matching root is not the same archive —
    the correlation never compares bytes or hashes, never reads a file,
    makes no network call and spawns no subprocess. It is a pure
    function over caller-supplied bytes (one entry per scanned file, in
    manifest order); it is wired into scan() since G46 (the G40-style
    wiring review in docs/G43-DESIGN.md §5/§9) as the top-level
    `cross_file_archive_correlations` key, always present. A pair is reported only when the execution
    file does not itself extract the same root: that execution is
    already covered by the G41 rule on that file, so the correlation
    only reports pairs the rules miss (the suppression the G40 wiring
    review added to the G37 correlation, adopted here from the start).
    Correlations carry file indices and a pair count only — no
    filenames or matching text are ever echoed, keeping the report
    redaction invariant. Distinct extraction roots are capped at
    MAX_CORRELATION_NAMES (4096); a manifest naming more is rejected
    instead of correlating.
    """
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        reject("invalid_correlation")
    total = 0
    texts = []
    for raw in files:
        if not isinstance(raw, bytes):
            reject("invalid_correlation")
        if len(raw) > MAX_FILE_BYTES:
            reject("file_limit")
        total += len(raw)
        if total > MAX_TOTAL_BYTES:
            reject("file_limit")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            reject("unsupported_encoding")
        if "\x00" in text:
            reject("unsupported_encoding")
        texts.append(text)
    sources = []
    union = set()
    for text in texts:
        roots = set()
        sources.append(roots)
        for match in _ARCHIVE_COMMAND_RE.finditer(text):
            for root in _extraction_roots(match.group("cmd")):
                _add_correlation_target(union, roots, root)
    executions = []
    if union:
        # The execution pattern is the G41 shape, built once over the
        # union of extraction roots (longest-first, as in the matcher)
        # and run over every file: a generic path capture here would
        # let a bare shell keyword swallow the next line's real
        # execution, the same trap the G37 correlation avoids by
        # building its pattern from the downloaded-name union. Sharing
        # the matcher's shape also shares its semantics, including the
        # exact root followed by a slash and the execution-target boundary.
        roots = sorted(union, key=len, reverse=True)
        execution_re = re.compile(
            r"(?:\b(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?<![\w.])(?:sh|bash|zsh|dash)\s+(?:\./|/)?"
            r"|(?:^|\n|;\s*|&&\s*|\|\|\s*)(?:\./|/)?"
            r"|(?:^|\n|;\s*|&&\s*|\|\|\s*)(?:source\s+|\.\s+)(?:\./|/)?)"
            r"(?P<root>" + _execution_literals(roots) + r")/"
            r"[A-Za-z0-9_][A-Za-z0-9_.\-/]*" + _EXECUTION_TARGET_END
        )
        for local, text in zip(sources, texts):
            # Suppress each locally sourced target for ALL sources (G40/G43).
            executions.append({m.group("root") for m in execution_re.finditer(text)} - local)
    correlations, capped = _correlation_rows(sources, executions, "extraction_file_index")
    return {
        "schema": "bastionglass.cross-file-archive-correlation.v1",
        "correlations": correlations,
        "correlations_capped": capped,
        "security_verdict": "not_provided",
    }


def openssl_advisory_observation(version_text: object) -> dict:
    """Bounded upstream 3.5 version review against the November–December 2026 advisories.

    Thirteen Low-severity issues across four advisories (10, 17 and 24 Nov
    plus 1 Dec 2026) all name OpenSSL 3.5.10 as the 3.5-series fix, and that
    release shipped 1 Dec 2026. The 1 Dec advisory adds one Low issue for
    3.5 (AES-SIV, CVE-2026-120666); its three Moderate issues (CVE-2026-120665,
    CVE-2026-120667, CVE-2026-123780) are 4.x-only and do not affect 3.5, so
    the highest severity fixed for 3.5 remains Low. The 3.0 fix for the
    AES-SIV issue is 3.0.24 (premium support customers); the rule still
    covers only the 3.5 series. This is a version review, not an
    exposure/backport verdict.
    """
    match = None
    if isinstance(version_text, str) and len(version_text) <= 80:
        match = re.fullmatch(
            r"OpenSSL ([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(?: [0-9]{1,2} [A-Za-z]{3} [0-9]{4})?",
            version_text,
        )
    version = tuple(map(int, match.groups())) if match else None
    status = "unknown_unparseable_version"
    if version is not None:
        status = "unknown_series_not_covered"
        if version[:2] == (3, 5):
            status = "patch_status_review_required" if version < (3, 5, 10) else "no_older_version_flag_for_this_rule"
    return {
        "component": "openssl", "observation_source": "python_ssl_linked_library",
        "observed_version": ".".join(map(str, version)) if version else "unknown",
        "advisory_id": "CVE-2026-88822, CVE-2026-88823, CVE-2026-95691, CVE-2026-95692, CVE-2026-107496, CVE-2026-35190, CVE-2026-107493, CVE-2026-124709, CVE-2026-84786, CVE-2026-107494, CVE-2026-121482, CVE-2026-84785, CVE-2026-120666", "status": status,
        "source": "https://openssl-library.org/news/secadv/20261201.txt",
        "evidence_checked_on": "2026-12-08", "snapshot_freshness": _snapshot_freshness("2026-12-08"), "covered_series": "3.5",
        "upstream_fixed_version": "3.5.10", "upstream_fixed_version_status": "released 2026-12-01", "vendor_backports": "unknown",
        # Separate upstream metadata from the released comparison and its expiry.
        "pending_advisory": {
            "checked_on": "2026-12-30",
            "announced_fixed_version": "3.5.11",
            "release_status": "announced_release_unverified",
            "scheduled_for": "2027-01-26",
            "severity": "Low",
            "sources": {
                "https://openssl-library.org/news/secadv/20261222.txt": [
                    "CVE-2026-95690", "CVE-2026-120664"],
                "https://openssl-library.org/news/secadv/20261229.txt": [
                    "CVE-2026-72896", "CVE-2026-107495", "CVE-2026-133887", "CVE-2026-136763"],
            },
            "note": "OpenSSL 3.5.10 does not address these upstream issues. "
                    "The released comparison does not assess them.",
        },
        "application_exposure": "unknown", "not_a_comprehensive_vulnerability_assessment": True,
    }


def expat_advisory_observation(version_info: object) -> dict:
    """Bounded upstream 2.x library version review against the 2.11.0 security fixes.

    libexpat 2.11.0 (released 23 Nov 2026, maintainer announcement on
    oss-sec) fixes three issues affecting through 2.10.0: CVE-2026-124317
    (overread in the unknown encoding decoder; needs use of
    `XML_SetUnknownEncodingHandler` to be affected), CVE-2026-128241
    (xmlwf symlink attack in `-d <directory>` mode — a CLI-tool issue,
    recorded separately below and not assessed by the library version),
    and CVE-2026-134703 (malformed UTF-16 content ending in isolated high
    surrogates passed to character-data and default handlers). This observes
    only the library version linked into Python's `xml.parsers.expat` — it
    never parses XML. This is a version review, not an exposure/backport
    verdict.
    """
    version = None
    if type(version_info) is tuple and len(version_info) == 3 and all(type(part) is int and 0 <= part <= 999 for part in version_info):
        version = version_info
    status = "unknown_unparseable_version"
    if version is not None:
        status = "unknown_series_not_covered"
        if version[0] == 2:
            status = "patch_status_review_required" if version < (2, 11, 0) else "no_older_version_flag_for_this_rule"
    return {
        "component": "expat", "observation_source": "python_expat_linked_library",
        "observed_version": ".".join(map(str, version)) if version else "unknown",
        "advisory_id": "CVE-2026-124317, CVE-2026-128241, CVE-2026-134703, CVE-2026-137992", "status": status,
        "source": "https://github.com/libexpat/libexpat/releases/latest",
        "evidence_checked_on": "2026-12-08", "snapshot_freshness": _snapshot_freshness("2026-12-08"), "covered_series": "2",
        "upstream_fixed_version": "2.11.0", "upstream_fixed_version_status": "released 2026-11-23",
        "unresolved_advisory_note": "CVE-2026-137992 (CVSS 4.0 8.7; affects libexpat through 2.11.0): fix merged in PR #1537 on 2026-11-30 and assigned to 2.12.0; no released fixed version verified as of 2026-12-08, so the 2.11.0 boundary is unchanged",
        "unresolved_advisory_source": "https://github.com/libexpat/libexpat/pull/1537",
        "cli_tool_note": "CVE-2026-128241 affects the xmlwf CLI tool -d <directory> mode, not the linked library; this library observation does not assess xmlwf",
        "vendor_backports": "unknown",
        "application_exposure": "unknown", "not_a_comprehensive_vulnerability_assessment": True,
    }


def sqlite_advisory_observation(version_info: object) -> dict:
    """Bounded upstream 3.x library version review against the October 2026 CVE batch.

    The 30 Oct 2026 disclosures name SQLite before 3.54.0 as affected by ten
    library issues (stack exhaustion via CTEs/COLLATE/VALUES, FTS3/FTS5
    use-after-free and heap overflow, R-Tree use-after-free, session-changeset
    code execution, WAL information disclosure, USING-clause authorization
    bypass); 3.54.0 is the upstream fixed version. This observes only the
    library version linked into Python's sqlite3 module — it never opens a
    database. CVE-2026-119586 is a CLI-shell `.recover` command injection, not
    a library issue, so it is recorded separately and is not cleared by the
    3.54.0 library boundary: the shell is affected through 3.54.1. SQLite
    3.55.0 (7 Dec) makes generated .recover output begin with .safe, but the
    vendor CVE page still describes --safe as the condition and does not name
    a fixed shell version; no fixed version is claimed here. This is a
    version review, not an exposure/backport verdict.
    """
    version = None
    if type(version_info) is tuple and len(version_info) == 3 and all(type(part) is int and 0 <= part <= 999 for part in version_info):
        version = version_info
    status = "unknown_unparseable_version"
    if version is not None:
        status = "unknown_series_not_covered"
        if version[0] == 3:
            status = "patch_status_review_required" if version < (3, 54, 0) else "no_older_version_flag_for_this_rule"
    return {
        "component": "sqlite", "observation_source": "python_sqlite3_linked_library",
        "observed_version": ".".join(map(str, version)) if version else "unknown",
        "advisory_id": "CVE-2026-119371, CVE-2026-119372, CVE-2026-119373, CVE-2026-119374, CVE-2026-119375, CVE-2026-119376, CVE-2026-119377, CVE-2026-119378, CVE-2026-119379, CVE-2026-119591", "status": status,
        "source": "https://sqlite.org/cves.html",
        "release_source": "https://sqlite.org/changes.html",
        "evidence_checked_on": "2026-12-08", "snapshot_freshness": _snapshot_freshness("2026-12-08"), "covered_series": "3",
        "upstream_fixed_version": "3.54.0",
        "cli_shell_note": "CVE-2026-119586 affects the sqlite3 CLI shell .recover command through 3.54.1; SQLite 3.55.0 makes generated .recover output begin with .safe, but upstream has not stated a fixed shell version and its CVE page still conditions safety on --safe; this library observation does not assess the shell",
        "vendor_backports": "unknown",
        "application_exposure": "unknown", "not_a_comprehensive_vulnerability_assessment": True,
    }


def runtime_observation() -> dict:
    python = tuple(sys.version_info[:3])
    expat_version = tuple(expat.version_info)
    advisories = []
    if python[:2] != (3, 12):
        python_status = "unknown_series_not_covered"
    elif python < (3, 12, 16):
        python_status = "patch_status_review_required"
    else:
        python_status = "no_older_version_flag_for_this_rule"
    advisories.append({"component": "python", "status": python_status, "source": "https://www.python.org/doc/versions/", "evidence_checked_on": "2026-12-08", "snapshot_freshness": _snapshot_freshness("2026-12-08"), "vendor_backports": "unknown", "not_a_comprehensive_vulnerability_assessment": True})
    advisories.append(expat_advisory_observation(expat_version))
    openssl = openssl_advisory_observation(getattr(ssl, "OPENSSL_VERSION", None))
    advisories.append(openssl)
    sqlite = sqlite_advisory_observation(sqlite3.sqlite_version_info)
    advisories.append(sqlite)
    return {"python": ".".join(map(str, python)), "expat": ".".join(map(str, expat_version)), "openssl": openssl["observed_version"], "sqlite": sqlite["observed_version"], "advisories": advisories}


def _correlate_scanned_files(observed, complete, correlate, schema, source_key):
    """Cross-file correlation block for a scan report (G40, G46).

    `observed` is a list of (manifest file index, raw bytes) for the files
    inspect_source accepted. `correlate` is one of the two pure
    correlation functions, `schema` its versioned schema string, and
    `source_key` the correlation entry's source-file index key
    ("download_file_index" for the G37 correlation,
    "extraction_file_index" for the G43 one). Indices in the returned
    correlations are manifest indices, not positions in `observed`: a
    file the scan could not read is excluded and the block says so
    (`partial: True`, `files_correlated` listing the manifest indices
    whose bytes were correlated — the coverage, not only the indices
    that produced a pair), instead of silently correlating over a subset. A
    correlation failure (for example more than MAX_CORRELATION_NAMES
    distinct names or roots) never fails the scan: the block reports
    `status: "not_correlated"` with the fixed reason code and empty
    correlations. The two correlations run independently over the same
    observed bytes, so one refusing never hides the other's result.
    """
    included = [index for index, _ in observed]
    block = {"schema": schema,
             "files_correlated": included, "partial": not complete,
             "security_verdict": "not_provided"}
    if not observed:
        block.update({"status": "not_correlated", "reason": "invalid_correlation",
                      "correlations": [], "correlations_capped": False})
        return block
    try:
        result = correlate([raw for _, raw in observed])
    except BoundaryError as error:
        block.update({"status": "not_correlated", "reason": str(error),
                      "correlations": [], "correlations_capped": False})
        return block
    remap = {position: index for position, index in enumerate(included)}
    correlations = [
        {source_key: remap[item[source_key]],
         "execution_file_index": remap[item["execution_file_index"]],
         "pairs": item["pairs"],
         "classification": item["classification"]}
        for item in result["correlations"]]
    block.update({"status": "correlated", "correlations": correlations,
                  "correlations_capped": result["correlations_capped"]})
    return block


def scan(workspace: str, project: str, files: list[str]) -> dict:
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES or any(not isinstance(name, str) for name in files) or len(set(files)) != len(files):
        reject("invalid_manifest")
    for name in files:
        relative_parts(name)
    report = {"schema": "bastionglass.scan.v1", "version": VERSION, "observed_at": datetime.now(timezone.utc).isoformat(), "scope": "explicit_project_file_manifest", "coverage": dict(COVERAGE), "runtime": runtime_observation(), "files": [], "complete": True, "security_verdict": "not_provided"}
    report["manifest_sha256"] = hashlib.sha256(json.dumps([project, files], separators=(",", ":")).encode()).hexdigest()
    accounting = [0]
    observed = []
    with open_workspace(workspace) as workspace_fd, open_project(workspace_fd, project) as project_fd:
        for index, name in enumerate(files):
            try:
                raw = read_source(project_fd, name, min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - accounting[0]), accounting=accounting)
                result = inspect_source(raw)
                result.update({"file_index": index, "status": "observed"})
                observed.append((index, raw))
            except BoundaryError as error:
                result = {"file_index": index, "status": "not_scanned", "reason": str(error)}
                report["complete"] = False
            report["files"].append(result)
    report["bytes_read"] = accounting[0]
    report["candidate_findings"] = sum(len(item.get("findings", [])) for item in report["files"])
    report["cross_file_correlations"] = _correlate_scanned_files(
        observed, report["complete"], correlate_cross_file_download_execute,
        "bastionglass.cross-file-correlation.v1", "download_file_index")
    report["cross_file_archive_correlations"] = _correlate_scanned_files(
        observed, report["complete"], correlate_cross_file_archive_extract_execute,
        "bastionglass.cross-file-archive-correlation.v1", "extraction_file_index")
    return report


def compare_baseline(report: dict, approved_baseline: dict) -> dict:
    """Caller supplies separately reviewed manifest/hash binding; never auto-approved."""
    if not isinstance(approved_baseline, dict) or set(approved_baseline) != {"manifest_sha256", "hashes"}:
        reject("invalid_baseline")
    approved_hashes = approved_baseline["hashes"]
    digest = approved_baseline["manifest_sha256"]
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest) or not isinstance(approved_hashes, list) or not 1 <= len(approved_hashes) <= MAX_FILES or any(not isinstance(x, str) or not re.fullmatch(r"[0-9a-f]{64}", x) for x in approved_hashes):
        reject("invalid_baseline")
    observed = report.get("files", [])
    if not report.get("complete") or report.get("manifest_sha256") != digest or len(observed) != len(approved_hashes):
        return {"status": "not_comparable", "trust": "not_established"}
    changed = [index for index, (item, digest) in enumerate(zip(observed, approved_hashes)) if item.get("sha256") != digest]
    return {"status": "changed" if changed else "hashes_match", "changed_file_indices": changed, "trust": "matching_hashes_do_not_establish_safety"}


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            reject("invalid_traffic_fixture")
        result[key] = value
    return result


def analyze_synthetic_traffic(raw: bytes) -> dict:
    """Strict aggregate-only synthetic events. Not a packet decoder or live monitor."""
    if not isinstance(raw, bytes) or len(raw) > MAX_TRAFFIC_BYTES:
        reject("invalid_traffic_fixture")
    try:
        value = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_no_duplicates, parse_constant=lambda _: reject("invalid_traffic_fixture"))
    except (ValueError, UnicodeError, RecursionError):
        reject("invalid_traffic_fixture")
    if not isinstance(value, dict) or set(value) != {"schema", "source", "events"} or value["schema"] != "bastionglass.traffic.v1" or value["source"] != "synthetic":
        reject("invalid_traffic_fixture")
    events = value["events"]
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        reject("invalid_traffic_fixture")
    totals = {"events": len(events), "bytes_in": 0, "bytes_out": 0, "plaintext_events": 0, "unapproved_destination_events": 0, "unknown_transport_events": 0}
    for event in events:
        if not isinstance(event, dict) or set(event) != {"direction", "transport", "destination_policy", "bytes"}:
            reject("invalid_traffic_fixture")
        if event["direction"] not in ("in", "out") or event["transport"] not in ("tls", "plaintext", "unknown") or event["destination_policy"] not in ("approved", "unapproved", "unknown") or type(event["bytes"]) is not int or not 0 <= event["bytes"] <= 2**30:
            reject("invalid_traffic_fixture")
        totals["bytes_" + event["direction"]] += event["bytes"]
        totals["plaintext_events"] += event["transport"] == "plaintext"
        totals["unknown_transport_events"] += event["transport"] == "unknown"
        totals["unapproved_destination_events"] += event["destination_policy"] == "unapproved"
    return {"schema": "bastionglass.traffic-summary.v1", "source": "synthetic", "totals": totals, "live_traffic_observed": False, "payloads_inspected": False, "security_verdict": "not_provided"}


def _validate_adapter_timestamp(value: object) -> None:
    """Strict UTC ISO-8601 timestamp: shape plus a real calendar date."""
    if not isinstance(value, str) or len(value) > 40 or not ADAPTER_TIMESTAMP_RE.fullmatch(value):
        reject("invalid_adapter_document")
    try:
        datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        reject("invalid_adapter_document")


def _validate_adapter_identity(value: object) -> None:
    if not isinstance(value, str) or not ADAPTER_IDENTITY_RE.fullmatch(value):
        reject("invalid_adapter_document")


def analyze_adapter_events(raw: bytes, *, source_complete: bool = True) -> dict:
    """Strict validation of a synthetic adapter-event document (G19 harness).

    Implements docs/ADAPTERS.md §6.2/§6.3/§7.3/§10 for synthetic documents
    only: exact keys, fixed enums, bounded strings, pinned adapter identity
    (every event's identity must match the document's), workspace-relative
    paths validated like scanned paths, and whole-event rejection of any
    event carrying a forbidden field. The summary carries aggregates only
    (counts, finding ids, severities) — no event content, path or timestamp
    is retained or emitted. Events past the 256 cap are counted as dropped,
    never validated, so a forbidden field in a dropped event is not counted as a
    rejection. Past the forbidden-field threshold (3 events) the adapter is
    disabled for the remainder of the run and later events are counted as
    not processed, never trusted. Any loss or incomplete source coverage
    suppresses all claim aggregates. A malformed, oversized or over-deep
    document raises the fixed ``invalid_adapter_document`` code: the adapter
    is disabled for the run and the caller reports it as such. No file is
    read or written, no network call is made, no subprocess is spawned, and
    no adapter is connected — this is a test harness, not a live collector.
    """
    if not isinstance(raw, bytes) or len(raw) > MAX_ADAPTER_DOCUMENT_BYTES:
        reject("invalid_adapter_document")
    try:
        value = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_no_duplicates, parse_constant=lambda _: reject("invalid_adapter_document"))
    except BoundaryError:
        # _no_duplicates / parse_constant reject with the traffic code; an
        # adapter duplicate or nonfinite constant is an adapter error.
        reject("invalid_adapter_document")
    except (ValueError, UnicodeError, RecursionError):
        reject("invalid_adapter_document")
    if not isinstance(value, dict) or set(value) != {"schema", "adapter", "events"} or value["schema"] != "bastionglass.adapter-event.v1":
        reject("invalid_adapter_document")
    _validate_adapter_identity(value["adapter"])
    adapter = value["adapter"]
    events = value["events"]
    if not isinstance(events, list):
        reject("invalid_adapter_document")
    dropped_over_cap = max(0, len(events) - MAX_ADAPTER_EVENTS)
    processable = events[:MAX_ADAPTER_EVENTS]
    accepted = 0
    rejected_forbidden = 0
    not_processed_after_disable = 0
    total_count = 0
    by_type = {event_type: 0 for event_type in sorted(ADAPTER_EVENT_TYPES)}
    by_severity = {severity: 0 for severity in sorted(ADAPTER_SEVERITIES)}
    finding_ids = set()
    disabled = False
    for event in processable:
        if disabled:
            not_processed_after_disable += 1
            continue
        if not isinstance(event, dict):
            reject("invalid_adapter_document")
        if any(key.lower() in ADAPTER_FORBIDDEN_EVENT_KEYS for key in event):
            rejected_forbidden += 1
            if rejected_forbidden > ADAPTER_FORBIDDEN_FIELD_THRESHOLD:
                disabled = True
            continue
        if set(event) != ADAPTER_ALLOWED_EVENT_KEYS:
            reject("invalid_adapter_document")
        _validate_adapter_timestamp(event["observed_at"])
        if event["adapter"] != adapter:
            reject("invalid_adapter_document")
        event_type, severity = event["event_type"], event["severity"]
        if (not isinstance(event_type, str) or event_type not in ADAPTER_EVENT_TYPES
                or not isinstance(severity, str) or severity not in ADAPTER_SEVERITIES):
            reject("invalid_adapter_document")
        try:
            relative_parts(event["path"])
        except BoundaryError:
            # A path outside the workspace boundary is a malformed adapter
            # document, not a scan-path error; never echo the path.
            reject("invalid_adapter_document")
        content_sha256 = event["content_sha256"]
        if content_sha256 is not None and (not isinstance(content_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", content_sha256)):
            reject("invalid_adapter_document")
        finding_id = event["finding_id"]
        if finding_id is not None:
            if not isinstance(finding_id, str) or not finding_id:
                reject("invalid_adapter_document")
            try:
                if len(finding_id.encode("utf-8")) > 128:
                    reject("invalid_adapter_document")
            except UnicodeEncodeError:
                reject("invalid_adapter_document")
        count = event["count"]
        if type(count) is not int or not 0 <= count <= 1_000_000:
            reject("invalid_adapter_document")
        accepted += 1
        total_count += count
        by_type[event_type] += 1
        by_severity[severity] += 1
        if finding_id is not None:
            finding_ids.add(finding_id)
    if disabled:
        reason = "adapter_disabled_forbidden_fields"
    elif rejected_forbidden:
        reason = "adapter_event_forbidden_field"
    elif dropped_over_cap:
        reason = "adapter_events_dropped"
    elif source_complete is not True:
        reason = "source_scan_incomplete"
    else:
        reason = "observed"
    partial = reason != "observed"
    return {
        "schema": "bastionglass.adapter-summary.v1", "source": "synthetic",
        "adapter": adapter,
        "adapter_status": "disabled_forbidden_fields" if disabled else ("incomplete" if partial else "active"),
        "partial": partial, "reason": reason,
        "events_accepted": accepted,
        "events_rejected_forbidden_field": rejected_forbidden,
        "events_dropped_over_cap": dropped_over_cap,
        "events_not_processed_after_disable": not_processed_after_disable,
        "events_by_type": None if partial else by_type,
        "events_by_severity": None if partial else by_severity,
        "finding_ids": None if partial else sorted(finding_ids),
        "total_count": None if partial else total_count,
        "live_telemetry_connected": False, "retained_after_report": False,
        "security_verdict": "not_provided",
    }


def _read_bounded_plain(path: str, limit: int, *, dir_fd: int | None = None) -> bytes:
    """Bounded no-follow read for the tool's own data files (corpus manifest/fixtures).

    The corpus is operator-supplied measurement data, not scanned project
    content; reads are still capped and never follow symlinks. The same race
    protection as `read_source` applies: regular file only, single link only,
    and a before/after `fstat` identity check so a file swapped or changed
    mid-read is rejected instead of measured. Any failure is a fixed code,
    never an OS error or the path itself.
    """
    if not isinstance(path, str) or not path or type(limit) is not int or limit <= 0:
        reject("invalid_corpus")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dir_fd)
    except (OSError, ValueError):
        reject("invalid_corpus")
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit:
            reject("invalid_corpus")
        chunks = []
        count = 0
        while count < limit:
            chunk = os.read(fd, min(65536, limit - count))
            if not chunk:
                break
            chunks.append(chunk)
            count += len(chunk)
            if count > limit:
                reject("invalid_corpus")
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            reject("invalid_corpus")
        if count != before.st_size:
            reject("invalid_corpus")
        return b"".join(chunks)
    except OSError:
        reject("invalid_corpus")
    finally:
        os.close(fd)


def _read_corpus_fixture(corpus_fd: int, name: str) -> bytes:
    directory, filename = os.path.split(name)
    try:
        with open_project(corpus_fd, "fixtures") as fixtures_fd:
            if directory:
                with open_project(fixtures_fd, directory) as nested_fd:
                    return _read_bounded_plain(filename, MAX_FILE_BYTES + 1, dir_fd=nested_fd)
            return _read_bounded_plain(filename, MAX_FILE_BYTES + 1, dir_fd=fixtures_fd)
    except BoundaryError:
        reject("invalid_corpus")


def _parse_corpus_manifest(raw: bytes) -> dict:
    """Strictly validate a corpus manifest; reject anything outside the schema."""
    try:
        value = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_no_duplicates, parse_constant=lambda _: reject("invalid_corpus"))
    except BoundaryError:
        # _no_duplicates rejects with the traffic code; a corpus duplicate is a corpus error.
        reject("invalid_corpus")
    except (ValueError, UnicodeError, RecursionError):
        reject("invalid_corpus")
    if not isinstance(value, dict) or set(value) != {"schema", "version", "entries"}:
        reject("invalid_corpus")
    if not isinstance(value["schema"], str) or not isinstance(value["version"], str):
        reject("invalid_corpus")
    if (value["schema"], value["version"]) not in {
            ("bastionglass.corpus.v1", "1"),
            ("bastionglass.corpus.v2", "2"),
            ("bastionglass.corpus.v3", "3"),
            ("bastionglass.corpus.v4", "4"),
            ("bastionglass.corpus.v5", "5"),
            ("bastionglass.corpus.v6", "6"),
            ("bastionglass.corpus.v7", "7"),
            ("bastionglass.corpus.v8", "8"),
            ("bastionglass.corpus.v9", "9"),
            ("bastionglass.corpus.v10", "10"),
            ("bastionglass.corpus.v11", "11"),
            ("bastionglass.corpus.v12", "12"),
            ("bastionglass.corpus.v13", "13"),
            ("bastionglass.corpus.v14", "14"),
            ("bastionglass.corpus.v15", "15"),
            ("bastionglass.corpus.v16", "16"),
            ("bastionglass.corpus.v17", "17"),
            ("bastionglass.corpus.v18", "18"),
            ("bastionglass.corpus.v19", "19"),
            ("bastionglass.corpus.v20", "20"),
    }:
        reject("invalid_corpus")
    entries = value["entries"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_CORPUS_ENTRIES:
        reject("invalid_corpus")
    known_rules = {rule_id for rule_id, _ in RULES}
    seen_ids = set()
    for entry in entries:
        if not isinstance(entry, dict):
            reject("invalid_corpus")
        keys = set(entry)
        if keys == {"id", "file", "category", "expected_rules", "expected_outcome", "note"}:
            entry_id, name, category, expected, outcome, note = (
                entry["id"], entry["file"], entry["category"], entry["expected_rules"], entry["expected_outcome"], entry["note"])
            if not isinstance(entry_id, str) or not entry_id or entry_id in seen_ids:
                reject("invalid_corpus")
            seen_ids.add(entry_id)
            try:
                relative_parts(name)
            except BoundaryError:
                reject("invalid_corpus")
            if not isinstance(category, str) or category not in CORPUS_CATEGORIES:
                reject("invalid_corpus")
            if (not isinstance(expected, list)
                    or any(not isinstance(rule_id, str) or rule_id not in known_rules for rule_id in expected)
                    or len(set(expected)) != len(expected)):
                reject("invalid_corpus")
            if outcome != "rules" and not (isinstance(outcome, str) and re.fullmatch(r"rejected:[a-z_]+", outcome)):
                reject("invalid_corpus")
        elif keys in ({"id", "files", "category", "expected_rules", "expected_outcome", "note"},
                    {"id", "files", "category", "expected_rules", "expected_outcome", "note", "correlation"}):
            # Multi-file entry (G39, corpus v12/v13; G45, corpus v14;
            # G49, corpus v15; G51, corpus v16; G54, corpus v17;
            # G57, corpus v18; G60, corpus v19; G63, corpus v20): the entry
            # lists the workspace files a cross-file correlation runs over
            # in manifest order. The
            # correlation is not a rule, so expected_rules must be empty
            # and the outcome is the correlation result, not a rule set.
            # Older corpus versions cannot carry this shape. A v14–v20
            # entry may name which correlation it measures in
            # "correlation" ("download_execute" for the G37 correlation,
            # "archive_extract_execute" for the G43 one); without the
            # key it measures the G37 correlation, which is the only
            # one the frozen v12/v13 entries can name.
            if value["version"] not in {"12", "13", "14", "15", "16", "17", "18", "19", "20"}:
                reject("invalid_corpus")
            if "correlation" in entry and value["version"] not in {"14", "15", "16", "17", "18", "19", "20"}:
                reject("invalid_corpus")
            if entry.get("correlation", "download_execute") not in ("download_execute", "archive_extract_execute"):
                reject("invalid_corpus")
            entry_id, names, category, expected, outcome, note = (
                entry["id"], entry["files"], entry["category"], entry["expected_rules"], entry["expected_outcome"], entry["note"])
            if not isinstance(entry_id, str) or not entry_id or entry_id in seen_ids:
                reject("invalid_corpus")
            seen_ids.add(entry_id)
            if (not isinstance(names, list) or not 2 <= len(names) <= MAX_FILES
                    or any(not isinstance(name, str) for name in names)
                    or len(set(names)) != len(names)):
                reject("invalid_corpus")
            try:
                for name in names:
                    relative_parts(name)
            except BoundaryError:
                reject("invalid_corpus")
            if not isinstance(category, str) or category not in CORPUS_CATEGORIES:
                reject("invalid_corpus")
            if expected != []:
                reject("invalid_corpus")
            if outcome not in ("correlation", "no_correlation"):
                reject("invalid_corpus")
        else:
            reject("invalid_corpus")
        if not isinstance(note, str) or len(note) > 512:
            reject("invalid_corpus")
    return value


def _rule_metrics(stats: dict) -> dict:
    """Per-rule precision/recall from counts; None where the rate is undefined."""
    result = {}
    for rule_id, counts in stats.items():
        tp, fp, fn = counts["true_positives"], counts["false_positives"], counts["false_negatives"]
        result[rule_id] = dict(counts)
        result[rule_id]["precision"] = tp / (tp + fp) if tp + fp else None
        result[rule_id]["recall"] = tp / (tp + fn) if tp + fn else None
    return result


def evaluate_corpus(corpus_dir: str) -> dict:
    """Measure the shipped rules against a labeled corpus version.

    Returns per-rule and overall precision/recall on the corpus's scannable
    entries, the list of mismatches, and the poisoned-instruction entries as
    known gaps. Fixture content is never echoed. A perfect score is a claim
    about this synthetic corpus only, never about production efficacy.
    Multi-file entries (corpus v12–v20) list the workspace files a
    cross-file correlation runs over, in manifest order; their
    precision/recall is reported under the "correlation" key for the
    G37 download correlation and under the "archive_correlation" key
    for the G43 archive-extraction correlation, and never touches the
    per-rule stats, because a correlation is not a rule. A v14–v20 entry
    names which correlation it measures; an entry without the key
    measures the G37 correlation.
    """
    if not isinstance(corpus_dir, str) or not corpus_dir:
        reject("invalid_corpus")
    try:
        corpus_fd = os.open(corpus_dir.rstrip("/") or "/", _directory_flags())
    except (OSError, ValueError):
        reject("invalid_corpus")
    try:
        return _evaluate_corpus(corpus_fd)
    finally:
        os.close(corpus_fd)


def _evaluate_corpus(corpus_fd: int) -> dict:
    manifest = _parse_corpus_manifest(
        _read_bounded_plain("manifest.json", MAX_CORPUS_MANIFEST_BYTES, dir_fd=corpus_fd)
    )
    rule_ids = [rule_id for rule_id, _ in RULES]
    stats = {rule_id: {"true_positives": 0, "false_positives": 0, "false_negatives": 0, "true_negatives": 0} for rule_id in rule_ids}
    correlation_stats = {"true_positives": 0, "false_positives": 0, "false_negatives": 0, "true_negatives": 0}
    archive_correlation_stats = {"true_positives": 0, "false_positives": 0, "false_negatives": 0, "true_negatives": 0}
    has_multifile = False
    has_archive_multifile = False
    mismatches = []
    known_gaps = []
    evaluated = 0
    for entry in manifest["entries"]:
        if "files" in entry:
            # Multi-file entry (G39 for the G37 correlation, G45 for
            # the G43 one): measure the named cross-file correlation
            # over the listed files. A rejection is a mismatch against
            # a correlation expectation, and counts as a false negative
            # (expected correlation, none observed) or a true negative
            # (expected none, none observed) — the same counting the
            # single-file path applies to rejected reads.
            kind = entry.get("correlation", "download_execute")
            stats_bucket = archive_correlation_stats if kind == "archive_extract_execute" else correlation_stats
            if kind == "archive_extract_execute":
                has_archive_multifile = True
            else:
                has_multifile = True
            correlate = (correlate_cross_file_archive_extract_execute if kind == "archive_extract_execute"
                         else correlate_cross_file_download_execute)
            try:
                raws = [_read_corpus_fixture(corpus_fd, name)
                        for name in entry["files"]]
                actual_outcome = ("correlation"
                                  if correlate(raws)["correlations"]
                                  else "no_correlation")
            except BoundaryError as error:
                actual_outcome = "rejected:" + str(error)
            expected_outcome = entry["expected_outcome"]
            match = actual_outcome == expected_outcome
            if expected_outcome == "correlation":
                if actual_outcome == "correlation":
                    stats_bucket["true_positives"] += 1
                else:
                    stats_bucket["false_negatives"] += 1
            elif actual_outcome == "correlation":
                stats_bucket["false_positives"] += 1
            else:
                stats_bucket["true_negatives"] += 1
            if not match:
                mismatches.append({
                    "id": entry["id"],
                    "expected": expected_outcome,
                    "actual": actual_outcome,
                })
        else:
            raw = _read_corpus_fixture(corpus_fd, entry["file"])
            try:
                actual_rules = sorted({finding["rule_id"] for finding in inspect_source(raw)["findings"]})
                actual_outcome = "rules"
            except BoundaryError as error:
                actual_rules = []
                actual_outcome = "rejected:" + str(error)
            expected_rules = sorted(entry["expected_rules"])
            if entry["expected_outcome"] == "rules":
                match = actual_outcome == "rules" and actual_rules == expected_rules
                for rule_id in rule_ids:
                    if rule_id in expected_rules and rule_id in actual_rules:
                        stats[rule_id]["true_positives"] += 1
                    elif rule_id in actual_rules:
                        stats[rule_id]["false_positives"] += 1
                    elif rule_id in expected_rules:
                        stats[rule_id]["false_negatives"] += 1
                    else:
                        stats[rule_id]["true_negatives"] += 1
            else:
                match = actual_outcome == entry["expected_outcome"]
            if not match:
                mismatches.append({
                    "id": entry["id"],
                    "expected": expected_rules if entry["expected_outcome"] == "rules" else entry["expected_outcome"],
                    "actual": actual_rules if actual_outcome == "rules" else actual_outcome,
                })
        if entry["category"] == "poisoned-instruction":
            known_gaps.append({"id": entry["id"], "note": entry["note"]})
        evaluated += 1
    per_rule = _rule_metrics(stats)
    totals = {key: sum(stats[rule_id][key] for rule_id in rule_ids) for key in ("true_positives", "false_positives", "false_negatives", "true_negatives")}
    overall = dict(totals)
    overall["precision"] = totals["true_positives"] / (totals["true_positives"] + totals["false_positives"]) if totals["true_positives"] + totals["false_positives"] else None
    overall["recall"] = totals["true_positives"] / (totals["true_positives"] + totals["false_negatives"]) if totals["true_positives"] + totals["false_negatives"] else None
    result = {
        "schema": "bastionglass.corpus-evaluation.v1", "corpus_version": manifest["version"],
        "entries_evaluated": evaluated, "mismatches": mismatches, "per_rule": per_rule,
        "overall": overall, "known_gaps": known_gaps, "corpus_limits": CORPUS_LIMITS,
        "security_verdict": "not_provided",
    }
    if has_multifile:
        correlation = dict(correlation_stats)
        tp, fp, fn = (correlation_stats[key] for key in ("true_positives", "false_positives", "false_negatives"))
        correlation["precision"] = tp / (tp + fp) if tp + fp else None
        correlation["recall"] = tp / (tp + fn) if tp + fn else None
        result["correlation"] = correlation
    if has_archive_multifile:
        archive_correlation = dict(archive_correlation_stats)
        tp, fp, fn = (archive_correlation_stats[key] for key in ("true_positives", "false_positives", "false_negatives"))
        archive_correlation["precision"] = tp / (tp + fp) if tp + fp else None
        archive_correlation["recall"] = tp / (tp + fn) if tp + fn else None
        result["archive_correlation"] = archive_correlation
    return result


class RedactedParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes unknown arguments, which could contain secrets.
        print(json.dumps({"schema": "bastionglass.error.v1", "status": "not_scanned", "reason": "invalid_cli_arguments"}), file=sys.stderr)
        raise SystemExit(2)


def main(argv=None) -> int:
    parser = RedactedParser(description="Read-only bounded source observations; no live traffic or automatic reports.")
    parser.add_argument("--workspace")
    parser.add_argument("--project")
    parser.add_argument("--file", action="append", dest="files")
    parser.add_argument("--evaluate-corpus")
    args = parser.parse_args(argv)
    if args.evaluate_corpus is not None:
        try:
            result = evaluate_corpus(args.evaluate_corpus)
        except BoundaryError as error:
            print(json.dumps({"schema": "bastionglass.error.v1", "status": "not_scanned", "reason": str(error)}))
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if not result["mismatches"] else 1
    if not args.workspace or not args.project or not args.files:
        parser.error("missing scan arguments")
    try:
        report = scan(args.workspace, args.project, args.files)
    except BoundaryError as error:
        print(json.dumps({"schema": "bastionglass.error.v1", "status": "not_scanned", "reason": str(error)}))
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    runtime_review = any(item["status"] == "patch_status_review_required" or item.get("snapshot_freshness") == "advisory_snapshot_stale" for item in report["runtime"]["advisories"])
    return 0 if report["complete"] and not report["candidate_findings"] and not report["cross_file_correlations"]["correlations"] and not report["cross_file_archive_correlations"]["correlations"] and not runtime_review else 1


if __name__ == "__main__":
    raise SystemExit(main())
