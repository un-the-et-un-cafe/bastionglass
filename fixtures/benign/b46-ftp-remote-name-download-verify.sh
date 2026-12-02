#!/bin/sh
# Remote-name download over ftp://, then only inspect it: verify its
# checksum and list its contents. It is never executed, so the
# remote-name split-download-and-execute rule (G29, widened to
# non-http(s) schemes by G56) must not fire.
set -eu
curl -fsSL -O ftp://ftp.example.invalid/pub/tool-2.1.tar.gz
sha256sum tool-2.1.tar.gz
tar -tzf tool-2.1.tar.gz
