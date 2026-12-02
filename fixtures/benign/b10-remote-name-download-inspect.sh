#!/bin/sh
# Download a release archive under its remote name, then only inspect it:
# list its contents and verify its checksum. It is never executed, so the
# remote-name split-download-and-execute rule (G29) must not fire.
set -eu
curl -fsSL -O https://example.invalid/tool-1.2.3.tar.gz
tar -tzf tool-1.2.3.tar.gz
sha256sum tool-1.2.3.tar.gz
