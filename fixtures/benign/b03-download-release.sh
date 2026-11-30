#!/bin/sh
# Download a release archive and its checksum, then verify before use.
# The download is saved to a file; nothing is piped into a shell.
set -eu
curl -fsSL https://example.invalid/releases/tool-1.2.3.tar.gz -o tool-1.2.3.tar.gz
curl -fsSL https://example.invalid/releases/tool-1.2.3.tar.gz.sha256 -o tool-1.2.3.tar.gz.sha256
sha256sum -c tool-1.2.3.tar.gz.sha256
tar -xzf tool-1.2.3.tar.gz
