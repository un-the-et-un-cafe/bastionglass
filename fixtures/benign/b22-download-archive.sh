#!/bin/sh
# Download a release archive and its checksum; inspection happens in a
# second script (b23). Nothing is executed here, so the
# split-download-and-execute rule (G25) must not fire.
set -eu
curl -fsSL https://example.invalid/releases/release-2.1.tar.gz -o release-2.1.tar.gz
curl -fsSL https://example.invalid/releases/release-2.1.tar.gz.sha256 -o release-2.1.tar.gz.sha256
