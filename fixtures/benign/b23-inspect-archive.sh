#!/bin/sh
# Inspect the archive downloaded by b22: verify its checksum and list
# its contents. Inspection only — the archive is never executed — so the
# cross-file correlation (G37) must not pair this file with b22.
set -eu
sha256sum -c release-2.1.tar.gz.sha256
tar -tzf release-2.1.tar.gz
