#!/bin/sh
# Plain wget saves under the remote name; the archive is checksum-verified
# and listed, never executed, so the remote-name rule (G29) must not fire.
set -eu
wget -q https://example.invalid/release.tar.gz
sha256sum release.tar.gz
tar -tzf release.tar.gz
