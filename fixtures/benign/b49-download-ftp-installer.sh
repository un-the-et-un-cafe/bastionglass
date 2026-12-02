#!/bin/sh
# Download an installer over ftp:// under its remote name; a second
# script (b50) inspects it first. Nothing is executed here, so the
# remote-name split-download-and-execute rule (G29, widened to
# non-http(s) schemes by G56) must not fire.
set -eu
curl -fsSL -O ftp://ftp.example.invalid/pub/setup-2.0.sh
ls -l setup-2.0.sh
