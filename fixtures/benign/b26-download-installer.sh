#!/bin/sh
# Download an installer under its remote name; a second script (b27)
# inspects it first. Nothing is executed here, so the remote-name
# split-download-and-execute rule (G29) must not fire.
set -eu
curl -fsSL -O https://example.invalid/installer.sh
ls -l installer.sh
