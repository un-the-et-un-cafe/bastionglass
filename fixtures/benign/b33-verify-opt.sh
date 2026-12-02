#!/bin/sh
# Verify the tree extracted by b32 into /opt/tools: checksum and first
# lines of the install script. Inspection only — nothing is executed —
# so the cross-file archive correlation (G43) must not pair this file
# with b32.
set -eu
sha256sum /opt/tools/install.sh
head -n 20 /opt/tools/install.sh
