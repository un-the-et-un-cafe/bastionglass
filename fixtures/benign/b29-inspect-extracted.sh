#!/bin/sh
# Inspect the tree extracted by b28: checksum and first lines of the
# install script, plus a version string. Inspection only — nothing is
# executed — so the cross-file archive correlation (G43) must not pair
# this file with b28.
set -eu
sha256sum tool-2.2/install.sh
head -n 20 tool-2.2/install.sh
grep -n "version" tool-2.2/install.sh
