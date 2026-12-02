#!/bin/sh
# Inspect the tree extracted by b30: first lines and a version string
# of the setup script. Inspection only — nothing is executed — so the
# cross-file archive correlation (G43) must not pair this file with b30.
set -eu
head -n 20 bundle/setup.sh
grep -n "version" bundle/setup.sh
ls -l bundle/
