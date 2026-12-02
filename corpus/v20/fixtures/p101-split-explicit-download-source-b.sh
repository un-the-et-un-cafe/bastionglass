#!/bin/sh
# Source the file p101-...-a.sh downloaded — the G59 cross-file
# shape X1 (see the -a file). The G59 section 4 branch would pair
# the files under the G37 correlation; the shipped correlation does
# not cover `source`/`.` execution, so this is a documented mismatch
# (the G59 residual).
set -eu
source setup.sh
