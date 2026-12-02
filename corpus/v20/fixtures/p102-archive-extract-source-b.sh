#!/bin/sh
# Source a script from the tree p102-...-a.sh extracted — the G59
# cross-file shape X2 (see the -a file). The G59 section 4 branch
# would pair the files under the G43 correlation; the shipped
# correlation does not cover `source`/`.` execution, so this is a
# documented mismatch (the G59 residual).
set -eu
source tool-1.2/install.sh
