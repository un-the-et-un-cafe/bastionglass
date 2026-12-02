#!/bin/sh
# Extract an archive, then `source` a script from the extracted tree
# — the G59 swap shape TP11. The G59 section 4 branch would fire
# code.archive_extract_and_execute_candidate here; the shipped rules
# do not cover `source`/`.` execution, so this is a documented
# mismatch (the G59 residual).
set -eu
tar -xzf tool-1.2.tar.gz
source tool-1.2/install.sh
