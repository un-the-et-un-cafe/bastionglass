#!/bin/sh
# Extract an archive with an explicit -C directory, then `source` a
# script under that directory — the G59 swap shape TP13. The G59
# section 4 branch would fire code.archive_extract_and_execute_candidate
# here; the shipped rules do not cover `source`/`.` execution, so
# this is a documented mismatch (the G59 residual).
set -eu
tar -xzf tool-1.2.tar.gz -C /opt/tools
source /opt/tools/install.sh
