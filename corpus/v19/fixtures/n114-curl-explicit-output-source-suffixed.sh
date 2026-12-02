#!/bin/sh
# Download setup.sh, then `source setup.sh.old` — the G59 swap shape
# TN13. Silent under the shipped rules; the shared `\b` prefix
# narrowness means the G59 section 4 branch WOULD fire here, so
# this entry pins the sharp edge a future adoption must handle.
set -eu
curl -o setup.sh https://example.invalid/setup.sh
source setup.sh.old
