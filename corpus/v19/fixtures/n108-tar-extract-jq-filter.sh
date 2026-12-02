#!/bin/sh
# Extract an archive, then run `jq .` on a file from the extracted
# tree — the G59 swap shape TN7. The `.` is jq's filter, not a
# source: it follows `jq`, not a line start or separator, so the
# command-position anchor keeps it silent, under the shipped rules
# and under the G59 section 4 branch.
set -eu
tar -xzf app-3.0.tar.gz
jq . app-3.0/data.json
