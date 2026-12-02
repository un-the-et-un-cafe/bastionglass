#!/bin/sh
# An unrelated download next to `. /etc/profile` — the G59 swap
# shape TN2. The sourced file is a profile script, not a name this
# file downloaded, so nothing fires here, under the shipped rules or
# under the G59 section 4 branch.
set -eu
curl -o report.tar.gz https://example.invalid/report.tar.gz
. /etc/profile
