#!/bin/sh
# An unrelated download next to `source ~/.bashrc` — the G59 swap
# shape TN1. The sourced file is a shell startup file, not a name
# this file downloaded, so nothing fires here, under the shipped
# rules or under the G59 section 4 branch.
set -eu
curl -o report.tar.gz https://example.invalid/report.tar.gz
source ~/.bashrc
