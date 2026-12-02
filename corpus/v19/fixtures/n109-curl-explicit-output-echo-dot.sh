#!/bin/sh
# Download setup.sh, then `echo . setup.sh` — the G59 swap shape
# TN8. The dot sits mid-line after `echo`, not at a command
# position, so nothing fires here, under the shipped rules or under
# the G59 section 4 branch.
set -eu
curl -o setup.sh https://example.invalid/setup.sh
echo . setup.sh
