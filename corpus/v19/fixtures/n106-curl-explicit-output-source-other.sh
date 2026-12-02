#!/bin/sh
# Download setup.sh, then `source` a different file — the G59 swap
# shape TN5. The sourced name is not the downloaded name, so nothing
# fires here, under the shipped rules or under the G59 section 4
# branch.
set -eu
curl -o setup.sh https://example.invalid/setup.sh
source other.sh
