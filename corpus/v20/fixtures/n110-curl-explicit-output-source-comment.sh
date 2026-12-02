#!/bin/sh
# Download setup.sh, then a comment mentioning the source — the G59
# swap shape TN9. A comment carries no shell keyword, so nothing
# fires here, under the shipped rules or under the G59 section 4
# branch.
set -eu
curl -o setup.sh https://example.invalid/setup.sh
# source setup.sh
