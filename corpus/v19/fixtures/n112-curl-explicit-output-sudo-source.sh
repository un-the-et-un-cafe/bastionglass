#!/bin/sh
# Download setup.sh, then `sudo source setup.sh` — the G59 swap
# shape TN11. `source` is a shell builtin, so `sudo source` is not
# a real shell shape; nothing fires here, under the shipped rules or
# under the G59 section 4 branch.
set -eu
curl -o setup.sh https://example.invalid/setup.sh
sudo source setup.sh
