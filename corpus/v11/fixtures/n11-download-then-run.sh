#!/bin/sh
# Synthetic fixture: download to a file, then run the file separately.
curl -sSL -o setup.sh https://example.invalid/setup.sh
sh setup.sh
