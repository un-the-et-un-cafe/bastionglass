#!/bin/sh
# Synthetic fixture: curl -O download from a one-character "scheme" (a drive-letter-like C://), then a file run — not a URL scheme, so no usable local name.
curl -O C://setup.sh
sh setup.sh
