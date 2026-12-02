#!/bin/sh
# Synthetic fixture: curl -O remote-name download over ftp:// from a URL with a trailing slash (no usable local name), then a file run.
curl -O ftp://example.invalid/
sh setup.sh
