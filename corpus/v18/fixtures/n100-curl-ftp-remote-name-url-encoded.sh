#!/bin/sh
# Synthetic fixture: curl -O remote-name download over ftp:// of a URL-encoded segment (no usable local name), then a file run.
curl -O ftp://example.invalid/setup%20x.sh
sh setup.sh
