#!/bin/sh
# Synthetic fixture: curl -O remote-name download over ftp:// from a host-only URL (no usable local name), then a file run.
curl -O ftp://example.invalid
sh setup.sh
