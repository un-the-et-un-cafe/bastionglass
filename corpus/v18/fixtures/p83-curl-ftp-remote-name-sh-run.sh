#!/bin/sh
# Synthetic fixture: curl -O remote-name download over ftp://, then the same file run with sh.
curl -O ftp://example.invalid/setup.sh
sh setup.sh
