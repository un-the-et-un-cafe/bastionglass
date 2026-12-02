#!/bin/sh
# Synthetic fixture: curl -O remote-name download, then the same file run with sh.
curl -O https://example.invalid/install.sh
sh install.sh
