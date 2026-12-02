#!/bin/sh
# Synthetic fixture: curl -O download of a quoted URL with a query string, then the same file run with sh.
curl -O "https://example.invalid/tool.sh?version=2"
sh tool.sh
