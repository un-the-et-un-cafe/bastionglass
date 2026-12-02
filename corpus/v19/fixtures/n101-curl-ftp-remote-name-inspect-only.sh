#!/bin/sh
# Synthetic fixture: curl -O remote-name download over ftp://, then inspection only — listing the file is not execution.
curl -O ftp://example.invalid/setup.sh
cat setup.sh
