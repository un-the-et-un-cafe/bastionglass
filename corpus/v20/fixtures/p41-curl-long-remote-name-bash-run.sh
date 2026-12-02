#!/bin/sh
# Synthetic fixture: curl --remote-name download, then the same file run with bash.
curl --remote-name https://example.invalid/setup.sh
bash setup.sh
