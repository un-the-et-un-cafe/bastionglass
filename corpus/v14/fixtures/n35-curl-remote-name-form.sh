#!/bin/sh
# Synthetic fixture: curl -O remote-name form (the local name comes from the URL, not the command), then the file run.
curl -O https://example.invalid/setup.sh
sh setup.sh
