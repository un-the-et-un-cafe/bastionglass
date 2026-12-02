#!/bin/sh
# Synthetic fixture: curl piped to jq for parsing, not a shell.
curl -s https://example.invalid/api | jq .
