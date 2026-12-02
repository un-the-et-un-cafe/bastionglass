#!/bin/sh
# Synthetic fixture: a literal token under an X-Api-Key header.
curl -s -H "X-Api-Key: sk-synthetic0123456789abcdef" https://example.invalid/api
