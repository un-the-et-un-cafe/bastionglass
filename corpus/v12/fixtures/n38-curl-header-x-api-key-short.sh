#!/bin/sh
# Synthetic fixture: a too-short token lookalike under an X-Api-Key header.
curl -s -H "X-Api-Key: sk-abc" https://example.invalid/api
