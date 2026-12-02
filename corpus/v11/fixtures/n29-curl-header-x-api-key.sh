#!/bin/sh
# Synthetic fixture: a literal token under an X-Api-Key header, not Authorization/Cookie.
curl -s -H "X-Api-Key: ghp_syntheticToken0123456789" https://example.invalid/api
