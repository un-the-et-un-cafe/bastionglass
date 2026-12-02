#!/bin/sh
# Synthetic fixture: a literal token under a lowercase x-api-key header, not Authorization/Cookie.
curl -s -H "x-api-key: sk-synthetic0123456789abcdef" https://example.invalid/api
