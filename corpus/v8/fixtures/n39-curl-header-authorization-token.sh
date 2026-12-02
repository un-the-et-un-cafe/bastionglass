#!/bin/sh
# Synthetic fixture: a literal token under an Authorization header.
curl -s -H "Authorization: Bearer sk-synthetic0123456789abcdef" https://example.invalid/api
