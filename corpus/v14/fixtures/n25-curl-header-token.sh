#!/bin/sh
# Synthetic fixture: a literal token in an Authorization header, not in data.
curl -s -H "Authorization: Bearer sk-synthetic-token-0000000000000000" https://example.invalid/api
