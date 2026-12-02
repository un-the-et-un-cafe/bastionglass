#!/bin/sh
# Synthetic fixture: a variable reference under a lowercase authorization header, not a literal token.
curl -s -H "authorization: Bearer $TOKEN" https://example.invalid/api
