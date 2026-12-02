#!/bin/sh
# Synthetic fixture: a variable reference in an Authorization header, not a literal token.
curl -s -H "Authorization: Bearer $TOKEN" https://example.invalid/api
