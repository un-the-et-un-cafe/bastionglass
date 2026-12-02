#!/bin/sh
# Synthetic fixture: a literal sk- token in an Authorization header.
curl -s -H "Authorization: Bearer sk-synthetic0123456789" https://example.invalid/api
