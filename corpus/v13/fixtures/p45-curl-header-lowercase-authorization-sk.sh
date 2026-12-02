#!/bin/sh
# Synthetic fixture: a literal sk- token under a lowercase authorization header.
curl -s -H "authorization: Bearer sk-synthetic0123456789abcdef" https://example.invalid/api
