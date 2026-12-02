#!/bin/sh
# Synthetic fixture: a too-short sk- lookalike in an Authorization header.
curl -s -H "Authorization: Bearer sk-abc" https://example.invalid/api
