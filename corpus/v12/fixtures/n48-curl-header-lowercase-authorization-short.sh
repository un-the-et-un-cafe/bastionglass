#!/bin/sh
# Synthetic fixture: a too-short sk- lookalike under a lowercase authorization header.
curl -s -H "authorization: Bearer sk-abc" https://example.invalid/api
