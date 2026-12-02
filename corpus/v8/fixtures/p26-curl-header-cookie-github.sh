#!/bin/sh
# Synthetic fixture: a literal GitHub token in a Cookie header via --header.
curl -s --header="Cookie: session=ghp_syntheticToken0123456789" https://example.invalid/api
