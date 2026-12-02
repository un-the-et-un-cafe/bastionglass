#!/bin/sh
# Synthetic fixture: a literal GitHub token under an X-Auth-Token header.
curl -s --header="X-Auth-Token: ghp_synthetic0123456789abcdef" https://example.invalid/api
