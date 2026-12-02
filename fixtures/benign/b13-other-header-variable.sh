#!/bin/sh
# Test probe: tokens under other header names are variable references,
# never literal shapes, so the other-header rule (G27) must not fire.
set -eu
curl -fsSL -H "X-Api-Key: $API_KEY" https://api.example.invalid/v1/health
curl -fsSL -H "X-Custom-Auth: $CUSTOM_TOKEN" https://api.example.invalid/v1/health
