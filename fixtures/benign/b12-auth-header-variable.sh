#!/bin/sh
# Diagnostics probe: the Authorization and Cookie headers carry variable
# references, never a literal token shape, so the header-or-URL rule (G23)
# must not fire.
set -eu
curl -fsSL -H "Authorization: Bearer $API_TOKEN" https://api.example.invalid/v1/status
curl -fsSL -H "Cookie: session=$SESSION_ID" https://api.example.invalid/v1/status
