#!/bin/sh
# Diagnostics headers with plain non-token values (a request id, an accept
# type) — no literal token shape anywhere, so no header rule fires.
set -eu
curl -fsSL -H "X-Request-Id: req-20261202-001" -H "Accept: application/json" https://api.example.invalid/v1/ping
