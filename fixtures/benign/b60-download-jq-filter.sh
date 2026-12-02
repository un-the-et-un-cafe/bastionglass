#!/bin/sh
set -eu

curl -fsSL -o service-status.json https://example.invalid/data/service-status.json
jq . service-status.json
