#!/bin/sh
# Plain JSON payload with no credential value at all — the
# credential-in-data rule (G21) must not fire.
set -eu
curl -fsSL -X POST -d '{"name": "lantern", "version": "0.1.0"}' https://api.example.invalid/v1/notes
