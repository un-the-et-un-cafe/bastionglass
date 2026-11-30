#!/bin/sh
# Download an installer to a file first, then run it as a separate step.
# Deliberate scope limit (corpus n11): the pipe-to-shell rule fires only
# on a direct pipe, so this shape is NOT flagged — it is recorded here
# as a benign-regression case, not as a claim that download-then-run is safe.
set -eu
curl -fsSL https://example.invalid/installer.sh -o installer.sh
sh installer.sh
