#!/bin/sh
# Download setup.sh in one file; a second file (n116-...-b.sh)
# downloads AND sources the same name — the G59 cross-file shape X4.
# The G40 suppression applies: no pair when the execution file
# downloads the name itself, so the files must not pair.
set -eu
curl -o setup.sh https://example.invalid/setup.sh
