#!/bin/sh
# Download setup.sh in one file; a second file (n115-...-b.sh)
# sources a startup file instead — the G59 cross-file shape X3. The
# sourced file is not the downloaded name, so the files must not
# pair, under the shipped correlation or under the G59 section 4
# branch.
set -eu
curl -o setup.sh https://example.invalid/setup.sh
