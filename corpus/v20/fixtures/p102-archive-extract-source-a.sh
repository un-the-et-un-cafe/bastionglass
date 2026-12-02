#!/bin/sh
# Extract an archive in one file; a second file (p102-...-b.sh)
# sources a script from the extracted tree — the G59 cross-file shape
# X2. The G59 section 4 branch would pair the files under the G43
# correlation; the shipped correlation does not cover `source`/`.`
# execution, so this is a documented mismatch (the G59 residual).
set -eu
tar -xzf tool-1.2.tar.gz
