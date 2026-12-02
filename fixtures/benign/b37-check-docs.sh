#!/bin/sh
# Check the docs extracted by b36 with local tools only: count lines,
# grep a version string, copy the licence aside. The extracted files
# are arguments to local tools, never executed — so the cross-file
# archive correlation (G43) must not pair this file with b36.
set -eu
wc -l docs-1.4/README.md
grep -n "version" docs-1.4/CHANGELOG.md
cp docs-1.4/LICENSE.txt /tmp/
