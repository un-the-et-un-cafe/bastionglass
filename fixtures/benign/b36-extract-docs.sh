#!/bin/sh
# Extract a documentation bundle; a second script (b37) checks the
# extracted docs with local tools. Nothing is executed here, so the
# archive-extraction rule (G41) must not fire.
set -eu
unzip docs-1.4.zip
ls docs-1.4/
