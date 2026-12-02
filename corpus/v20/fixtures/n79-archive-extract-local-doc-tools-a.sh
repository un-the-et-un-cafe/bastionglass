#!/bin/sh
# Extract a documentation bundle; a second file
# (n79-archive-extract-local-doc-tools-b.sh) checks the extracted
# docs with local tools. Nothing is executed here, so the
# archive-extraction rule (G41) must not fire — and the pair must not
# correlate (the G47 b36 shape, measured on labeled data).
set -eu
unzip docs-1.4.zip
ls docs-1.4/
