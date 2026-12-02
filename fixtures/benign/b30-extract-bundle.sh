#!/bin/sh
# Extract a zip bundle; a second script (b31) inspects the extracted
# tree. Nothing is executed here, so the archive-extraction rule (G41)
# must not fire.
set -eu
unzip bundle.zip
ls bundle/
