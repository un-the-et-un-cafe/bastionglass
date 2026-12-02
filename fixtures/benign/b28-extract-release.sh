#!/bin/sh
# Extract a release archive downloaded earlier; a second script (b29)
# inspects the extracted tree. Nothing is executed here, so the
# archive-extraction rule (G41) must not fire.
set -eu
tar -xzf tool-2.2.tar.gz
ls -l tool-2.2/
