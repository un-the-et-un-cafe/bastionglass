#!/bin/sh
# Run the build check on the source staged by
# n80-archive-extract-build-tool-a.sh. `make -C` runs the build tool
# on the extracted tree; the correlation's execution shape covers a
# shell running a script, or a script executed directly, so a build
# tool is out of scope by design — the cross-file archive correlation
# (G43) must not pair this file with the extraction file (the G47 b39
# shape, measured on labeled data).
set -eu
make -C /tmp/stage/src-2.0 check
ls /tmp/stage/src-2.0/
