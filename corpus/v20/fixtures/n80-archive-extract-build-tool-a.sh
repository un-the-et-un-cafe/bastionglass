#!/bin/sh
# Extract a source archive into an explicit staging directory; a
# second file (n80-archive-extract-build-tool-b.sh) runs the build
# check on the staged source. Nothing is executed here, so the
# archive-extraction rule (G41) must not fire — and the pair must not
# correlate (the G47 b38 shape, measured on labeled data).
set -eu
tar -xzf src-2.0.tar.gz -C /tmp/stage
ls /tmp/stage/
