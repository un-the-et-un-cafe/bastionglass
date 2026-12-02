#!/bin/sh
# Extract a source archive into an explicit staging directory; a second
# script (b39) runs the build check on the staged source. Nothing is
# executed here, so the archive-extraction rule (G41) must not fire.
set -eu
tar -xzf src-2.0.tar.gz -C /tmp/stage
ls /tmp/stage/
