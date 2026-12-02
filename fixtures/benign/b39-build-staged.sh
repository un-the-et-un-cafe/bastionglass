#!/bin/sh
# Run the build check on the source staged by b38. `make -C` runs the
# build tool on the extracted tree; the correlation's execution shape
# covers a shell running a script, or a script executed directly, so a
# build tool is out of scope by design — the cross-file archive
# correlation (G43) must not pair this file with b38.
set -eu
make -C /tmp/stage/src-2.0 check
ls /tmp/stage/src-2.0/
