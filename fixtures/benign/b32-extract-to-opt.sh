#!/bin/sh
# Extract a release archive into an explicit directory; a second script
# (b33) verifies the extracted tree. Nothing is executed here, so the
# archive-extraction rule (G41) must not fire.
set -eu
tar -xzf tool.tar.gz -C /opt/tools
ls /opt/tools/
