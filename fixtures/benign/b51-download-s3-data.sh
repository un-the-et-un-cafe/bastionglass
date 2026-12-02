#!/bin/sh
# Download a data file over s3:// under its remote name; analysis runs
# in a second script (b52) with a local tool. The data file itself is
# never executed, so the remote-name rule (G29, widened to non-http(s)
# schemes by G56) must not fire here.
set -eu
curl -fsSL -O s3://bucket.example.invalid/archive/events.json
ls -l events.json
