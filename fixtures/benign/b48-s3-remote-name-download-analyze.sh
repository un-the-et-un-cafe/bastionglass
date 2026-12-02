#!/bin/sh
# Remote-name download over s3://, then run local tools on the data:
# pretty-print it and query it. The downloaded file is an argument to
# local tools, never executed, so the remote-name
# split-download-and-execute rule (G29, widened to non-http(s) schemes
# by G56) must not fire.
set -eu
curl -fsSL -O s3://bucket.example.invalid/archive/metrics.json
python3 -m json.tool metrics.json
jq . metrics.json
