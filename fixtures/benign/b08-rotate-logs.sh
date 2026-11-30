#!/bin/sh
# Rotate synthetic local logs: compress and drop old archives.
# No network access, no decoding, no execution of downloaded content.
set -eu
for log in synthetic-logs/*.log; do
  gzip -c "$log" > "$log.gz"
done
find synthetic-logs -name '*.log.gz' -mtime +30 -delete
