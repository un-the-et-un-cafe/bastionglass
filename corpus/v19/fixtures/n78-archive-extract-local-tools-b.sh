#!/bin/sh
# Analyse the data extracted by
# n78-archive-extract-local-tools-a.sh with local tools only:
# pretty-print the config, query the data file, grep a version string.
# The extracted files are arguments to local tools, never executed —
# so the cross-file archive correlation (G43) must not pair this file
# with the extraction file (the G47 b35 shape, measured on labeled
# data).
set -eu
python3 -m json.tool app-3.0/config.json
jq . app-3.0/data.json
grep -n "version" app-3.0/config.json
