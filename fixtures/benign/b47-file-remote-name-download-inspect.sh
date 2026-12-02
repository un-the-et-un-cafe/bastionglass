#!/bin/sh
# Remote-name download over file://, then only inspect it: first lines
# and a line count. The file is read, never executed, so the remote-name
# split-download-and-execute rule (G29, widened to non-http(s) schemes
# by G56) must not fire.
set -eu
curl -fsSL --remote-name file:///srv/releases/data-2.0.csv
head -n 5 data-2.0.csv
wc -l data-2.0.csv
