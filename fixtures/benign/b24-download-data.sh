#!/bin/sh
# Plain wget saves a data file under its remote name; analysis runs in a
# second script (b25) with a local tool. The data file itself is never
# executed, so the remote-name rule (G29) must not fire here.
set -eu
wget -q https://example.invalid/data/report.csv
ls -l report.csv
