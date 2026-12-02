#!/bin/sh
# Download a report over file:// under its remote name; a second script
# (b54) inspects it first. Nothing is executed here, so the remote-name
# split-download-and-execute rule (G29, widened to non-http(s) schemes
# by G56) must not fire.
set -eu
curl -fsSL --remote-name file:///srv/releases/report-2.1.csv
ls -l report-2.1.csv
