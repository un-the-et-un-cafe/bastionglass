#!/bin/sh
# Analyse the data downloaded by b51 with a local tool. The tool is a
# local file, not the downloaded one, so the cross-file correlation
# (G37) must not pair this file with b51.
set -eu
python3 analyze.py events.json
