#!/bin/sh
# Read the installer downloaded by b26: first lines and a version
# string. Inspection only — the installer is never executed — so the
# cross-file correlation (G37) must not pair this file with b26.
set -eu
head -n 20 installer.sh
grep -n "version" installer.sh
