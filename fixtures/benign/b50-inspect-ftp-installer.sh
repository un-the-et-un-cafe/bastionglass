#!/bin/sh
# Read the installer downloaded by b49: first lines and a version
# string. Inspection only — the installer is never executed — so the
# cross-file correlation (G37) must not pair this file with b49.
set -eu
head -n 20 setup-2.0.sh
grep -n "version" setup-2.0.sh
