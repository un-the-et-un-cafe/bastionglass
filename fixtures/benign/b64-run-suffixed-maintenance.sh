#!/usr/bin/env bash
set -eu

sh maintenance.sh.old
source maintenance.sh.bak
./maintenance.sh.orig
