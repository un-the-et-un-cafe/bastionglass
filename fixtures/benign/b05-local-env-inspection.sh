#!/bin/sh
# Local environment inspection only: values are filtered on this
# machine and never sent to a network tool.
set -eu
env | grep '^PATH='
printenv HOME
cat .env | head -n 5
