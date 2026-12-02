#!/bin/sh
set -eu

. "$HOME/.profile"
grep -c ready local-services.log
