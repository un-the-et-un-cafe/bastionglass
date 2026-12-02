#!/bin/sh
# `source config.env` with no download at all — the G59 swap shape
# TN3. Sourcing a bundled local file is out of scope for the
# download/extract-scoped rules, so nothing fires here.
set -eu
source config.env
