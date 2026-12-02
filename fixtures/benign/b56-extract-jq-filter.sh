#!/bin/sh
set -eu

tar -xzf app-3.0.tar.gz
jq . app-3.0/data.json
