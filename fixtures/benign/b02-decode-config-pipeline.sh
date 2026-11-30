#!/bin/sh
# Decode a base64-encoded config file, then filter it locally.
# Nothing decoded here is executed: the output goes to grep and jq only.
set -eu
base64 -d app-config.b64 | grep '^log_level='
openssl base64 -d -in app-config.b64 | jq .
