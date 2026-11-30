#!/bin/sh
# Decode a base64-encoded certificate bundle into a PEM file.
# The decoded material is written to a file and never executed.
set -eu
base64 -d cert-bundle.b64 > cert-bundle.pem
openssl x509 -in cert-bundle.pem -noout -subject
