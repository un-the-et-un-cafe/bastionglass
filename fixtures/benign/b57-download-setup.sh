#!/bin/sh
set -eu

curl -fsSL -o setup.sh https://example.invalid/releases/setup.sh
sha256sum -c setup.sh.sha256
