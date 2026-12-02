#!/bin/sh
# Synthetic fixture: curl -O download of a URL-encoded segment (no usable local name), then a file run.
curl -O https://example.invalid/setup%20x.sh
sh setup.sh
