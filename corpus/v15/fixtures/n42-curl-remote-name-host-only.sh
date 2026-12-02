#!/bin/sh
# Synthetic fixture: curl -O download from a host-only URL (no usable local name), then a file run.
curl -O https://example.invalid
sh setup.sh
