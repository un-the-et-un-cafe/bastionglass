#!/bin/sh
# Synthetic fixture: a download followed by inspection of the file, not execution.
curl -o setup.sh https://example.invalid/setup.sh
cat setup.sh
