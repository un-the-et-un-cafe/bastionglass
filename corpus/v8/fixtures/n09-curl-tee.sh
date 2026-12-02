#!/bin/sh
# Synthetic fixture: curl piped to tee (saved to a file), not executed.
curl -s https://example.invalid/file | tee setup.sh
