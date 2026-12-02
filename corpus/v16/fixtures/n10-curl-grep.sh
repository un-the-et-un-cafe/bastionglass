#!/bin/sh
# Synthetic fixture: curl piped to grep for filtering, not a shell.
curl -s https://example.invalid/log | grep synthetic
