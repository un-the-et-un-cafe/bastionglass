#!/bin/sh
# Synthetic fixture: a literal GitHub token posted via --data-raw.
curl -s https://example.invalid/api --data-raw "token=ghp_synthetic00000000000000000000"
