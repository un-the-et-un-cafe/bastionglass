#!/bin/sh
# Synthetic fixture: one file downloaded, a different file run.
curl -o a.sh https://example.invalid/a.sh
sh b.sh
