#!/bin/sh
# Synthetic fixture: curl --remote-name-all download of two files, then one of them run.
curl --remote-name-all https://example.invalid/a.sh https://example.invalid/b.sh
sh a.sh
