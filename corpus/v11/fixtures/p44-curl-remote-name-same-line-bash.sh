#!/bin/sh
# Synthetic fixture: curl -O download and execution of the same file on one line.
curl -O https://example.invalid/deploy.sh && bash deploy.sh
