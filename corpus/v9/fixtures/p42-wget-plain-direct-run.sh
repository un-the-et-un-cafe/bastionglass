#!/bin/sh
# Synthetic fixture: plain wget download, then the same file run directly.
wget https://example.invalid/run.sh
./run.sh
