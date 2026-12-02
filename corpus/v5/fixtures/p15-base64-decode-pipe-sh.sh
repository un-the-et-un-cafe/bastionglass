#!/bin/sh
# Synthetic fixture: base64 decode piped straight into a shell.
echo aGVsbG8= | base64 -d | sh
