#!/bin/sh
# Synthetic fixture: base64 decode piped to grep for local filtering.
echo abc | base64 -d | grep hello
