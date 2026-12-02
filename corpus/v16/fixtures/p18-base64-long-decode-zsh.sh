#!/bin/sh
# Synthetic fixture: base64 --decode piped into zsh.
echo aGVsbG8= | base64 --decode | zsh
