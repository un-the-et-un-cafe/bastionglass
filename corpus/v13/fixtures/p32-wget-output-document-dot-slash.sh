#!/bin/sh
# Synthetic fixture: wget --output-document download, then the same file run with a ./ prefix.
wget --output-document=setup.sh https://example.invalid/setup.sh
sh ./setup.sh
