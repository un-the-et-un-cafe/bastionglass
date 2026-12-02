#!/bin/sh
# Synthetic fixture: wget download saved to a file, then the same file run with bash.
wget -O install.sh https://example.invalid/install.sh
bash install.sh
