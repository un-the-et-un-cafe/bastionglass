#!/bin/sh
# Synthetic fixture: curl --remote-name download over file://, then the same file run with bash.
curl --remote-name file:///tmp/install.sh
bash install.sh
