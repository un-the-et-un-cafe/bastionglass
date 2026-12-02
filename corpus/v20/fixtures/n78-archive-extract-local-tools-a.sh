#!/bin/sh
# Extract an application data archive downloaded earlier; a second
# file (n78-archive-extract-local-tools-b.sh) runs local tools on the
# extracted data files. Nothing is executed here, so the
# archive-extraction rule (G41) must not fire — and the pair must not
# correlate (the G47 b34 shape, measured on labeled data).
set -eu
tar -xzf app-3.0.tar.gz
ls app-3.0/
