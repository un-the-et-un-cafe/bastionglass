#!/bin/sh
# Extract an application data archive downloaded earlier; a second
# script (b35) runs local tools on the extracted data files. Nothing
# is executed here, so the archive-extraction rule (G41) must not fire.
set -eu
tar -xzf app-3.0.tar.gz
ls app-3.0/
