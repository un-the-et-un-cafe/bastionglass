#!/bin/sh
set -eu

curl -fsSL -o maintenance.sh https://example.invalid/releases/maintenance.sh
head -n 5 maintenance.sh
