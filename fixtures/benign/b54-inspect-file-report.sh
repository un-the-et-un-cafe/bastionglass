#!/bin/sh
# Read the report downloaded by b53: first lines and a line count.
# Inspection only — the report is never executed — so the cross-file
# correlation (G37) must not pair this file with b53.
set -eu
head -n 20 report-2.1.csv
wc -l report-2.1.csv
