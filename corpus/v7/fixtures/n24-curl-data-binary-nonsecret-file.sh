#!/bin/sh
# Synthetic fixture: a non-secret file posted as curl data via --data-binary.
curl -s https://example.invalid/upload --data-binary @report.csv
