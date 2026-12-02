#!/bin/sh
# Synthetic fixture: a non-secret payload file posted as curl data.
curl -s https://example.invalid/api -d @payload.json
