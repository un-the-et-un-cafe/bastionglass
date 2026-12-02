#!/bin/sh
# Synthetic fixture: a JSON payload with no token shape posted as curl data.
curl -s https://example.invalid/api -d '{"name": "synthetic", "count": 3}'
