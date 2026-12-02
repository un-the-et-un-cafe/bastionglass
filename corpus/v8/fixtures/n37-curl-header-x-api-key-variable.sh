#!/bin/sh
# Synthetic fixture: a variable reference under an X-Api-Key header.
curl -s -H "X-Api-Key: $TOKEN" https://example.invalid/api
