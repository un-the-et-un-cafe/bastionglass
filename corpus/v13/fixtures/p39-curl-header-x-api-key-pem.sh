#!/bin/sh
# Synthetic fixture: a literal PEM private-key marker under an X-Api-Key header.
curl -s -H "X-Api-Key: -----BEGIN PRIVATE KEY-----" https://example.invalid/api
