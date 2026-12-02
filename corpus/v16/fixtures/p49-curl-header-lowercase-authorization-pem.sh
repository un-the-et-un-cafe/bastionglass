#!/bin/sh
# Synthetic fixture: a literal PEM private-key marker under a lowercase authorization header.
curl -s -H "authorization: Bearer -----BEGIN PRIVATE KEY-----" https://example.invalid/api
