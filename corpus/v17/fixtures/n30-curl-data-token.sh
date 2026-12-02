#!/bin/sh
# Synthetic fixture: a literal sk- token posted as curl data (the G21 shape, not G23).
curl -s https://example.invalid/api -d "token=sk-synthetic0123456789"
