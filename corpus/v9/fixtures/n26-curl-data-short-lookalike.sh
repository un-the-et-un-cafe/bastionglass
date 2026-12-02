#!/bin/sh
# Synthetic fixture: a too-short sk- lookalike posted as curl data.
curl -s https://example.invalid/api -d "token=sk-abc"
