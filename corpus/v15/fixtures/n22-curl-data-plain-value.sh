#!/bin/sh
# Synthetic fixture: a plain non-secret value posted as curl data.
curl -s https://example.invalid/api -d "name=synthetic&city=Calais"
