#!/bin/sh
# Synthetic fixture: a literal AWS access key under an X-Custom-Auth header.
curl -s -H "X-Custom-Auth: AKIASYNTHETIC0123456" https://example.invalid/api
