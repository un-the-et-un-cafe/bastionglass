#!/bin/sh
# Synthetic fixture: a lowercase cookie header with a plain non-token session value.
curl -s -H "cookie: session=abc123" https://example.invalid/api
