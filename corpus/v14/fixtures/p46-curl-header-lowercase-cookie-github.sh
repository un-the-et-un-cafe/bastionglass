#!/bin/sh
# Synthetic fixture: a literal GitHub token under a lowercase cookie header.
curl -s --header="cookie: session=ghp_synthetic0123456789abcdef0123" https://example.invalid/api
