#!/bin/sh
# Synthetic fixture: a literal AWS access key under an uppercase COOKIE header.
wget -q --header="COOKIE: auth=AKIASYNTHETIC0123456" https://example.invalid/api
