#!/bin/sh
# Synthetic fixture: a literal Slack token under an Api-Key header via wget.
wget -q --header="Api-Key: xoxb-synthetic-0123456789" https://example.invalid/api
