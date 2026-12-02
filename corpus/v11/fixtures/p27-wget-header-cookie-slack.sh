#!/bin/sh
# Synthetic fixture: a literal Slack token in a Cookie header via wget --header.
wget -q --header="Cookie: auth=xoxb-synthetic0123" https://example.invalid/api
