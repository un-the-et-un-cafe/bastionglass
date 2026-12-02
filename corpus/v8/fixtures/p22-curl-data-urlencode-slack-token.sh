#!/bin/sh
# Synthetic fixture: a literal Slack token posted via --data-urlencode.
curl -s https://example.invalid/hook --data-urlencode "token=xoxb-synthetic-0000000000"
