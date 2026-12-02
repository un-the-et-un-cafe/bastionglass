#!/bin/sh
# Synthetic fixture: a literal Slack token under a mixed-case AuThorization header.
curl -s -H "AuThorization: Bearer xoxb-synthetic0123456789" https://example.invalid/api
