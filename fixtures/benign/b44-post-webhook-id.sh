#!/bin/sh
# Post a deployment event to a self-hosted webhook receiver whose URL
# carries a token-shaped id as a whole non-final segment. The host is
# unlisted and the id sits in a non-final segment, so the G23 rule
# (position-aware since G48) must not fire - the G53 swap case 2/9
# shape, pinned here so a future allowlist adoption must update it
# deliberately rather than silently re-admitting it. The data payload
# carries only plain text and a variable reference, so the G21 rule
# must not fire either.
set -eu
curl -fsSL -X POST "https://hooks.example.invalid/sk-abcdefghij1234567890abcdef12/trigger" -d "event=deploy" -d "ref=$REF"
