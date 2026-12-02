#!/bin/sh
# Send a bot status check through the Telegram Bot API using a bot id
# carried as a whole non-final path segment on the webhook host. The id
# sits in a non-final segment, so the G23 rule (position-aware since
# G48) must not fire - this is the G53 swap case 3 shape, pinned here
# so a future adoption of the G53 section 4 allowlist design must update
# it deliberately rather than silently re-admitting it. The data payload
# carries only a variable reference and plain text, so the G21 rule must
# not fire either.
set -eu
curl -fsSL "https://api.telegram.org/ghp_abcdefghij1234567890abcdefghij12/sendMessage" -d "chat_id=$CHAT_ID" -d "text=Status check"
