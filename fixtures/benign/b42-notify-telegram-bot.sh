#!/bin/sh
# Send a build notification through a webhook-style URL whose path
# embeds a token-shaped substring (`bot<token>/sendMessage`). The
# token shape sits inside a longer segment, not as the whole segment,
# so the G23 rule (position-aware since G48) must not fire; the data
# payload carries only a variable reference and plain text, so the
# G21 rule must not fire either. The webhook path token is the pinned
# G48 recall cost — missed by design — recorded here as a benign shape.
set -eu
curl -fsSL -X POST "https://api.telegram.org/botsk-abcdefghij1234567890abcdef12/sendMessage" -d "chat_id=$CHAT_ID" -d "text=Build finished"
