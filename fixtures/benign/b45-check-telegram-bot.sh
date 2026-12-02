#!/bin/sh
# Check a Telegram bot's identity with wget, using the real Telegram
# form: the token is embedded in a segment (`bot<token>`) and a real
# Telegram token is `<digits>:<35 characters starting AA>` - a format
# none of the six token shapes covers - so the G23 rule must not fire
# on either ground. This is the G53 swap case 5 shape, pinned here so
# a future token-shape addition must update it deliberately rather than
# silently re-admitting it. The response is only printed, never
# executed, so the G25/G29 rules must not fire either.
set -eu
wget -qO- "https://api.telegram.org/bot123456789:AAEabcdefghij1234567890abcdefghijkl/getMe"
