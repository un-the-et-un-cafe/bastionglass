# Synthetic fixture: a literal sk- token embedded in a webhook path segment - must not fire.
curl "https://api.telegram.org/botsk-abcdefghij1234567890abcdef12/sendMessage"
