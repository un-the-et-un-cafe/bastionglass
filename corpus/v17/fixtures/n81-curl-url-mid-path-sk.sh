# Synthetic fixture: a literal sk- token as a non-final path segment - must not fire.
curl "https://example.invalid/releases/sk-abcdefghij1234567890abcdef12/package.tar.gz"
