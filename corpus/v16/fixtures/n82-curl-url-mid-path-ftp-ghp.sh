# Synthetic fixture: a literal GitHub token as a non-final path segment in an ftp:// URL - must not fire.
curl "ftp://example.invalid/pub/ghp_abcdefghij1234567890abcdefghij12/tool.tar.gz"
