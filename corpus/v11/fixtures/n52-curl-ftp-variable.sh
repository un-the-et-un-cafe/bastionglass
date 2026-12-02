# Synthetic fixture: a variable reference in an ftp:// URL query.
curl -s "ftp://example.invalid/file?token=$TOKEN"
