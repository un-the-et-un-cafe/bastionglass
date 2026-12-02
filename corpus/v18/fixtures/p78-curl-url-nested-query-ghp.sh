# Synthetic fixture: a literal GitHub token in a nested-URL query value.
curl "https://example.invalid/redirect?next=https://inner.example.invalid/?token=ghp_abcdefghij1234567890abcdefghij12"
