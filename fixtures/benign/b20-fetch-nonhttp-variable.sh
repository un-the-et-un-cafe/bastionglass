#!/bin/sh
# A token travels only as a variable reference in a non-HTTP URL, never
# as a literal value, so the credential-in-header-or-URL rule (G23/G35)
# must not fire — it requires a literal token shape.
set -eu
curl -fsSL "ftp://ftp.example.invalid/pub/?token=$TOKEN" -o out.bin
sha256sum out.bin
curl -fsSL "file:///srv/data/$FILE" -o local-copy.txt
wc -c local-copy.txt
