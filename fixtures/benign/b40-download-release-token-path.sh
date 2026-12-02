#!/bin/sh
# Download a release archive whose URL carries a token-shaped segment
# mid-path, then verify and list it. The token-shaped segment is a
# release-path id, not a credential in this position, so the G23 rule
# (position-aware since G48) must not fire; the archive is only listed,
# never executed, so the G25/G41 rules must not fire either.
set -eu
curl -fsSL "https://example.invalid/releases/sk-abcdefghij1234567890abcdef12/package.tar.gz" -o package.tar.gz
curl -fsSL "https://example.invalid/releases/sk-abcdefghij1234567890abcdef12/package.tar.gz.sha256" -o package.tar.gz.sha256
sha256sum -c package.tar.gz.sha256
tar -tzf package.tar.gz
