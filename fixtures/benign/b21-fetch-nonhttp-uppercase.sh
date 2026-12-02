#!/bin/sh
# Uppercase scheme fetch (RFC 3986: schemes are case-insensitive) with
# no token anywhere, so the credential-in-header-or-URL rule (G23/G35)
# must not fire.
set -eu
curl -fsSL "FTP://FTP.EXAMPLE.INVALID/pub/tool.tar.gz" -o tool.tar.gz
sha256sum tool.tar.gz
