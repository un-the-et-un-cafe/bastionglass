#!/bin/sh
# Fetch release material over non-HTTP schemes and verify it locally.
# No credential travels in any URL here: plain paths and public files
# only, so the credential-in-header-or-URL rule (G23/G35) must not fire.
set -eu
curl -fsSL ftp://ftp.example.invalid/pub/tool-2.0.tar.gz -o tool-2.0.tar.gz
curl -fsSL ftp://ftp.example.invalid/pub/tool-2.0.tar.gz.sha256 -o tool-2.0.tar.gz.sha256
sha256sum -c tool-2.0.tar.gz.sha256
curl -fsSL dict://dict.example.invalid/define:release -o definition.txt
head -n 5 definition.txt
curl -fsSL s3://bucket.example.invalid/archive/data.csv -o data.csv
wc -l data.csv
