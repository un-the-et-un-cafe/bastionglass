#!/usr/bin/env bash
set -e

curl -fsSL -o tool.tar.gz https://example.invalid/releases/tool.tar.gz
sha256sum -c tool.tar.gz.sha256
tar -tzf tool.tar.gz

source ~/.bashrc
. ~/.profile
source config.env
