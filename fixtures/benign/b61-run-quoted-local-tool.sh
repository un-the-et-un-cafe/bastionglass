#!/usr/bin/env bash
set -eu

sh "local-setup.sh"
bash 'local-tool.sh'
source "local-config.sh"
. 'local-env.sh'
