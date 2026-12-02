#!/bin/sh
# Synthetic fixture: base64 decode of a file piped into bash.
base64 -d payload.b64 | bash
