#!/bin/sh
# Synthetic fixture: openssl base64 decode piped into /bin/bash.
openssl base64 -d -in payload.b64 | /bin/bash
