#!/bin/sh
# Event post: the payload carries variable references only, never a
# literal token shape, so the credential-in-data rule (G21) must not fire.
set -eu
curl -fsSL -X POST -d "{\"event\": \"deploy\", \"ref\": \"$GIT_REF\"}" https://api.example.invalid/v1/events
