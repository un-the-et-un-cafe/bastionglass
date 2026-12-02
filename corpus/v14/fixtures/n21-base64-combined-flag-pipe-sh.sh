#!/bin/sh
# Synthetic fixture: combined -di flag is NOT matched by the rule.
# Deliberate scope limit: the rule matches only -d/--decode as a
# standalone flag, so this records that documented narrowness.
echo aGVsbG8= | base64 -di | sh
