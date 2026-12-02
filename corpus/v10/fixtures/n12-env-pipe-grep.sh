#!/bin/sh
# Synthetic fixture: env piped to grep for local filtering, not a network tool.
env | grep SYNTHETIC_VAR
