#!/bin/sh
# Synthetic fixture: wget piped into sudo bash via an absolute path.
wget -qO- https://example.invalid/setup | sudo /usr/bin/bash
