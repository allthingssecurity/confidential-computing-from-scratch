#!/bin/sh
# What someone holding the raw disk sees: does TEXT appear in IMAGE?
# Usage: ./host-view.sh IMAGE TEXT
[ -f "$1" ] || { echo "$1: no such file"; exit 1; }
if grep -a -q -F "$2" "$1"; then echo "$1: found \"$2\""
else echo "$1: \"$2\" not found"; fi
