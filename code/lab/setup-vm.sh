#!/bin/sh
# Install what the book's code needs on a fresh lab VM.
# Usage: ./setup-vm.sh NAME
HERE=$(dirname "$0")
NAME=${1:?usage: setup-vm.sh NAME}
"$HERE/copy-to.sh" "$NAME" "$HERE/inside-vm-setup.sh" >/dev/null 2>&1
"$HERE/on.sh" "$NAME" 'sudo sh ./inside-vm-setup.sh 2>&1 | grep -v "^No VM guests"'
