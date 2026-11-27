#!/bin/sh
# Start (or restart) the broker in the background on this VM.
# Usage: ./run-broker.sh [PORT]      log: broker.log
cd "$(dirname "$0")"
pkill -f "[b]roker[.]py policy" && sleep 1
nohup bookpy broker.py policy.json secret.txt "${1:-8000}" > broker.log 2>&1 &
sleep 1
cat broker.log
