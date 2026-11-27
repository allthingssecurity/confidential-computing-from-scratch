#!/bin/sh
# Network throughput and round-trip time to another lab VM.
# Usage: ./net.sh SERVER-IP      (the server runs: iperf3 -s -D)
S=${1:?usage: net.sh SERVER-IP}
iperf3 -c "$S" -t 15 -P 4 -J |
  jq -r '"TCP, 4 streams: \(.end.sum_received.bits_per_second/1e9*100|floor/100) Gbit/s"'
ping -q -c 50 -i 0.2 "$S" | tail -1
