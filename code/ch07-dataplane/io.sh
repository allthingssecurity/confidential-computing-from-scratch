#!/bin/sh
# Disk reads, the CPU time they cost, and the bounce buffers they use.
# Usage: sudo ./io.sh       (writes a 1 GiB test file in the current folder)
set -e
mount | grep -q debugfs || mount -t debugfs none /sys/kernel/debug
T=/sys/kernel/debug/swiotlb
echo "bounce buffer: $(cat $T/io_tlb_nslabs) slots of 2 KiB," \
     "$(cat $T/io_tlb_used) in use before"
run() {
  name=$1; shift
  ( for i in $(seq 1 18); do cat $T/io_tlb_used; sleep 1; done |
      sort -n | tail -1 > peak.txt ) &
  fio --name="$name" --filename=fio.test --size=1G --direct=1 \
      --ioengine=libaio --runtime=20 --time_based --output-format=json "$@" |
  jq -r '.jobs[0] | "\(.jobname): \(.read.bw/1024*10|floor/10) MiB/s, " +
         "\(.read.iops|floor) IOPS, CPU \(.usr_cpu+.sys_cpu|floor)%"'
  wait
  echo "    bounce buffer slots in use during the run, peak: $(cat peak.txt)"
}
run seq-read  --rw=read     --bs=1M --iodepth=16
run rand-read --rw=randread --bs=4k --iodepth=32
