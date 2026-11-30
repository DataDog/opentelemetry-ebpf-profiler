#!/bin/bash
# Runs the benchmark matrix, one process per measurement, JSON lines to results/.
B=$(cd "$(dirname "$0")" && pwd)
OUT=$B/results/results.jsonl
: > $OUT
GO=/usr/libexec/docker/cli-plugins/docker-buildx
CXX="/usr/lib/aarch64-linux-gnu/libLLVM.so.19.1 /usr/libexec/gcc/aarch64-linux-gnu/14/cc1plus"
cd /tmp
for rep in 1 2 3 4 5; do
  for t in pre main p2052 pread; do
    for f in $GO $CXX; do
      for c in false true; do
        $B/bin/mmapbench-$t -tree $t -mode extract -file $f -cold=$c >> $OUT 2>>$B/results/err.log
      done
    done
  done
done
for rep in 1 2 3; do
  for t in pre main p2052 pread; do
    for fn in 0 2000; do
      for e in 0 1 8; do
        $B/bin/mmapbench-$t -tree $t -mode symbolize -file $GO -n 200000 -funcs $fn -release-every $e >> $OUT 2>>$B/results/err.log
      done
      $B/bin/mmapbench-$t -tree $t -mode symbolize -file $GO -n 200000 -funcs $fn -release-every 8 -cold >> $OUT 2>>$B/results/err.log
    done
  done
done
echo done >> $B/results/err.log
