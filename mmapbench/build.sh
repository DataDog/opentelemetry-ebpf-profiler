#!/bin/bash
# Builds the harness against each exported tree.
set -e
B=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$B/bin"
for t in pre main p2052 pread; do
  mkdir -p $B/trees/$t/cmd/mmapbench
  cp $B/harness/main.go $B/trees/$t/cmd/mmapbench/main.go
  (cd $B/trees/$t && go build -o $B/bin/mmapbench-$t ./cmd/mmapbench) && echo "built $t"
done
