#!/bin/bash
# Validates the memcg, RSS and OOM claims of mmap-elf-analysis.md. Run as root in the container.
set -u
CG=/sys/fs/cgroup
D=/tmp/mmval
M=$D/memtool
V=$(cd "$(dirname "$0")" && pwd)
PASS=0
FAIL=0

mkdir -p $D
gcc -O1 -o $M $V/memtool.c || exit 1

cur() { echo $(( $(cat $CG/$1/memory.current) / 1048576 )); }
st() { awk -v k="$2" '$1==k {print int($2/1048576)}' $CG/$1/memory.stat; }
ev() { awk -v k="$2" '$1==k {print $2}' $CG/$1/memory.events; }
rssf() { awk '/^RssFile:/{print int($2/1024)}' /proc/$1/status 2>/dev/null || echo -1; }
killcg() {
	[ -d $CG/$1 ] || return 0
	for p in $(cat $CG/$1/cgroup.procs 2>/dev/null); do kill -9 $p 2>/dev/null; done
}
rmcg() {
	[ -d $CG/$1 ] || return 0
	killcg $1
	for _ in $(seq 1 20); do rmdir $CG/$1 2>/dev/null && return 0; sleep 0.3; done
	echo "cannot remove cgroup $1"
}
mkcg() { rmcg $1; mkdir $CG/$1; echo "${2:-max}" > $CG/$1/memory.max; }
# inc CGROUP CMD...: runs CMD inside CGROUP.
inc() { local g=$1; shift; sh -c "echo \$\$ > $CG/$g/cgroup.procs && exec \"\$@\"" sh "$@"; }
# bgrun CGROUP NAME CMD...: runs CMD inside CGROUP in the background; waitr NAME returns its pid.
bgrun() {
	local g=$1 n=$2
	shift 2
	rm -f $D/ready.$n
	inc $g env READY=$D/ready.$n "$@" > $D/out.$n 2>&1 &
}
waitr() {
	for _ in $(seq 1 600); do [ -s $D/ready.$1 ] && { cat $D/ready.$1; return; }; sleep 0.1; done
	echo "timeout waiting for $1" >&2
	echo 0
}
settle() { sleep 3; }
check() {
	if eval "$2"; then echo "  PASS: $1"; PASS=$((PASS + 1)); else echo "  FAIL: $1"; FAIL=$((FAIL + 1)); fi
}
cleanup() {
	for g in mmv-A mmv-B mmv-C mmv-P/A mmv-P/C mmv-P; do rmcg $g; done
	rm -f $D/f* $D/x $D/y $D/ready.* /dev/shm/mmv-hole
}
trap cleanup EXIT
cleanup
for run in 1 2 3; do
echo "run $run"
echo "T3 reclaim in B ignores references from cgroup A"
echo "   B reads x (older) then y (newer). x is kept hot by a process in A, y is never used again."
echo "   B is shrunk from 256 to 160 MiB. If A's references counted, y would go. If ignored, x goes."
mkcg mmv-A
mkcg mmv-B
$M mkfile $D/x 128
$M mkfile $D/y 128
inc mmv-B $M read $D/x > /dev/null
sleep 1
inc mmv-B $M read $D/y > /dev/null
bgrun mmv-A t3 $M map $D/x 0 40
pid=$(waitr t3)
sleep 3
a0=$(st mmv-A file)
echo 160M > $CG/mmv-B/memory.max
settle
b_file=$(st mmv-B file)
a1=$(st mmv-A file)
yres=$($M resident $D/y)
echo "  B file ${b_file}M | y resident ${yres}% | A file ${a0}M before, ${a1}M after (x refaulted by A)"
check "B shrank to its limit" "[ $b_file -le 160 ]"
check "x evicted before y: all of x recharged to A, most of y kept" "[ $((a1 - a0)) -ge 120 ] && [ $yres -ge 50 ]"
rmcg mmv-A
rmcg mmv-B

echo "T3b control: same, but the process keeping x hot runs inside B"
mkcg mmv-B
$M evict $D/x
$M evict $D/y
inc mmv-B $M read $D/x > /dev/null
sleep 1
inc mmv-B $M read $D/y > /dev/null
bgrun mmv-B t3b $M map $D/x 0 40
pid=$(waitr t3b)
sleep 3
echo 160M > $CG/mmv-B/memory.max
settle
yres=$($M resident $D/y)
xres=$($M resident $D/x)
echo "  y resident ${yres}% | x resident ${xres}%"
check "control: own references count, y evicted instead of x" "[ $yres -le 60 ] && [ $xres -ge 90 ]"
rmcg mmv-B
rm -f $D/x $D/y
done
echo "RESULT: $PASS passed, $FAIL failed"
