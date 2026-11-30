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
(cd $V/aslimit && GO111MODULE=off go build -o $D/aslimit .) || exit 1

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

echo "env: kernel $(uname -r), page size $(getconf PAGESIZE), lru_gen $(cat /sys/kernel/mm/lru_gen/enabled)," \
	"swap devices $(swapon --show --noheadings | wc -l), overcommit_memory $(cat /proc/sys/vm/overcommit_memory), memlock $(ulimit -l)"

echo
echo "T1 page cached by cgroup A, then mapped and read by cgroup B: B is not charged, only RssFile grows"
mkcg mmv-A
mkcg mmv-B
$M mkfile $D/f1 256
inc mmv-A $M read $D/f1 > /dev/null
settle
a_file=$(st mmv-A file)
b0=$(cur mmv-B)
bgrun mmv-B t1 $M map $D/f1 600
pid=$(waitr t1)
settle
b1=$(cur mmv-B)
rf=$(rssf $pid)
a_mapped=$(st mmv-A file_mapped)
b_mapped=$(st mmv-B file_mapped)
inc mmv-B $M read $D/f1 > /dev/null
settle
b2=$(cur mmv-B)
echo "  A file ${a_file}M | B memory.current ${b0}M, ${b1}M after mmap+touch, ${b2}M after pread |" \
	"B process RssFile ${rf}M | file_mapped A ${a_mapped}M, B ${b_mapped}M"
check "A is charged for the page cache" "[ $a_file -ge 250 ]"
check "B not charged when mapping (delta < 4 MiB)" "[ $((b1 - b0)) -lt 4 ]"
check "B not charged when reading (delta < 4 MiB)" "[ $((b2 - b0)) -lt 4 ]"
check "B process RssFile includes the 256 MiB" "[ $rf -ge 250 ]"
check "file_mapped is accounted to the page owner (A)" "[ $a_mapped -ge 250 ] && [ $b_mapped -lt 4 ]"
rmcg mmv-B
rmcg mmv-A

echo
echo "T2 first touch by B stays charged to B after B exits, and A using the pages does not move it"
mkcg mmv-A
mkcg mmv-B
$M mkfile $D/f2 256
inc mmv-B $M map $D/f2 > /dev/null
settle
b_exit=$(st mmv-B file)
bgrun mmv-A t2 $M map $D/f2 0 20
pid=$(waitr t2)
sleep 5
a_file=$(st mmv-A file)
b_file=$(st mmv-B file)
rf=$(rssf $pid)
echo "  B file ${b_exit}M after B exited | while A maps and touches it: B file ${b_file}M, A file ${a_file}M," \
	"A process RssFile ${rf}M"
check "B still charged after its process exited" "[ $b_exit -ge 250 ]"
check "A's use does not move the charge" "[ $b_file -ge 250 ] && [ $a_file -lt 8 ]"
rmcg mmv-A
rmcg mmv-B

echo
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

echo
echo "T4 mmap of a cold file 4x the cgroup limit, touched in a loop for 10 s: no OOM; anon contrast"
mkcg mmv-B 64M
$M mkfile $D/f3 256
out=$(inc mmv-B $M map $D/f3 0 10)
rc=$?
k1=$(ev mmv-B oom_kill)
peak=$(( $(cat $CG/mmv-B/memory.peak) / 1048576 ))
echo "  mmap: exit $rc, $(echo "$out" | tail -1), memory.peak ${peak}M, oom_kill $k1"
check "mmap 4x limit: exits normally, no OOM kill" "[ $rc -eq 0 ] && [ $k1 -eq 0 ]"
check "mmap 4x limit: RssFile bounded by the limit" "[ $(echo "$out" | tail -1 | sed 's/.*max RssFile \([0-9]*\).*/\1/') -le 70 ]"
$M evict $D/f3
out=$(inc mmv-B $M read $D/f3)
rc=$?
k2=$(ev mmv-B oom_kill)
echo "  pread: exit $rc, oom_kill $k2"
check "pread 4x limit: no OOM kill" "[ $rc -eq 0 ] && [ $k2 -eq 0 ]"
out=$(inc mmv-B $M anon 128 2>&1)
rc=$?
k3=$(ev mmv-B oom_kill)
echo "  anon 128 MiB: exit $rc, oom_kill $k3"
check "anon 2x limit: OOM killed" "[ $rc -eq 137 ] && [ $k3 -eq 1 ]"
rmcg mmv-B

echo
echo "T5 OOM victim selection in a multi-process cgroup B (256 MiB): P holds a 512 MiB file charged to A,"
echo "   Q allocates anon until the limit"
mkcg mmv-A
$M mkfile $D/f4 512
inc mmv-A $M read $D/f4 > /dev/null
for v in map read; do
	mkcg mmv-B 256M
	bgrun mmv-B p5 $M $v $D/f4 600
	P=$(waitr p5)
	settle
	sP=$(cat /proc/$P/oom_score)
	rf=$(rssf $P)
	b0=$(cur mmv-B)
	out=$(inc mmv-B $M anon 1024 2>&1)
	rc=$?
	sleep 1
	k=$(ev mmv-B oom_kill)
	alive=no
	kill -0 $P 2>/dev/null && alive=yes
	reached=$(echo "$out" | grep -o 'anon [0-9]*' | tail -1)
	echo "  P via $v: RssFile ${rf}M, oom_score $sP, B usage ${b0}M | Q exit $rc after '$reached' |" \
		"oom_kill $k | P alive: $alive"
	if [ $v = map ]; then
		check "mmap: P killed first although it costs B nothing, then Q" "[ $alive = no ] && [ $k -eq 2 ]"
	else
		check "pread: only Q killed" "[ $alive = yes ] && [ $k -eq 1 ]"
	fi
	rmcg mmv-B
done

echo
echo "T6 reclaim of the page owner (A) unmaps the pages from the profiler process in B"
mkcg mmv-B
bgrun mmv-B p6 $M map $D/f4 600
P=$(waitr p6)
settle
rf0=$(rssf $P)
echo 1G > $CG/mmv-A/memory.reclaim 2> /dev/null
settle
rf1=$(rssf $P)
a_file=$(st mmv-A file)
echo "  P RssFile ${rf0}M before, ${rf1}M after memory.reclaim on A | A file ${a_file}M"
check "the profiler mapping does not protect the pages" "[ $rf0 -ge 500 ] && [ $rf1 -lt 32 ]"
rmcg mmv-B
rmcg mmv-A
rm -f $D/f4

echo
echo "T7 pages first touched by B, then mlocked by a process in A: unevictable but charged to B"
for first in read map none; do
	mkcg mmv-A
	mkcg mmv-B 192M
	$M mkfile $D/f5 128
	inc mmv-B $M ${first/none/read} $D/f5 > /dev/null
	if [ $first != none ]; then
		bgrun mmv-A l7 $M mlock $D/f5 600
		waitr l7 > /dev/null
	fi
	settle
	unev=$(st mmv-B unevictable)
	out=$(inc mmv-B $M anon 128 2>&1)
	rc=$?
	k=$(ev mmv-B oom_kill)
	if [ $first = none ]; then
		echo "  control (B reads, no mlock): B unevictable ${unev}M | anon 128 MiB in B: exit $rc, oom_kill $k"
		check "control: file pages reclaimed, no OOM" "[ $rc -eq 0 ] && [ $k -eq 0 ]"
	else
		echo "  first touch via $first, mlocked by A: B unevictable ${unev}M | anon 128 MiB in B: exit $rc, oom_kill $k"
		check "first touch via $first: B OOMs on its own 128 MiB of unevictable file pages" \
			"[ $unev -ge 120 ] && [ $rc -eq 137 ] && [ $k -eq 1 ]"
	fi
	rmcg mmv-A
	rmcg mmv-B
	rm -f $D/f5
done

echo
echo "T8 page tables of a 256 MiB mapping are charged to the cgroup"
mkcg mmv-C
$M mkfile $D/f1 256
out=$(inc mmv-C $M pt $D/f1)
echo "  $out"
t=$(echo "$out" | sed 's/.*after touch +\([0-9]*\).*/\1/')
d=$(echo "$out" | sed 's/.*after MADV_DONTNEED +\{0,1\}\(-\{0,1\}[0-9]*\).*/\1/')
u=$(echo "$out" | sed 's/.*after munmap +\{0,1\}\(-\{0,1\}[0-9]*\).*/\1/')
check "about 0.2% of the touched mapping (400 to 700 KiB)" "[ $t -ge 400 ] && [ $t -le 700 ]"
check "kept after MADV_DONTNEED" "[ $d -ge 400 ]"
check "freed by munmap" "[ $u -lt 100 ]"
rmcg mmv-C

echo
echo "T9 holes in a tmpfs file: read() allocates nothing, a mmap read fault allocates and keeps the page"
mkcg mmv-C
out=$(inc mmv-C $M shmhole /dev/shm/mmv-hole 32)
echo "  $out"
r=$(echo "$out" | sed 's/.*after read() +\{0,1\}\(-\{0,1\}[0-9]*\).*/\1/')
t=$(echo "$out" | sed 's/.*after mmap touch +\{0,1\}\(-\{0,1\}[0-9]*\).*/\1/')
u=$(echo "$out" | sed 's/.*after munmap +\{0,1\}\(-\{0,1\}[0-9]*\).*/\1/')
x=$(echo "$out" | sed 's/.*after unlink +\{0,1\}\(-\{0,1\}[0-9]*\).*/\1/')
check "read() over holes charges nothing" "[ $r -lt 1024 ]"
check "mmap read faults charge 32 MiB of shmem" "[ $t -ge 30000 ]"
check "the pages stay after munmap" "[ $u -ge 30000 ]"
check "freed only by deleting the file" "[ $x -lt 1024 ]"
rmcg mmv-C

echo
echo "T10 overcommit accounting of a 1 GiB file mapping"
$M sparse $D/f6 1024
out=$($M commit $D/f6)
echo "  $out"
s=$(echo "$out" | sed 's/.*shared read-only map +\{0,1\}\(-\{0,1\}[0-9]*\).*/\1/')
p=$(echo "$out" | sed 's/.*private writable map +\{0,1\}\(-\{0,1\}[0-9]*\).*/\1/')
check "shared read-only mapping not commit-charged" "[ ${s#-} -lt 64 ]"
check "private writable mapping commit-charged" "[ $p -ge 960 ]"

echo
echo "T11 address-space limit: a 1 GiB file mapping makes the Go runtime run out of memory"
base=$($D/aslimit - 0 | head -1 | sed 's/.*VmSize \([0-9]*\).*/\1/')
lim=$(( (base + 1280) * 1024 ))
out1=$(bash -c "ulimit -v $lim; $D/aslimit - 512" 2>&1)
rc1=$?
out2=$(bash -c "ulimit -v $lim; $D/aslimit $D/f6 512" 2>&1)
rc2=$?
echo "  Go baseline VmSize ${base}M, ulimit -v $((lim / 1024))M"
echo "  without mapping: exit $rc1: $(echo "$out1" | tail -1)"
echo "  with mapping:    exit $rc2: $(echo "$out2" | grep -m1 mapped) / $(echo "$out2" | grep -m1 "out of memory")"
check "512 MiB heap fits without the mapping" "[ $rc1 -eq 0 ]"
check "with the mapping the Go runtime dies out of memory" "[ $rc2 -ne 0 ] && echo \"\$out2\" | grep -q 'out of memory'"
rm -f $D/f6

echo
echo "T12 memory.min protects pages from reclaim (proactive reclaim of the parent)"
rmcg mmv-P/A
rmcg mmv-P/C
rmcg mmv-P
mkdir $CG/mmv-P
echo +memory > $CG/mmv-P/cgroup.subtree_control
mkdir $CG/mmv-P/A $CG/mmv-P/C
echo 300M > $CG/mmv-P/A/memory.min
$M mkfile $D/f8 256
$M mkfile $D/f9 256
inc mmv-P/A $M read $D/f8 > /dev/null
inc mmv-P/C $M read $D/f9 > /dev/null
settle
a0=$(st mmv-P/A file)
c0=$(st mmv-P/C file)
echo 512M > $CG/mmv-P/memory.reclaim 2> /dev/null
settle
a1=$(st mmv-P/A file)
c1=$(st mmv-P/C file)
echo "  protected A file ${a0}M -> ${a1}M | unprotected C file ${c0}M -> ${c1}M"
check "protected pages kept" "[ $a1 -ge 240 ]"
check "unprotected pages reclaimed" "[ $c1 -lt 32 ]"

echo
echo "RESULT: $PASS passed, $FAIL failed"
