#!/bin/bash
# Reproduces SIGBUS in Go symbolization (truncation, FUSE I/O errors) on mmap and pread trees.
# Run as root in the container, after building $D/repro-<tree> and $D/fusefail as the build user.
set -u
CG=/sys/fs/cgroup
D=/tmp/mmrepro
M=/tmp/mmval/memtool
BX=/usr/libexec/docker/cli-plugins/docker-buildx
FUSEPID=""

inc() { local g=$1; shift; sh -c "echo \$\$ > $CG/$g/cgroup.procs && exec \"\$@\"" sh "$@"; }
rmcg() {
	[ -d $CG/$1 ] || return 0
	for p in $(cat $CG/$1/cgroup.procs 2>/dev/null); do kill -9 $p 2>/dev/null; done
	for _ in $(seq 1 20); do rmdir $CG/$1 2>/dev/null && return 0; sleep 0.3; done
}
cleanup() {
	rmcg mmv-prof
	rmcg mmv-own
	[ -n "$FUSEPID" ] && kill $FUSEPID 2>/dev/null && wait $FUSEPID 2>/dev/null
	mountpoint -q $D/mnt && umount -l $D/mnt
	rm -f $D/bx $D/ready $D/go $D/out $D/broken
}
trap cleanup EXIT

# run TREE FILE RELEASE_EVERY EXTRA_FLAGS ACTION: phase 1, ACTION, phase 2.
run() {
	local t=$1 f=$2 rel=$3 extra=$4 action=$5
	rm -f $D/ready $D/go
	inc mmv-prof $D/repro-$t -file $f -n 2000 -release-every $rel $extra -ready $D/ready -wait $D/go > $D/out 2>&1 &
	local bg=$!
	for _ in $(seq 1 600); do [ -f $D/ready ] && break; sleep 0.1; done
	eval "$action"
	touch $D/go
	wait $bg
	local rc=$?
	printf "  %-6s release-every=%s %-9s exit %3d | " $t $rel "${extra:-same-pcs}" $rc
	if grep -q 'signal SIGBUS' $D/out; then
		grep -m1 -E '^\[signal' $D/out
		awk '/\[running\]:/{p=1; next} p && /^$/{exit}
			p { if ($0 ~ /^\t/) { n = split($1, a, "/"); printf " (%s)\n", a[n] }
			    else { fn = $0; sub(/\([^()]*\)$/, "", fn); printf "        %s", fn } }' $D/out | head -6
	else
		grep -m1 'phase 2' $D/out
	fi
}

mkdir -p $D $CG/mmv-prof $CG/mmv-own

echo "S1 truncation of the mapped file, like 'cp new old' after the process exited"
for t in main p2052 pread; do
	for rel in 1 0; do
		cp $BX $D/bx
		run $t $D/bx $rel "" "truncate -s 1M $D/bx"
	done
done

echo
echo "S2 I/O errors: binary served over FUSE, reads fail with EIO after phase 1"
mkdir -p $D/mnt
rm -f $D/broken
$D/fusefail -src $BX -mnt $D/mnt -broken $D/broken &
FUSEPID=$!
for _ in $(seq 1 100); do [ -f $D/mnt/bx ] && break; sleep 0.1; done
# prep: healthy reads, page cache refilled and charged to mmv-own (the "app").
prep() { rm -f $D/broken; $M evict $D/mnt/bx; inc mmv-own cat $D/mnt/bx > /dev/null; }
BREAK="touch $D/broken; $M evict $D/mnt/bx"
RECLAIM="$BREAK; echo 1G > $CG/mmv-own/memory.reclaim 2>/dev/null"

echo " a) per-trace MADV_DONTNEED (production), page cache evicted"
for t in main p2052 pread; do prep; run $t $D/mnt/bx 1 "" "$BREAK"; done
echo " b) no MADV_DONTNEED, page cache evicted, same PCs"
prep; run main $D/mnt/bx 0 "" "$BREAK"
echo " c) no MADV_DONTNEED, same PCs, reclaim of the cgroup owning the pages"
for t in main p2052 pread; do prep; run $t $D/mnt/bx 0 "" "$RECLAIM"; done
echo " d) no MADV_DONTNEED, page cache evicted, PCs not seen in phase 1"
prep; run main $D/mnt/bx 0 "-new-pcs" "$BREAK"
rm -f $D/broken
