#!/bin/bash
# End-to-end: the real profiler symbolizes copy B of a Go binary through the mapping of copy A
# (shared FileID). Copy A is overwritten in place after its process exits.
# Usage (root): e2e.sh TREE MODE [unpriv], TREE = main | p2052, MODE = overwrite | control.
# With unpriv, the copies, the burners and the overwrite run as uid 2000 (build).
set -u
E=/tmp/e2e
TREE=$1
MODE=$2
U=""
[ "${3:-}" = unpriv ] && U="setpriv --reuid=2000 --regid=501 --clear-groups"
LOG=$E/prof-$TREE-$MODE${3:+-$3}.log
P= A= B=

cleanup() {
	for p in $B $A; do kill $p 2>/dev/null; done
	[ -n "$P" ] && kill -TERM $P 2>/dev/null && wait $P 2>/dev/null
	rm -rf $E/a $E/b $E/trigA $E/trigB
}
trap cleanup EXIT

mkdir -p $E/a $E/b
[ -n "$U" ] && chown 2000:501 $E/a $E/b
rm -f $E/trigA $E/trigB
$U cp $E/burner $E/a/burner
$U cp $E/burner $E/b/burner
same=no
cmp -s $E/a/burner $E/b/burner && same=yes
echo "== tree $TREE, mode $MODE${3:+, $3 (uid $(stat -c %u $E/a/burner))} | copies: inode a=$(stat -c %i $E/a/burner) b=$(stat -c %i $E/b/burner), identical content: $same"

$E/e2eprofiler-$TREE > $LOG 2>&1 &
P=$!
for _ in $(seq 1 600); do grep -q 'profiler started' $LOG && break; kill -0 $P 2>/dev/null || break; sleep 0.1; done
grep -q 'profiler started' $LOG || { echo "profiler failed to start:"; tail -5 $LOG; exit 1; }
sleep 3

$U $E/a/burner $E/trigA > /dev/null &
A=$!
echo "t+0s  started A (pid $A), burnA functions"
sleep 12
$U $E/b/burner $E/trigB > /dev/null &
B=$!
echo "t+12s started B (pid $B), burnA functions"
sleep 12
kill $A
wait $A 2>/dev/null
A=
echo "t+24s killed A"
sleep 3
if [ $MODE = overwrite ]; then
	$U cp /bin/true $E/a/burner
	echo "t+27s cp /bin/true over a/burner, now $(stat -c %s $E/a/burner) bytes, same inode $(stat -c %i $E/a/burner)"
fi
touch $E/trigB
echo "t+27s B switched to burnB functions (never symbolized before)"
sleep 20

if kill -0 $P 2>/dev/null; then
	echo "t+47s profiler alive"
else
	wait $P
	echo "t+47s profiler DEAD, exit $?"
fi
echo "reports:"
grep 'report:' $LOG | tail -4 | sed 's/^/  /'
if grep -q 'signal SIGBUS' $LOG; then
	grep -m1 -E '^\[signal' $LOG | sed 's/^/  /'
	awk '/\[running\]:/{p=1; next} p && /^$/{exit}
		p { if ($0 ~ /^\t/) { n = split($1, a, "/"); printf " (%s)\n", a[n] }
		    else { fn = $0; sub(/\([^()]*\)$/, "", fn); printf "    %s", fn } }' $LOG | head -12
fi
