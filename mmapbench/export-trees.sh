#!/bin/bash
# Exports the four source trees compared in mmap-elf-analysis.md into ./trees/.
# Run from a clone that has both upstream (open-telemetry/opentelemetry-ebpf-profiler)
# and origin (DataDog/opentelemetry-ebpf-profiler) remotes configured.
set -euo pipefail

B=$(cd "$(dirname "$0")" && pwd)
REPO=$(git -C "$B" rev-parse --show-toplevel)

# Ensure all four referenced commits are fetched locally.
git -C "$REPO" cat-file -e 5295e213^{commit} 2>/dev/null || git -C "$REPO" fetch upstream main
git -C "$REPO" cat-file -e 36fadc88^{commit} 2>/dev/null || git -C "$REPO" fetch upstream main
git -C "$REPO" cat-file -e 55af7e06^{commit} 2>/dev/null || git -C "$REPO" fetch upstream pull/2052/head
git -C "$REPO" cat-file -e e77cbda4^{commit} 2>/dev/null || git -C "$REPO" fetch origin nsavoire/pfelf-pread

export_tree() {
	local name=$1 ref=$2
	rm -rf "$B/trees/$name"
	mkdir -p "$B/trees/$name"
	git -C "$REPO" archive "$ref" | tar -x -C "$B/trees/$name"
	echo "exported $name ($ref)"
}

export_tree pre   5295e213
export_tree main  36fadc88
export_tree p2052 55af7e06
export_tree pread e77cbda4
