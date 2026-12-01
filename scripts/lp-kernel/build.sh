#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Build three out-of-tree TCP-LP modules for the running kernel:
#   tcp_lp_o.ko  "lp_o"  unmodified copy of mainline v7.0 net/ipv4/tcp_lp.c (control)
#   tcp_lp_m.ko  "lp_m"  v7.0 + mythos.diff
#   tcp_lp_f.ko  "lp_f"  v7.0 + fable.diff
# Only the .name of the congestion control and the file (thus module) name differ
# from the source. The C files are generated here at build time. They are not in the repository.
#
# Usage: scripts/lp-kernel/build.sh OUTDIR
# Needs linux-headers-$(uname -r), make, gcc, patch, curl.

set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
out=${1:?usage: build.sh OUTDIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)

url=https://raw.githubusercontent.com/torvalds/linux/v7.0/net/ipv4/tcp_lp.c
sha=6c9cbcb7ee222e6f9a1c0681bfb29d99e0d6a6f86e70d630330339b59142b483
kdir=/lib/modules/$(uname -r)/build

curl -sSfL --retry 5 -o "$out/tcp_lp.c.v7.0" "$url"
echo "$sha  $out/tcp_lp.c.v7.0" | sha256sum -c -

# The rename. The same expression for all three, with the suffix as the only parameter.
rename() {
	local suffix=$1 src=$2 dst=$3
	sed "s/^\t\.name = \"lp\"\$/\t.name = \"lp_$suffix\"/" "$src" >"$dst"
	# Exactly one line must differ, the .name line.
	local n
	n=$(diff "$src" "$dst" | grep -c '^[<>]' || true)
	[ "$n" -eq 2 ] || {
		echo "build.sh: rename of $dst changed $n lines, expected 2" >&2
		exit 1
	}
}

cp "$out/tcp_lp.c.v7.0" "$out/mainline.c"
patch -s -o "$out/mythos.c" "$out/tcp_lp.c.v7.0" <"$here/mythos.diff"
patch -s -o "$out/fable.c" "$out/tcp_lp.c.v7.0" <"$here/fable.diff"
rename o "$out/mainline.c" "$out/tcp_lp_o.c"
rename m "$out/mythos.c" "$out/tcp_lp_m.c"
rename f "$out/fable.c" "$out/tcp_lp_f.c"

{
	echo "source: $url"
	echo "sha256: $sha"
	printf '%s\n' "rename: sed 's/^\\t\\.name = \"lp\"\$/\\t.name = \"lp_<x>\"/' (x = o, m, f), file name tcp_lp_<x>.c"
	for x in o m f; do
		case $x in o) src=mainline.c ;; m) src=mythos.c ;; f) src=fable.c ;; esac
		echo "--- diff $src tcp_lp_$x.c"
		diff "$out/$src" "$out/tcp_lp_$x.c" || true
	done
	echo "--- diff v7.0 tcp_lp_m.c"
	diff -u "$out/tcp_lp.c.v7.0" "$out/tcp_lp_m.c" || true
	echo "--- diff v7.0 tcp_lp_f.c"
	diff -u "$out/tcp_lp.c.v7.0" "$out/tcp_lp_f.c" || true
} >"$out/provenance.txt"

printf 'obj-m := tcp_lp_o.o tcp_lp_m.o tcp_lp_f.o\n' >"$out/Kbuild"
make -C "$kdir" M="$out" modules 2>&1 | tee "$out/build.log"
for x in o m f; do
	test -f "$out/tcp_lp_$x.ko"
	modinfo "$out/tcp_lp_$x.ko" | sed -n '1,12p'
done
