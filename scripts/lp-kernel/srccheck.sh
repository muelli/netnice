#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Is net/ipv4/tcp_lp.c of the running Ubuntu kernel the same as mainline v7.0?
#
# 1. Download the Ubuntu source package of the package that ships tcp_lp.ko, take tcp_lp.c
#    from its orig tarball, and look for changes of tcp_lp.c in the Ubuntu diff.
# 2. Compare the disassembly of the distribution tcp_lp.ko with tcp_lp_o.ko, which
#    build.sh built from v7.0 with only the name changed.
#
# Usage: sudo scripts/lp-kernel/srccheck.sh WORKDIR MODULE_BUILD_DIR
# Writes WORKDIR/srccheck.txt. Exits 0 even if a check cannot run; the report says why.

set -uo pipefail

work=${1:?usage: srccheck.sh WORKDIR MODULE_BUILD_DIR}
mod=${2:?usage: srccheck.sh WORKDIR MODULE_BUILD_DIR}
mkdir -p "$work"
work=$(cd "$work" && pwd)
mod=$(cd "$mod" && pwd)
rep=$work/srccheck.txt
: >"$rep"
say() { echo "$*" | tee -a "$rep"; }

ko=$(modinfo -n tcp_lp)
say "distribution module: $ko"
pkg=$(dpkg -S "$ko" | cut -d: -f1 | head -n 1)
srcpkg=$(dpkg-query -W -f='${source:Package}' "$pkg")
srcver=$(dpkg-query -W -f='${source:Version}' "$pkg")
say "binary package: $pkg, source package: $srcpkg $srcver"
say "version_signature: $(cat /proc/version_signature 2>/dev/null || echo none)"

# Source check.
if [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
	sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources
fi
apt-get update -qq >/dev/null 2>&1 || true
mkdir -p "$work/src"
if (cd "$work/src" && apt-get source --only-source --download-only -qq -o Acquire::Retries=5 "$srcpkg=$srcver" >"$work/apt-source.log" 2>&1); then
	find "$work/src" -maxdepth 1 -type f -printf '%s %f\n' | tee -a "$rep"
	orig=$(find "$work/src" -maxdepth 1 -name '*.orig.tar.*' | head -n 1)
	if [ -n "$orig" ]; then
		tar -xOf "$orig" --wildcards '*/net/ipv4/tcp_lp.c' >"$work/orig_tcp_lp.c" 2>/dev/null
		say "orig tarball: $(basename "$orig"), tcp_lp.c sha256 $(sha256sum <"$work/orig_tcp_lp.c" | cut -d' ' -f1)"
		if cmp -s "$work/orig_tcp_lp.c" "$mod/tcp_lp.c.v7.0"; then
			say "RESULT orig: tcp_lp.c of the orig tarball is byte-identical to v7.0"
		else
			say "RESULT orig: tcp_lp.c of the orig tarball DIFFERS from v7.0:"
			diff -u "$mod/tcp_lp.c.v7.0" "$work/orig_tcp_lp.c" | tee -a "$rep"
		fi
	else
		say "RESULT orig: no orig tarball"
	fi
	diffgz=$(find "$work/src" -maxdepth 1 -name '*.diff.gz' | head -n 1)
	debtar=$(find "$work/src" -maxdepth 1 -name '*.debian.tar.*' | head -n 1)
	if [ -n "$diffgz" ]; then
		zcat "$diffgz" >"$work/ubuntu.diff"
	elif [ -n "$debtar" ]; then
		mkdir -p "$work/debian"
		tar -xf "$debtar" -C "$work/debian"
		find "$work/debian" \( -name '*.patch' -o -name '*.diff' \) -exec cat {} + >"$work/ubuntu.diff"
	fi
	if [ -s "$work/ubuntu.diff" ]; then
		n=$(grep -c '^+++ .*net/ipv4/tcp_lp\.c' "$work/ubuntu.diff" || true)
		say "Ubuntu diff: $(wc -l <"$work/ubuntu.diff") lines; hunks for net/ipv4/tcp_lp.c: $n"
		if [ "$n" -eq 0 ]; then
			say "RESULT ubuntu: the Ubuntu changes do not touch net/ipv4/tcp_lp.c"
		else
			say "RESULT ubuntu: the Ubuntu changes touch net/ipv4/tcp_lp.c:"
			awk '/^--- /{p=0} /^diff /{p=0} /^\+\+\+ .*net\/ipv4\/tcp_lp\.c/{p=1; print prev} p{print} {prev=$0}' \
				"$work/ubuntu.diff" | tee -a "$rep"
		fi
		say "Ubuntu diff mentions of tcp_lp: $(grep -c 'tcp_lp' "$work/ubuntu.diff" || true)"
	else
		say "RESULT ubuntu: no Ubuntu diff found"
	fi
	rm -rf "$work/src" "$work/debian"
else
	say "RESULT source: apt-get source failed:"
	tail -n 20 "$work/apt-source.log" | tee -a "$rep"
fi

# Binary check: disassembly of the functions, relocations as symbols, addresses removed.
case $ko in
*.zst) zstd -qdc "$ko" >"$work/tcp_lp.ko" ;;
*.xz) xz -dc "$ko" >"$work/tcp_lp.ko" ;;
*.gz) gzip -dc "$ko" >"$work/tcp_lp.ko" ;;
*) cp "$ko" "$work/tcp_lp.ko" ;;
esac
dis() {
	objdump -d -r --no-show-raw-insn --no-addresses "$1" 2>/dev/null |
		sed -e 's/^[[:space:]]*//' -e '/file format/d' -e 's/<[^>]*>//g' -e 's/[[:space:]]*#.*$//'
}
dis "$work/tcp_lp.ko" >"$work/distro.dis"
dis "$mod/tcp_lp_o.ko" >"$work/lp_o.dis"
for f in distro lp_o; do
	say "$f: $(grep -c . "$work/$f.dis") lines of disassembly, functions: $(grep -c ':$' "$work/$f.dis")"
done
if diff "$work/distro.dis" "$work/lp_o.dis" >"$work/dis.diff"; then
	say "RESULT binary: the disassembly (with relocations) of the distribution tcp_lp.ko and of tcp_lp_o.ko is identical"
else
	say "RESULT binary: the disassembly differs in $(grep -c '^[<>]' "$work/dis.diff") lines (see dis.diff); first lines:"
	head -n 40 "$work/dis.diff" | tee -a "$rep"
fi
exit 0
