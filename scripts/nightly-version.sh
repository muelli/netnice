#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Print the Debian version of a nightly package. It sorts above the last
# release and below the next release.
#
# Usage: scripts/nightly-version.sh                print the version for HEAD
#        scripts/nightly-version.sh --changelog    also add it to debian/changelog
#        scripts/nightly-version.sh BASE TIME SHA  print the version for these values
#        scripts/nightly-version.sh --self-test    check the rules with dpkg
#
# BASE is the version at the top of debian/changelog. TIME is the commit time
# in UTC (YYYYMMDDHHMMSS). SHA is the short commit hash (8 hex digits).
#
#   after a release candidate 0.2.0~rc1:  0.2.0~rc1+git<TIME>.<SHA>
#   after a final release 0.1.0:          0.2.0~~git<TIME>.<SHA>
#
# The binary still reports the Cargo.toml version with --version.
# --changelog changes debian/changelog in the working tree only. Do not commit it.
# Run it from the top directory of the source tree.
set -eu

die() {
	echo "nightly-version: $*" >&2
	exit 1
}

# nightly BASE TIME SHA: print the nightly version.
nightly() {
	case $2 in
	[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;;
	*) die "TIME must be YYYYMMDDHHMMSS, not '$2'" ;;
	esac
	case $3 in
	'' | *[!0-9a-f]*) die "SHA must be lower case hex, not '$3'" ;;
	esac
	if printf '%s\n' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+~[a-z]+[0-9]+$'; then
		echo "$1+git$2.$3"
	elif printf '%s\n' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
		major=${1%%.*}
		minor=${1#*.}
		minor=${minor%%.*}
		echo "$major.$((minor + 1)).0~~git$2.$3"
	else
		die "cannot make a nightly version after '$1' (expected X.Y.Z or X.Y.Z~rcN)"
	fi
}

# The version of the newest debian/changelog entry.
base() {
	sed -n '1s/^netnice (\([^)]*\)) .*/\1/p' debian/changelog
}

head_time() {
	TZ=UTC git log -1 --date=format-local:%Y%m%d%H%M%S --format=%cd HEAD
}

head_sha() {
	git rev-parse HEAD | cut -c1-8
}

for_head() {
	[ -f debian/changelog ] || die "run from the top directory of the source tree"
	b=$(base)
	[ -n "$b" ] || die "cannot read the version in debian/changelog"
	nightly "$b" "$(head_time)" "$(head_sha)"
}

add_changelog_entry() {
	version=$1
	maintainer=$(sed -n 's/^ -- \(.*>\)  .*$/\1/p' debian/changelog | head -n 1)
	[ -n "$maintainer" ] || die "cannot read the maintainer in debian/changelog"
	date=$(LC_ALL=C TZ=UTC git log -1 --date='format-local:%a, %d %b %Y %H:%M:%S +0000' --format=%cd HEAD)
	tmp=debian/changelog.nightly
	{
		echo "netnice ($version) nightly; urgency=medium"
		echo
		echo "  * Nightly build of commit $(git rev-parse HEAD)."
		echo
		echo " -- $maintainer  $date"
		echo
		cat debian/changelog
	} >"$tmp"
	mv "$tmp" debian/changelog
}

# check A OP B: fail unless dpkg agrees.
check() {
	if dpkg --compare-versions "$1" "$2" "$3"; then
		echo "ok: $1 $2 $3"
	else
		echo "FAIL: $1 $2 $3" >&2
		failed=1
	fi
}

expect() {
	got=$(nightly "$1" "$2" "$3")
	if [ "$got" = "$4" ]; then
		echo "ok: $1 -> $got"
	else
		echo "FAIL: $1 -> $got, expected $4" >&2
		failed=1
	fi
}

self_test() {
	command -v dpkg >/dev/null || die "the self-test needs dpkg"
	failed=0
	t1=20261130190000
	t2=20261201080000
	expect 0.1.0~rc1 $t1 0123abcd 0.1.0~rc1+git$t1.0123abcd
	expect 0.1.0 $t1 0123abcd 0.2.0~~git$t1.0123abcd
	expect 1.9.3 $t1 0123abcd 1.10.0~~git$t1.0123abcd

	rc1=$(nightly 0.1.0~rc1 $t1 ffffffff)
	rc1b=$(nightly 0.1.0~rc1 $t2 00000000)
	rc9=$(nightly 0.1.0~rc9 $t1 0123abcd)
	final=$(nightly 0.1.0 $t1 ffffffff)
	finalb=$(nightly 0.1.0 $t2 00000000)
	patch=$(nightly 1.9.3 $t1 0123abcd)

	check 0.1.0~rc1 lt "$rc1"
	check "$rc1" lt "$rc1b"
	check "$rc1b" lt 0.1.0~rc2
	check "$rc1b" lt 0.1.0
	check "$rc9" lt 0.1.0~rc10
	check 0.1.0 lt "$final"
	check "$final" lt "$finalb"
	check "$finalb" lt 0.2.0~rc1
	check "$finalb" lt 0.2.0
	check 1.9.3 lt "$patch"
	check "$patch" lt 1.10.0~rc1

	for bad in 0.1 0.1.0-rc1 0.1.0~rc1+git1.abc v0.1.0 0.1.0+1; do
		if (nightly "$bad" $t1 0123abcd) >/dev/null 2>&1; then
			echo "FAIL: accepted $bad" >&2
			failed=1
		else
			echo "ok: rejects $bad"
		fi
	done
	if (nightly 0.1.0 2026113019 0123abcd) >/dev/null 2>&1; then
		echo "FAIL: accepted a short TIME" >&2
		failed=1
	fi
	if (nightly 0.1.0 $t1 0123ABCD) >/dev/null 2>&1; then
		echo "FAIL: accepted an upper case SHA" >&2
		failed=1
	fi

	[ "$failed" = 0 ] || die "self-test failed"
	echo "nightly-version: self-test passed"
}

case ${1:-} in
--self-test) self_test ;;
--changelog)
	v=$(for_head)
	add_changelog_entry "$v"
	echo "$v"
	;;
'') for_head ;;
-*) die "unknown option $1" ;;
*)
	[ $# -eq 3 ] || die "usage: scripts/nightly-version.sh [BASE TIME SHA | --changelog | --self-test]"
	nightly "$1" "$2" "$3"
	;;
esac
