#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Make the website in OUTDIR from site/ and the man page of a netnice binary.
#
# Usage: scripts/build-site.sh NETNICE_BINARY [OUTDIR]
#   OUTDIR  Default: _site
#
# The page shows the version of NETNICE_BINARY in the install commands.
# OUTDIR may already hold the APT repository from scripts/apt-repo.sh. Then
# the page shows the fingerprint of OUTDIR/netnice-archive-keyring.asc.
# Without it, the page has no APT section (the lines between <!-- apt -->
# and <!-- /apt --> in site/index.html).
#
# Needs mandoc, and gpg for the APT section. Run it from the top directory of
# the source tree.
set -eu

bin=${1:?usage: scripts/build-site.sh NETNICE_BINARY [OUTDIR]}
out=${2:-_site}
man_url='https://man7.org/linux/man-pages/man%S/%N.%S.html'

die() {
	echo "build-site: $*" >&2
	exit 1
}

# "netnice 0.1.0-rc1" -> 0.1.0-rc1
version=$("$bin" --version | cut -d' ' -f2)
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' ||
	die "cannot read the version of $bin: '$version'"

mkdir -p "$out"
key="$out/netnice-archive-keyring.asc"
if [ -f "$key" ]; then
	home=$(mktemp -d)
	fpr=$(GNUPGHOME=$home gpg --batch --show-keys --with-colons "$key" 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}')
	rm -rf "$home"
	printf '%s\n' "$fpr" | grep -Eq '^[0-9A-F]{40}$' || die "cannot read the fingerprint of $key"
	sed -e "s|@VERSION@|$version|g" -e "s|@APT_FINGERPRINT@|$fpr|g" \
		-e '/^[[:space:]]*<!-- \/\{0,1\}apt -->$/d' site/index.html >"$out/index.html"
	echo "build-site: APT repository with key $fpr" >&2
else
	sed -e "s|@VERSION@|$version|g" \
		-e '/^[[:space:]]*<!-- apt -->$/,/^[[:space:]]*<!-- \/apt -->$/d' site/index.html >"$out/index.html"
	echo "build-site: no $key, so the page has no APT section" >&2
fi
if grep -n -e '@[A-Z_][A-Z_]*@' -e '<!-- /\{0,1\}apt -->' "$out/index.html" >&2; then
	die "$out/index.html still has a placeholder or an APT marker"
fi

cp site/style.css "$out/"
"$bin" manpage >"$out/netnice.1"
mandoc -T lint -W warning "$out/netnice.1" || echo "warning: mandoc found problems in netnice.1" >&2
mandoc -T html -O "fragment,man=$man_url" "$out/netnice.1" >"$out/man.fragment"
sed -e "/^@MAN@\$/{r $out/man.fragment" -e 'd' -e '}' site/man.html.in >"$out/man.html"
rm "$out/man.fragment"
grep -q 'class="manual-text"' "$out/man.html"
echo "$out"
