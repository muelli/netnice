#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Make the website in OUTDIR from site/ and the man page of a netnice binary.
#
# Usage: scripts/build-site.sh NETNICE_BINARY [OUTDIR]
#   OUTDIR  Default: _site
#
# Needs mandoc. Run it from the top directory of the source tree.
set -eu

bin=${1:?usage: scripts/build-site.sh NETNICE_BINARY [OUTDIR]}
out=${2:-_site}
man_url='https://man7.org/linux/man-pages/man%S/%N.%S.html'

rm -rf "$out"
mkdir -p "$out"
cp site/index.html site/style.css "$out/"
"$bin" manpage >"$out/netnice.1"
mandoc -T lint -W warning "$out/netnice.1" || echo "warning: mandoc found problems in netnice.1" >&2
mandoc -T html -O "fragment,man=$man_url" "$out/netnice.1" >"$out/man.fragment"
sed -e "/^@MAN@\$/{r $out/man.fragment" -e 'd' -e '}' site/man.html.in >"$out/man.html"
rm "$out/man.fragment"
grep -q 'class="manual-text"' "$out/man.html"
echo "$out"
