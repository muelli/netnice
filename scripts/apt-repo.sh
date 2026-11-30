#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Build the signed APT repository of netnice in a static site directory.
#
#   scripts/apt-repo.sh DEBS_DIR SITE_DIR
#
# DEBS_DIR/stable/*.deb are the packages of the "stable" suite (final releases).
# DEBS_DIR/testing/*.deb are the packages of "testing" (all releases, with RCs).
# DEBS_DIR/nightly/*.deb are the packages of "nightly" (the rolling nightly
# pre-release). Its Release file has NotAutomatic, so apt never selects it
# unless the user asks, and ButAutomaticUpgrades, so an installed nightly
# package gets upgrades.
#
# SITE_DIR must not exist or must be empty. The script writes dists/, pool/,
# netnice-archive-keyring.asc and netnice-archive-keyring.gpg. Then run
# scripts/build-site.sh with the same SITE_DIR: it reads the fingerprint
# from the keyring and puts it on the website.
#
# The environment variable APT_SIGNING_KEY holds the armored, passphrase-less
# OpenPGP secret key. The key never goes into a command line argument.
# See docs/apt-repository.md.
set -euo pipefail

usage="usage: scripts/apt-repo.sh DEBS_DIR SITE_DIR"
debs="${1:?$usage}"
site="${2:?$usage}"
suites="stable testing nightly"
archs="amd64 arm64"

die() {
	echo "apt-repo: $*" >&2
	exit 1
}

[ -n "${APT_SIGNING_KEY:-}" ] || die "APT_SIGNING_KEY is empty: set the repository secret"
for tool in apt-ftparchive dpkg-deb gpg gpgconf gzip; do
	command -v "$tool" >/dev/null || die "$tool is not installed"
done
for suite in $suites; do
	[ -d "$debs/$suite" ] || die "$debs/$suite does not exist"
done
if [ -d "$site" ] && [ -n "$(ls -A "$site")" ]; then
	die "$site is not empty"
fi
mkdir -p "$site"

work="$(mktemp -d)"
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
trap 'gpgconf --kill gpg-agent 2>/dev/null || true; rm -rf "$work"' EXIT

# printf is a builtin, so the key never appears in a process argument list.
printf '%s\n' "$APT_SIGNING_KEY" | gpg --batch --quiet --import 2>"$work/import.log" || {
	sed 's/^/apt-repo: /' "$work/import.log" >&2
	die "APT_SIGNING_KEY is not a valid armored OpenPGP key"
}
fpr="$(gpg --batch --with-colons --list-secret-keys | awk -F: '/^fpr:/ {print $10; exit}')"
[ -n "$fpr" ] || die "APT_SIGNING_KEY holds no secret key (did you export the public key?)"
# Fail here, not in the middle, if the key has a passphrase or cannot sign.
echo test | gpg --batch --pinentry-mode error --local-user "$fpr" --sign >/dev/null 2>"$work/sign.log" || {
	sed 's/^/apt-repo: /' "$work/sign.log" >&2
	die "cannot sign with APT_SIGNING_KEY: it must have no passphrase and must be able to sign"
}

# One pool for all suites. The same file name must mean the same bytes.
# The file name comes from the control fields, because GitHub changes some
# characters (for example "~") in the names of release assets.
pool_name() {
	local name ver arch
	name="$(dpkg-deb -f "$1" Package)"
	ver="$(dpkg-deb -f "$1" Version)"
	arch="$(dpkg-deb -f "$1" Architecture)"
	[ "$name" = netnice ] || die "$1: package $name is not netnice"
	case " $archs " in *" $arch "*) ;; *) die "$1: architecture $arch is not one of: $archs" ;; esac
	echo "pool/main/${name:0:1}/$name/${name}_${ver#*:}_${arch}.deb"
}

count=0
for suite in $suites; do
	for deb in "$debs/$suite"/*.deb; do
		[ -e "$deb" ] || continue
		rel="$(pool_name "$deb")"
		dest="$site/$rel"
		mkdir -p "$(dirname "$dest")"
		if [ -e "$dest" ]; then
			cmp -s "$deb" "$dest" || die "$(basename "$rel") differs between releases"
		else
			cp "$deb" "$dest"
			count=$((count + 1))
		fi
	done
done

for suite in $suites; do
	# apt-ftparchive writes "Filename:" relative to its working directory, so
	# give each suite a pool that holds only its own packages.
	stage="$work/stage/$suite"
	mkdir -p "$stage/pool/main"
	for deb in "$debs/$suite"/*.deb; do
		[ -e "$deb" ] || continue
		rel="$(pool_name "$deb")"
		mkdir -p "$stage/$(dirname "$rel")"
		ln -f "$site/$rel" "$stage/$rel" 2>/dev/null || cp "$site/$rel" "$stage/$rel"
	done

	dist="$site/dists/$suite"
	for arch in $archs; do
		bin="$dist/main/binary-$arch"
		mkdir -p "$bin"
		(cd "$stage" && apt-ftparchive --arch "$arch" packages pool) >"$bin/Packages"
		gzip -9n <"$bin/Packages" >"$bin/Packages.gz"
	done

	# NotAutomatic: priority 1 (100 once installed), so apt picks the suite only on request.
	extra=()
	if [ "$suite" = nightly ]; then
		extra=(-o APT::FTPArchive::Release::NotAutomatic=yes
			-o APT::FTPArchive::Release::ButAutomaticUpgrades=yes)
	fi
	apt-ftparchive \
		"${extra[@]}" \
		-o APT::FTPArchive::Release::Origin=netnice \
		-o APT::FTPArchive::Release::Label=netnice \
		-o APT::FTPArchive::Release::Suite="$suite" \
		-o APT::FTPArchive::Release::Codename="$suite" \
		-o APT::FTPArchive::Release::Architectures="$archs" \
		-o APT::FTPArchive::Release::Components=main \
		-o APT::FTPArchive::Release::Description="netnice packages ($suite)" \
		-o APT::FTPArchive::MD5=false \
		-o APT::FTPArchive::SHA1=false \
		release "$dist" >"$work/Release"
	mv "$work/Release" "$dist/Release"

	gpg --batch --yes --local-user "$fpr" --digest-algo SHA512 \
		--clearsign --output "$dist/InRelease" "$dist/Release"
	gpg --batch --yes --local-user "$fpr" --digest-algo SHA512 \
		--armor --detach-sign --output "$dist/Release.gpg" "$dist/Release"
	echo "apt-repo: $suite: $(grep -c '^Package:' "$dist"/main/binary-*/Packages | awk -F: '{n += $2} END {print n}') packages"
done

gpg --batch --armor --export "$fpr" >"$site/netnice-archive-keyring.asc"
gpg --batch --export "$fpr" >"$site/netnice-archive-keyring.gpg"

echo "apt-repo: wrote $site ($count files in the pool, key $fpr, architectures: $archs)"
