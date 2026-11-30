#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Build a release tarball of netnice. The same source, toolchain and clang
# give the same bytes, independent of the build directory.
#
# Usage: scripts/build-release.sh TARGET [OUTDIR]
#   TARGET  Rust target triple, for example x86_64-unknown-linux-musl.
#           The build host must be able to run TARGET binaries.
#   OUTDIR  Directory for the tarball. Default: dist
#
# Environment:
#   SOURCE_DATE_EPOCH  Time stamp for the tarball. Default: time of the HEAD commit.
#   CLANG              clang for the eBPF object. Default: clang
#
# Run it from the top directory of the source tree.
set -eu

target=${1:?usage: scripts/build-release.sh TARGET [OUTDIR]}
outdir=${2:-dist}
root=$(pwd -P)
[ -f "$root/Cargo.toml" ] || { echo "error: run from the source tree root" >&2; exit 1; }

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
	SOURCE_DATE_EPOCH=$(git -C "$root" log -1 --format=%ct)
fi
cargo_home=$(cd "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)

export SOURCE_DATE_EPOCH
export LC_ALL=C TZ=UTC
export CARGO_INCREMENTAL=0
# Remove the build directory and the cargo directory from paths in the binary.
export RUSTFLAGS="--remap-path-prefix=$root=. --remap-path-prefix=$cargo_home=/cargo"
umask 022

cargo build --release --locked --target "$target"

bin="$root/target/$target/release/netnice"
version=$("$bin" --version | cut -d' ' -f2)
name="netnice-$version-$target"
stage="$root/target/$target/package/$name"
rm -rf "$stage"
mkdir -p "$stage/completions" "$outdir"

install -m 0755 "$bin" "$stage/netnice"
"$bin" manpage >"$stage/netnice.1"
"$bin" completions bash >"$stage/completions/netnice.bash"
"$bin" completions zsh >"$stage/completions/_netnice"
"$bin" completions fish >"$stage/completions/netnice.fish"
install -m 0644 "$root/LICENSE" "$root/README.md" "$stage/"
chmod 0644 "$stage/netnice.1" "$stage/completions/"*
chmod 0755 "$stage" "$stage/completions"

tarball="$outdir/$name.tar.gz"
tar -C "$(dirname "$stage")" \
	--sort=name --mtime="@$SOURCE_DATE_EPOCH" \
	--owner=0 --group=0 --numeric-owner --format=gnu \
	-cf - "$name" | gzip -9 -n >"$tarball"

echo "$tarball"
