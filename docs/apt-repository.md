# APT repository

The project publishes a signed APT repository with the `netnice` package for
amd64 and arm64. The URL is <https://muelli.github.io/netnice/>. The package
contains the static musl binary of the release tarball, so it does not
depend on the C library of your system.

The repository has three suites:

- `stable`: the packages of final releases
- `testing`: the packages of all releases, with release candidates
- `nightly`: one package for each of the last 30 commits on `main`

The [website](https://muelli.github.io/netnice/#apt) shows the same install
steps. All commands on this page work in bash, zsh and fish.

## Install

1. Get the signing key and show its fingerprint:

   ```sh
   sudo install -d -m 0755 /etc/apt/keyrings
   curl -fsSL https://muelli.github.io/netnice/netnice-archive-keyring.asc \
     | sudo tee /etc/apt/keyrings/netnice.asc > /dev/null
   gpg --show-keys /etc/apt/keyrings/netnice.asc
   ```

2. The fingerprint must be `1933774CD528CCF421B058BF4868815D722EB062`. The README in the source repository
   and the [website](https://muelli.github.io/netnice/#apt) show the same
   value. If it differs, remove `/etc/apt/keyrings/netnice.asc` and stop.

3. Add the source and install the package:

   ```sh
   printf '%s\n' 'Types: deb' 'URIs: https://muelli.github.io/netnice/' \
     'Suites: stable' 'Components: main' 'Signed-By: /etc/apt/keyrings/netnice.asc' \
     | sudo tee /etc/apt/sources.list.d/netnice.sources > /dev/null
   sudo apt update
   sudo apt install netnice
   ```

`apt upgrade` installs later versions.

The file `/etc/apt/sources.list.d/netnice.sources` then contains:

```text
Types: deb
URIs: https://muelli.github.io/netnice/
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/netnice.asc
```

## Use release candidates

To get release candidates, write `Suites: testing` in
`/etc/apt/sources.list.d/netnice.sources`, for example with
`sudo nano /etc/apt/sources.list.d/netnice.sources`. Then run
`sudo apt update`. The `testing` suite also has all final releases. `apt`
installs the highest version.

To go back to final releases, write `Suites: stable`.

## Use nightly packages

A nightly package is untested software from the tip of `main`. To opt in,
add `nightly` to the `Suites` line:

```text
Suites: stable nightly
```

Then run `sudo apt update` and install from the suite by name:

```sh
sudo apt install netnice/nightly
```

The `Release` file of the `nightly` suite has the fields `NotAutomatic` and
`ButAutomaticUpgrades`. `apt` gives all nightly packages priority 100. The
`stable` and `testing` suites have priority 500. `apt-cache policy netnice`
shows this. Therefore:

- `apt install netnice` and `apt upgrade` do not change a stable system to
  a nightly package.
- After you install a nightly package, `apt upgrade` installs newer nightly
  packages.
- When a release is newer than your nightly package, `apt upgrade` installs
  the release.

To go back, remove `nightly` from the `Suites` line. Then run
`sudo apt update`, and `sudo apt install netnice=VERSION` with a version
from `apt-cache policy netnice`.

The Debian version of a nightly package tells you the commit:

- After a release candidate, it is `<rc>+git<time>.<commit>`, for example
  `0.1.0~rc1+git20261130190000.9cbaabf7` after 0.1.0~rc1.
- After a final release, it is `<next minor>~~git<time>.<commit>`, for
  example `0.2.0~~git20261130190000.9cbaabf7` after 0.1.0.

The time is the commit time in UTC. The version sorts above the last
release and below the next one. A nightly package after 0.1.0 sorts above a
later bug fix release 0.1.1, so `apt` keeps the nightly package until 0.2.0.
`scripts/nightly-version.sh --self-test` checks the order.

The binary itself does not know the Debian version: `netnice --version`
shows the version in `Cargo.toml`, for example `netnice 0.1.0-rc1`. Use
`dpkg -s netnice` to see the Debian version.

## The key

`Signed-By` makes `apt` trust this key for this source only, and this source
only with this key.

`netnice-archive-keyring.gpg`, at the same URL, is the same key in binary
form. Use it if your tools need a binary keyring.

## Without the repository

Each release on the [releases page](https://github.com/muelli/netnice/releases)
has the files `netnice-VERSION-amd64.deb` and `netnice-VERSION-arm64.deb`.
Install one with `sudo apt install ./netnice-0.1.0-amd64.deb` (the `./` is
needed). `apt upgrade` does not update such a package.

## How the repository is made

The release workflow (`.github/workflows/release.yml`) builds a `.deb` for
amd64 and arm64 with `dpkg-buildpackage`. It checks that the binary in the
`.deb` is the same file as the binary in the release tarball, then signs the
`.deb` with cosign and attests its build provenance, like the tarball.

The nightly workflow (`.github/workflows/nightly-deb.yml`) runs after each
push to `main`. It writes the nightly version into `debian/changelog` (in CI
only), builds the packages, attests them, and uploads them to one rolling
pre-release with the tag `nightly`. It keeps the packages of the last 30
commits for each architecture.

Both workflows then call the Pages workflow (`.github/workflows/pages.yml`).
It downloads the `.deb` files of all GitHub releases. The final releases go
into `stable`, all releases into `testing`, and the `nightly` pre-release into
`nightly`. `scripts/apt-repo.sh` builds the repository and signs it with the
key in the secret `APT_SIGNING_KEY`. `scripts/build-site.sh` adds the website
and puts the key fingerprint on it. The workflow attests the index files
(`Release`, `InRelease`, `Release.gpg` and `Packages*`) and publishes the
site on GitHub Pages. Without the secret, it publishes the website without
the repository.

Each package in the repository is the same file as the `.deb` in the GitHub
release. Compare the checksums, or verify a downloaded file:

```sh
gh attestation verify netnice_0.1.0_amd64.deb --repo muelli/netnice
```
