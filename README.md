# netnice

`netnice` runs a command with lower network priority, like `nice` does for CPU
time and `ionice` does for disk I/O. It marks the sockets of the command and of
all its child processes as bulk traffic (`SO_PRIORITY` 2 and DSCP CS1). A
queueing discipline that honors these marks, such as cake with diffserv4, prio,
or the Wi-Fi WMM background queue, then sends this traffic after your other
traffic. netnice can also cap the bandwidth of a command. Linux only.

Website and man page: <https://muelli.github.io/netnice/>

## Quick start

```sh
netnice check                                  # show which backends work here
netnice -- rsync -a ~/photos backup:photos     # upload a backup as bulk traffic
netnice --down-limit 5mbit -- curl -O URL      # download at most 5 Mbit/s
netnice --backend seccomp -- git fetch         # select a backend
```

Use `--` before the command if the command has options of its own, or if its
name is the same as a netnice subcommand.

## Backends

| Backend   | Needs                                                  | How it works |
|-----------|--------------------------------------------------------|--------------|
| `ebpf`    | `sudo netnice setup` once, systemd user session        | Runs the command in a transient systemd user scope (`systemd-run --user --scope`). A cgroup eBPF program marks every socket in that cgroup. |
| `seccomp` | Linux 5.9 or later, no setup                           | Intercepts `socket(2)` with seccomp user notification and marks each new socket. Use `--block-io-uring` if the command opens sockets through io_uring. |
| `netns`   | `pasta` (package `passt`) or `slirp4netns`, unprivileged user namespaces | Runs the command in a rootless user and network namespace. The only backend that supports `--down-limit` and `--up-limit`. |

`--backend auto` (the default, or `NETNICE_BACKEND`) selects a backend in this order:

1. With `--down-limit` or `--up-limit`: `netns`.
2. `ebpf`, if `netnice setup` installed the hook.
3. `seccomp`, if the kernel permits seccomp user notification.
4. `netns`. Without a limit, this backend does not lower the priority.

`netnice check` shows each backend as ready or not ready, tells you why, and
shows what `auto` selects. Add `--interface IFACE` to also check the qdisc of
an interface. It exits with status 0 if a backend works, else 1.

## Setup and teardown (ebpf backend)

```sh
sudo netnice setup                                       # install the eBPF hook
sudo netnice setup --interface eth0 --bandwidth 37mbit   # also shape eth0 with cake (upload 40 Mbit/s)
sudo netnice setup --persist                             # also run setup at boot (systemd unit)
sudo netnice teardown --interface eth0                   # remove the hook and the root qdisc of eth0
```

`--qdisc` is `cake` (default), `prio`, or `none`, and needs `--interface`.

## Where the priority has an effect

The goal is to protect your own interactive traffic, such as a video stream or a
call, from your own bulk traffic, such as a backup. The marks have an effect only
where packets wait in a queue, and only if the qdisc of that queue sorts by them:

- **cake** with `diffserv4` (or `diffserv3`/`diffserv8`) puts CS1 into the bulk tin.
- **prio** puts `SO_PRIORITY` 2 into the lowest band.
- **Wi-Fi** (WMM) sends CS1 in the background access category.
- The default `fq_codel` and most routers on the internet ignore the marks.

### TCP uploads: TCP-LP

netnice also sets the TCP congestion control of the command to TCP-LP (`lp`,
kernel module `tcp_lp`). A TCP-LP sender watches the delay of its packets. When
a queue fills, the delay grows, and TCP-LP sends less. In theory, the TCP
uploads of the command then give way to your other traffic by themselves, also
in a router that ignores the marks.

In practice, the [end-to-end experiment](docs/proof.md) measured no effect when
the queue is in the router: Linux TCP-LP behaved like normal TCP. Do not rely on
TCP-LP alone. Shape the upload on this host (below); then the marks do the work.

Limits: TCP-LP has an effect only on TCP connections, and only in the upload
direction (the command sends the data). It has no effect on downloads, UDP or
QUIC. The netns backend cannot set it, because pasta or slirp4netns makes the
TCP connections on the host.

`sudo netnice setup` loads `tcp_lp` and adds `lp` to
`net.ipv4.tcp_allowed_congestion_control`. The seccomp backend needs this when
it runs without root. `netnice teardown` removes `lp` from the list again.

```sh
netnice check                                  # the tcp-lp lines show if tcp_lp is ready
sudo netnice setup                             # load tcp_lp and allow lp for all users
netnice --tcp-cc keep -- rsync -a ~/photos backup:photos  # keep the default congestion control
```

TCP-LP and the marks work together. Shaping (below) makes the marks work for
all traffic, also UDP. With shaping, TCP-LP made no further difference in the experiment.

### Wired links: shape the upload on this host

A wired interface (1 Gbit/s) is usually much faster than the internet uplink
(for example 40 Mbit/s upload). Then the queue forms in your router or modem,
not on your host. cake on your host never has a backlog, so it has nothing to
sort. The backup fills the buffer of the router, and the requests and ACKs of
your video stream wait behind it. The video stalls.

To move the queue to your host, shape the interface to slightly less than your
uplink. Measure your upload rate with a speed test while nothing else uses the
network, and use 90 to 95 percent of it. If you measured 40 Mbit/s:

```sh
ip route get 1.1.1.1                                    # "dev eth0" is your uplink interface
sudo netnice setup --interface eth0 --bandwidth 37mbit  # cake bandwidth 37mbit diffserv4
netnice check --interface eth0                          # shows the bandwidth of cake
tc -s qdisc show dev eth0                               # the Bulk column counts netnice traffic
```

Now cake on `eth0` sends the video stream's requests and ACKs first, and the
backup fills the gaps. Add `--persist` to keep the setting after a reboot. If the
rate is too high, the queue stays in the router; if it is too low, you waste a
little bandwidth. Without `--bandwidth`, `netnice setup` and `netnice check`
warn you about this. Without root, you can cap the backup with `--up-limit`
(netns backend) instead.

Wi-Fi needs no shaping when the Wi-Fi link is the slowest link: the driver
already queues each WMM access category on your host.

### Downloads

netnice does not shape the download direction. Incoming packets carry the DSCP
of the remote sender, not CS1, so a qdisc on your host cannot tell them apart.
To keep a download from filling your downlink, cap it with `--down-limit`.

## Does it work?

An [end-to-end experiment](docs/proof.md) runs in CI. It emulates a home
router with a 20 Mbit/s upload and a 300 ms buffer, and uploads with 4 TCP
streams under netnice while a video, a call and a latency probe run. With
`netnice setup --interface IFACE --bandwidth RATE`, the probe stays at 48 ms
(p95; 322 ms without netnice), the video gets its full 20 Mbit/s (6.1 without),
the call loses no packets, and the upload keeps 92% of its throughput. TCP-LP
alone, without local shaping, had no measurable effect in this experiment.
[docs/proof.md](docs/proof.md) has the numbers and the reasons.

## Bandwidth limits

`--down-limit RATE` and `--up-limit RATE` cap the bandwidth of the command.
Examples of RATE: `500kbit`, `10mbit`, `1gbit`, `2MB/s`, `512KiB/s`.
They select the netns backend.

## Exit status

| Status | Meaning |
|--------|---------|
| 125    | netnice failed |
| 126    | the command exists but cannot run |
| 127    | the command was not found |
| other  | the exit status of the command |

If a signal stops the command, netnice stops itself with the same signal.

## Logging

netnice shows warnings and errors on stderr. `-v` adds info, `-vv` debug, and
`-vvv` trace messages. `-q` shows errors only. `NETNICE_LOG=trace` (or `error`,
`warn`, `info`, `debug`, `off`) overrides these options.

## Shell completions and man page

```sh
netnice completions bash > ~/.local/share/bash-completion/completions/netnice
netnice completions zsh  > ~/.zfunc/_netnice    # a directory in your $fpath
netnice completions fish > ~/.config/fish/completions/netnice.fish
mkdir -p ~/.local/share/man/man1 && netnice manpage > ~/.local/share/man/man1/netnice.1
```

`completions` also supports `elvish` and `powershell`. The release tarballs
contain the man page and the bash, zsh and fish completions.

## Install

The commands in this section work in bash, zsh and fish.

### Debian and Ubuntu (APT repository)

The signed APT repository at <https://muelli.github.io/netnice/> has
packages for amd64 and arm64. Get the key and show its fingerprint:

```sh
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://muelli.github.io/netnice/netnice-archive-keyring.asc \
  | sudo tee /etc/apt/keyrings/netnice.asc > /dev/null
gpg --show-keys /etc/apt/keyrings/netnice.asc
```

The fingerprint must be `1933774CD528CCF421B058BF4868815D722EB062`. The
[website](https://muelli.github.io/netnice/#apt) shows the same value. If it
differs, remove `/etc/apt/keyrings/netnice.asc` and stop. Then add the source
and install netnice:

```sh
printf '%s\n' 'Types: deb' 'URIs: https://muelli.github.io/netnice/' \
  'Suites: stable' 'Components: main' 'Signed-By: /etc/apt/keyrings/netnice.asc' \
  | sudo tee /etc/apt/sources.list.d/netnice.sources > /dev/null
sudo apt update
sudo apt install netnice
```

The suite `testing` adds release candidates, and the suite `nightly` has a
package for each commit on `main`. See
[docs/apt-repository.md](docs/apt-repository.md). A nightly package has a
Debian version like `0.1.0~rc1+git20261130190000.9cbaabf7`, but
`netnice --version` shows the version in `Cargo.toml`.

Each release also has a `.deb` file for amd64 and arm64, with the same binary
as the tarball. Install it with `sudo apt install ./netnice-0.1.0-rc2-amd64.deb`.

### Release binaries

Static binaries for x86_64 and aarch64 are on the
[releases page](https://github.com/muelli/netnice/releases). Download one,
verify it, then unpack it. Replace `0.1.0-rc2` with the version you want. On
aarch64, write `aarch64` instead of `x86_64`. The
[website](https://muelli.github.io/netnice/#binaries) shows these commands
for the newest version.

```sh
gh release download v0.1.0-rc2 --repo muelli/netnice --pattern 'netnice-0.1.0-rc2-x86_64-unknown-linux-musl.tar.gz*'
cosign verify-blob \
  --bundle netnice-0.1.0-rc2-x86_64-unknown-linux-musl.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/muelli/netnice/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  netnice-0.1.0-rc2-x86_64-unknown-linux-musl.tar.gz
gh attestation verify netnice-0.1.0-rc2-x86_64-unknown-linux-musl.tar.gz --repo muelli/netnice
tar xzf netnice-0.1.0-rc2-x86_64-unknown-linux-musl.tar.gz
install -m 0755 netnice-0.1.0-rc2-x86_64-unknown-linux-musl/netnice ~/.local/bin/
```

`SHA256SUMS` has its own `.sigstore.json` bundle. Verify it the same way, then
run `sha256sum --check --ignore-missing SHA256SUMS`.

### From source

```sh
cargo install --locked --git https://github.com/muelli/netnice
```

## Build

You need Rust (the version in `rust-toolchain.toml`) and clang. Clang compiles
`ebpf/netnice.bpf.c`. Set `CLANG=/path/to/clang` to select a clang.

```sh
cargo build --release --locked
cargo build --release --locked --no-default-features   # without clang and without the ebpf backend
cargo test --locked
```

`cargo test` also checks the project rules (`tests/style.rs`): every `.rs` and
`.c` file starts with an SPDX license line, and no comment has more lines than
the code it describes.

## Reproducible builds

The release workflow uses `scripts/build-release.sh`. Builds from the same tag
with the same toolchain give the same tarball. The release notes show the clang
and linker versions. To reproduce a release on Ubuntu 24.04:

```sh
git clone https://github.com/muelli/netnice
cd netnice
git checkout v0.1.0-rc2
sudo apt-get install clang-18
rustup target add x86_64-unknown-linux-musl
env CLANG=clang-18 scripts/build-release.sh x86_64-unknown-linux-musl
sha256sum dist/*.tar.gz    # compare with SHA256SUMS of the release
```

`scripts/build-release.sh` sets `SOURCE_DATE_EPOCH` to the time of the
checked out commit. The `.deb` packages contain the same binary:
`debian/rules` runs the same script, and the release workflow checks that the
binaries are equal.

## License

Copyright the netnice authors. netnice is free software: you can redistribute
it and modify it under the terms of the GNU Affero General Public License,
version 3 or (at your option) any later version. See [LICENSE](LICENSE).
SPDX-License-Identifier: `AGPL-3.0-or-later`.
