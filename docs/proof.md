# Does netnice work? An end-to-end experiment

netnice claims that a bulk upload under netnice gives way to your other
traffic, so that your video stream or call stays fast while your backup
uploads. This page describes an experiment that tests this claim on every CI
run, and the numbers of a real run.

## Result in short

Measured in [CI run 46560210244](https://github.com/muelli/netnice/actions/runs/46560210244) (job `e2e`) (GitHub `ubuntu-24.04` runner,
kernel 7.0.0-1018-aws), medians of 3 runs per scenario:

- **Local shaping with `netnice setup --interface IFACE --bandwidth RATE` works.**
  With cake on the client interface and the bulk upload under netnice, the
  latency probe has a p95 of 48 ms instead of 322 ms, the video download gets
  its full 20 Mbit/s instead of 6.1 Mbit/s, and the UDP video call loses no
  packets. The upload still gets 12.0 Mbit/s of the 13.1 Mbit/s that it gets
  without netnice. The ebpf and the seccomp backends give the same numbers.
- **The marks add protection on top of cake.** cake alone (bulk not marked)
  already protects the sparse flows (probe and video requests), because cake
  queues each flow separately. But a call that sends more than its fair share
  (6 Mbit/s against 4 bulk streams) loses 24.2% of its packets with cake
  alone, and 0% when the bulk upload is marked.
- **TCP-LP alone did not work.** Without local shaping, the queue is in the
  router. netnice then relies on TCP-LP. The bulk sockets really use `lp`
  (checked with `ss`), but the probe p95 stays at 324 ms, the same as without
  netnice. See [Why TCP-LP has no effect here](#why-tcp-lp-has-no-effect-here).
- **The marks alone do nothing when the queue is in the router**, as the
  README says. A prio qdisc without shaping also does nothing.
- **The ebpf backend works end to end.** `netnice -b ebpf` runs the command in
  a `systemd-run --user --scope` unit under `netnice.slice`, and the eBPF hook
  sets DSCP CS1, priority 2 and TCP-LP on its sockets.

## Topology

```
 this host (client)       router namespace                      server namespace
+-------------------+     +-------------------------------+     +-------------------+
| nne2e-cli         |<--->| nne2e-rc             nne2e-rs |<--->| nne2e-srv         |
| 10.77.1.1         |veth | download:             upload: |veth | 10.77.2.2         |
| cake in B and C,  |     | tbf 50 Mbit/s   tbf 20 Mbit/s |     | netem 20 ms delay |
| prio in D         |     | 50 ms buffer      300 ms FIFO |     |                   |
+-------------------+     +-------------------------------+     +-------------------+
```

The client is the host itself, not a namespace. Thus `netnice setup`, the
systemd user manager and `systemd-run --user --scope` work as on a desktop.
The router namespace emulates a home router or modem: the upload is 20 Mbit/s
with a FIFO buffer of 300 ms (bufferbloat), the download 50 Mbit/s with a
buffer of 50 ms. The server namespace adds 20 ms of base delay. The client
interface is fast, so without a local qdisc the queue forms in the router, as
on a wired desktop.

## Flows

All flows run at the same time. The bulk upload runs as an unprivileged user
(`runner` in CI), plain in the baselines and under netnice in the netnice
scenarios. All other flows run without netnice.

| Flow | What it is | Metric |
|------|------------|--------|
| bulk | 4 TCP streams that upload as fast as they can (a backup with parallel transfers) | goodput at the server |
| probe | TCP request and reply of 64 bytes each, every 50 ms | round-trip time p50, p95 |
| ping | ICMP echo every 200 ms | round-trip time p50 |
| video | a DASH-like player: requests a segment of 1.25 MB every 0.5 s (20 Mbit/s) | goodput; percentage of segments not complete 0.5 s after they were due ("late") |
| call | UDP upload at 6 Mbit/s, 1200-byte datagrams (a video call or live stream) | one-way delay p95, loss |

The requests and ACKs of the video go through the upload queue. That is the
real complaint: the backup fills the router buffer, and the video waits for
its own requests and ACKs.

Each run has a warm-up of 4 s and a measurement window of 10 s. The script
flushes the TCP metrics cache and waits 2 s between runs, and runs the
scenarios round robin, 3 times each. The tables show medians over the runs.

## Scenarios

| Name | Local qdisc | Bulk upload | Expected |
|------|-------------|-------------|----------|
| idle | none | no upload | reference: the best case |
| base | none | plain | baseline: bufferbloat |
| A-seccomp | none | `netnice -b seccomp` (TCP-LP) | TCP-LP gives way |
| A-ebpf | none | `netnice -b ebpf` (TCP-LP from the eBPF hook) | TCP-LP gives way |
| A-ts2 | none | as A-seccomp, with `net.ipv4.tcp_timestamps=2` | diagnosis only |
| A-marks | none | `netnice -b seccomp --tcp-cc keep` | no effect: the router ignores the marks |
| B-cake | cake by `netnice setup --interface nne2e-cli --bandwidth 19mbit` | plain | control: cake without marks |
| B-seccomp | as B-cake | `netnice -b seccomp --tcp-cc keep` | effect of the marks |
| B-ebpf | as B-cake | `netnice -b ebpf --tcp-cc keep` | effect of the marks |
| C-ebpf | as B-cake | `netnice -b ebpf` (marks and TCP-LP) | marks and TCP-LP together |
| D-prio | prio by `netnice setup --interface nne2e-cli --qdisc prio` | `netnice -b ebpf --tcp-cc keep` | no effect: prio cannot shape |

`--tcp-cc keep` in B separates the effect of the marks from the effect of
TCP-LP. The cake rate is 95% of the router upload rate.

## Results

| scenario | probe p50 ms | probe p95 ms | ping p50 ms | video Mbit/s | video late % | call delay p95 ms | call loss % | bulk Mbit/s | bulk sockets (cc, DSCP, priority) |
|---|---|---|---|---|---|---|---|---|---|
| idle | 20 | 47 | 20 | 20.0 | 0 | 0 | 0.0 | 0.0 | no sample |
| base | 292 | 322 | 292 | 6.1 | 100 | 306 | 0.1 | 13.1 | cubic tos 0x0 prio 0 (12/12) |
| A-seccomp | 269 | 324 | 273 | 7.1 | 100 | 305 | 0.0 | 13.0 | lp tos 0x20 prio 2 (12/12) |
| A-ebpf | 282 | 323 | 281 | 6.9 | 100 | 304 | 0.0 | 13.1 | lp tos 0x20 prio 2 (12/12) |
| A-ts2 | 135 | 211 | 168 | 14.3 | 95 | 189 | 0.0 | 12.7 | lp tos 0x20 prio 2 (12/12) |
| A-marks | 292 | 323 | 292 | 6.6 | 100 | 306 | 0.2 | 13.1 | cubic tos 0x20 prio 2 (12/12) |
| B-cake | 21 | 47 | 21 | 20.0 | 0 | 21 | 24.2 | 12.3 | cubic tos 0x0 prio 0 (12/12); cake Bulk tin 0% of bytes |
| B-seccomp | 21 | 49 | 21 | 20.0 | 0 | 1 | 0.0 | 12.0 | cubic tos 0x20 prio 2 (12/12); cake Bulk tin 67% of bytes |
| B-ebpf | 21 | 48 | 21 | 20.0 | 0 | 1 | 0.0 | 12.0 | cubic tos 0x20 prio 2 (12/12); cake Bulk tin 67% of bytes |
| C-ebpf | 21 | 49 | 21 | 20.0 | 0 | 1 | 0.0 | 12.0 | lp tos 0x20 prio 2 (12/12); cake Bulk tin 67% of bytes |
| D-prio | 292 | 327 | 291 | 6.7 | 100 | 306 | 0.2 | 13.1 | cubic tos 0x20 prio 2 (12/12) |

The last column shows what `ss -tni --tos` found on the bulk sockets in the
middle of each run, and for cake, the share of the bytes that cake sent in its
Bulk tin. It shows that the marks and the congestion control are really set,
and that they are absent in the baselines.

The runs are very repeatable: the three runs of a scenario differ by a few
milliseconds and less than 1 Mbit/s. Development runs with a measurement
window of 15 s gave the same picture.

## Pass criteria

The script checks these criteria, so that CI fails if the effect disappears.
They apply to B-ebpf, B-seccomp and C-ebpf. The values have a margin to the
measured numbers:

| Metric | Criterion | Measured |
|--------|-----------|----------|
| probe p95 | at most 100 ms, and at most 0.33 x baseline | 48 to 49 ms, 0.15 x |
| video goodput | at least 18 Mbit/s, and at least 1.5 x baseline | 20.0 Mbit/s, 3.3 x |
| late video segments | at most 10% | 0% |
| call loss | at most 2% | 0% (cake without marks: 24.2%) |
| call delay p95 | at most 50 ms | 1 ms |
| bulk goodput | at least 0.75 x baseline (netnice must not starve the backup) | 0.92 x |
| cake Bulk tin | at least 40% of the bytes on the interface | 67% |

The job also checks that the bulk sockets carry the marks (DSCP CS1,
priority 2) and the congestion control of each scenario, and it fails if a
core scenario (A-seccomp, B-ebpf) cannot run. TCP-LP alone (A) shows no
effect, so it has no criterion. The report shows its ratios as information.

## Why TCP-LP has no effect here

In A-seccomp and A-ebpf the bulk sockets use `lp`, but they fill the 300 ms
router buffer like the default cubic does. A diagnosis run (A-ts2) sets
`net.ipv4.tcp_timestamps=2`, which turns off the random offsets of the TCP
timestamps. Then TCP-LP backs off in part: probe p50 135 ms instead of
292 ms, video 14.3 Mbit/s instead of 6.1 Mbit/s.

Our reading of `net/ipv4/tcp_lp.c` explains this. TCP-LP estimates the
one-way delay as the difference between the timestamp of the receiver
(TSval) and the echo of its own timestamp (TSecr), in 32-bit arithmetic.
Since Linux 4.10, each side adds a random offset to its timestamps (the
default `tcp_timestamps=1`), so this difference is a random 32-bit number.
TCP-LP keeps 8 times the smoothed delay in a 32-bit field. When the
difference is 2^29 or more (7 of 8 random values), this field overflows, the
"within threshold" test is always true, and TCP-LP never reduces its window.
It then behaves like Reno. Between hosts on the internet, the timestamp clocks
of the two sides also have unrelated start values, so we expect the same
problem there. This is an explanation, not a proof: the experiment shows only
that TCP-LP had no effect with the default timestamps, and some effect without
the offsets.

## Limitations

- The router is emulated with tbf and netem in a namespace on one host, not a
  real modem. All flows share one machine and one clock.
- TCP-LP affects only TCP uploads. The download direction is not shaped by
  netnice (the 50 ms download buffer causes the probe p95 of about 48 ms, also
  in the idle reference).
- The flows are generators in Python, not a real backup tool or video player.
  The video is an approximation of a DASH player with short segments.
- One set of rates (20/50 Mbit/s, 300 ms buffer, 20 ms base RTT) and one
  kernel. Other buffers, rates or numbers of bulk streams give other numbers.
- cake shapes at 95% of the emulated rate, which is exact here. On a real
  line, the user must measure the upload rate.

## Run it yourself

The script needs root, `ip`, `tc`, `ss` and Python 3. For all scenarios it
also needs the kernel modules `sch_cake`, `sch_prio`, `sch_netem` and
`tcp_lp`, and for the ebpf backend a user with a systemd user manager. It
skips the scenarios that cannot run and tells you why. It removes its
namespaces, its qdiscs and the netnice setup when it exits, and it refuses to
run if `netnice setup` is already active. These commands work in bash, zsh
and fish:

```sh
cargo build --release
sudo scripts/e2e/run.sh --quick                  # 1 run per scenario, shorter
sudo scripts/e2e/run.sh --user $USER             # the full experiment, as in CI
sudo scripts/e2e/run.sh --only base,B-ebpf --reps 5
```

The script writes the table to stdout and the medians, all runs and the
checks to `e2e-results.json` (`--out FILE`). `--keep` keeps the raw files of
each run (in `/tmp/netnice-e2e.*`), `--no-check` skips the pass criteria, and
`--cc NAME` tests another congestion control instead of `lp`. CI runs the
script in the `e2e` job of `.github/workflows/ci.yml` and keeps the JSON file
as the artifact `e2e-results`.
