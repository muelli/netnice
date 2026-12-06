#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# TCP-LP reproducer: one TCP-LP upload at a time through a 20 Mbit/s
# bottleneck with a 300 ms FIFO and a 20 ms base RTT, in three network
# namespaces. For each connection it reads the pr_debug() lines of
# tcp_lp_pkts_acked(): "no THR" counts the lines without LP_WITHIN_THR
# (010), on which TCP-LP cuts cwnd; owd_min is from the last line and is
# about the TS offset C. With C >= 2^29 (536870912), at most one line
# (the first, all fields 0) lacks THR: TCP-LP never cuts for delay.
# Needs root, iproute2, iperf3, ping, CONFIG_DYNAMIC_DEBUG and debugfs.
# Usage: tcp_lp-repro.sh [tcp_timestamps (default 1)] [connections (8)]
set -eu
ts=${1:-1}
n=${2:-8}
dd=/sys/kernel/debug/dynamic_debug/control
c="ip netns exec lpr-c" r="ip netns exec lpr-r" s="ip netns exec lpr-s"
tmp=$(mktemp -d)
cleanup() {
	kill $(jobs -p) 2>/dev/null || true
	echo "module tcp_lp -p" >"$dd" 2>/dev/null || true
	for ns in lpr-c lpr-r lpr-s; do
		ip netns pids $ns 2>/dev/null | xargs -r kill 2>/dev/null || true
		ip netns del $ns 2>/dev/null || true
	done
	rm -rf "$tmp"
}
trap cleanup EXIT
modprobe tcp_lp 2>/dev/null || true
grep -qw lp /proc/sys/net/ipv4/tcp_available_congestion_control
mountpoint -q /sys/kernel/debug || mount -t debugfs none /sys/kernel/debug
for ns in lpr-c lpr-r lpr-s; do ip netns add $ns; done
ip link add c0 netns lpr-c type veth peer name r0 netns lpr-r
ip link add s0 netns lpr-s type veth peer name r1 netns lpr-r
$c ip addr add 10.9.1.1/24 dev c0
$r ip addr add 10.9.1.2/24 dev r0
$r ip addr add 10.9.2.1/24 dev r1
$s ip addr add 10.9.2.2/24 dev s0
for d in "$c c0" "$c lo" "$r r0" "$r r1" "$s s0" "$s lo"; do
	${d% *} ip link set ${d##* } up
done
$c ip route add default via 10.9.1.2
$s ip route add default via 10.9.2.1
$r sysctl -qw net.ipv4.ip_forward=1
$r tc qdisc add dev r1 root tbf rate 20mbit burst 20k latency 300ms
$s tc qdisc add dev s0 root netem delay 20ms limit 100000
$c sysctl -qw net.ipv4.tcp_timestamps="$ts"
$s sysctl -qw net.ipv4.tcp_timestamps="$ts"
$s iperf3 -s -D
sleep 1
echo "tcp_timestamps=$ts, kernel $(uname -r)"
echo "conn  lines  no THR     owd_min  ping avg"
for i in $(seq "$n"); do
	dmesg -C
	dmesg -w >"$tmp/log" &
	log=$!
	echo "module tcp_lp +p" >"$dd"
	$c ping -q -i 0.2 -c 45 10.9.2.2 >"$tmp/ping" &
	ping=$!
	$c iperf3 -c 10.9.2.2 -C lp -t 10 >/dev/null
	wait $ping
	echo "module tcp_lp -p" >"$dd"
	sleep 0.5
	kill $log
	awk -F'|' -v i="$i" -v p="$(awk -F/ '/^rtt/ { print $5 }' "$tmp/ping")" '
		/TCP-LP:/ { f = $1; sub(/.*TCP-LP: */, "", f); n++; m = $4 + 0
			    if (!(substr(f, length(f) - 1, 1) % 2)) u++ }
		END { printf "%4d  %5d  %6d  %10u  %5.0f ms\n", i, n, u, m, p }
	' "$tmp/log"
done
