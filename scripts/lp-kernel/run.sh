#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# TCP-LP on a real kernel: bulk uploads through a FIFO bottleneck.
#
#   [lpk-cli] lpk-c <-> lpk-rc [lpk-rtr] lpk-rs <-> lpk-s [lpk-srv]
#
# The router namespace has an upload of 20 Mbit/s with a 300 ms FIFO (tbf) and a download of
# 50 Mbit/s with a 50 ms FIFO. The server adds 20 ms (netem) to its packets.
# The client sends bulk TCP to the server with the congestion control of the scenario, and a
# latency probe (cubic) measures the round-trip time through the same queue.
# All three are separate network namespaces, so the host network is not touched.
# net.ipv4.tcp_timestamps is set to --ts in the client and in the server namespace.
#
# Scenarios, for each congestion control of --ccs:
#   b4   4 bulk flows of the cc
#   b1   1 bulk flow of the cc
#   mix  1 bulk flow of the cc and 1 bulk flow of cubic, started together
# plus "idle" (probe only). --debug lists extra runs with dynamic debug of the module enabled,
# as CC:SCENARIO (for example lp:b1). Their pr_debug lines are read from /dev/kmsg.
#
# Usage: sudo scripts/lp-kernel/run.sh --ts 1|2 --out DIR [--reps N] [--ccs "cubic lp ..."]
#                                      [--debug "lp:b1 lp:b4"] [--warmup S] [--measure S]

set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

UP_RATE=20mbit
UP_BUFFER_MS=300
DOWN_RATE=50mbit
DOWN_BUFFER_MS=50
BASE_DELAY_MS=20
PORT_BULK=5301
PORT_ECHO=5302

ts=""
out=""
reps=3
ccs="cubic reno lp lp_o lp_m lp_f"
debug=""
warmup=5
measure=20
settle=2

die() {
	echo "run.sh: $*" >&2
	exit 2
}
log() { echo "[lpk $(date +%T)] $*" >&2; }

while [ $# -gt 0 ]; do
	case $1 in
	--ts) ts=$2; shift ;;
	--out) out=$2; shift ;;
	--reps) reps=$2; shift ;;
	--ccs) ccs=$2; shift ;;
	--debug) debug=$2; shift ;;
	--warmup) warmup=$2; shift ;;
	--measure) measure=$2; shift ;;
	-h | --help)
		sed -n '3,24p' "$0" | sed 's/^# \{0,1\}//'
		exit 0
		;;
	*) die "unknown option $1" ;;
	esac
	shift
done
[ "$ts" = 1 ] || [ "$ts" = 2 ] || die "--ts must be 1 or 2"
[ -n "$out" ] || die "--out is missing"
[ "$(id -u)" -eq 0 ] || die "needs root"
mkdir -p "$out"
out=$(cd "$out" && pwd)
py=$(command -v python3)
bench=$here/lpbench.py

ns_cli=lpk-cli
ns_rtr=lpk-rtr
ns_srv=lpk-srv
srv_ip=10.78.2.2
pids=()

cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	for ns in "$ns_cli" "$ns_srv" "$ns_rtr"; do
		if ip netns pids "$ns" >/dev/null 2>&1; then
			ip netns pids "$ns" | xargs -r kill 2>/dev/null || true
		fi
		ip netns del "$ns" 2>/dev/null || true
	done
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

in_cli() { ip netns exec "$ns_cli" "$@"; }
in_rtr() { ip netns exec "$ns_rtr" "$@"; }
in_srv() { ip netns exec "$ns_srv" "$@"; }

for ns in "$ns_cli" "$ns_srv" "$ns_rtr"; do ip netns del "$ns" 2>/dev/null || true; done
ip netns add "$ns_cli"
ip netns add "$ns_rtr"
ip netns add "$ns_srv"
ip link add lpk-c netns "$ns_cli" type veth peer name lpk-rc netns "$ns_rtr"
ip link add lpk-s netns "$ns_srv" type veth peer name lpk-rs netns "$ns_rtr"
in_cli ip addr add 10.78.1.1/24 dev lpk-c
in_cli ip link set lo up
in_cli ip link set lpk-c up
in_cli ip route add default via 10.78.1.2
in_rtr ip addr add 10.78.1.2/24 dev lpk-rc
in_rtr ip addr add 10.78.2.1/24 dev lpk-rs
in_rtr ip link set lo up
in_rtr ip link set lpk-rc up
in_rtr ip link set lpk-rs up
in_rtr sysctl -qw net.ipv4.ip_forward=1
in_srv ip addr add "$srv_ip/24" dev lpk-s
in_srv ip link set lo up
in_srv ip link set lpk-s up
in_srv ip route add default via 10.78.2.1

in_rtr tc qdisc add dev lpk-rs root tbf rate "$UP_RATE" burst 20k latency "${UP_BUFFER_MS}ms"
in_rtr tc qdisc add dev lpk-rc root tbf rate "$DOWN_RATE" burst 40k latency "${DOWN_BUFFER_MS}ms"
modprobe -q sch_netem 2>/dev/null || true
in_srv tc qdisc add dev lpk-s root netem delay "${BASE_DELAY_MS}ms" limit 100000

for ns in "$ns_cli" "$ns_srv"; do
	ip netns exec "$ns" sysctl -qw net.ipv4.tcp_timestamps="$ts"
	ip netns exec "$ns" sysctl -qw net.ipv4.tcp_no_metrics_save=1
	ip netns exec "$ns" sysctl -qw net.ipv4.tcp_congestion_control=cubic
done

for cc in $ccs; do
	grep -qw "$cc" /proc/sys/net/ipv4/tcp_available_congestion_control || die "$cc is not available"
done

{
	echo "{"
	echo "\"ts\": $ts, \"reps\": $reps, \"warmup_s\": $warmup, \"measure_s\": $measure,"
	echo "\"up_rate\": \"$UP_RATE\", \"up_buffer_ms\": $UP_BUFFER_MS, \"down_rate\": \"$DOWN_RATE\","
	echo "\"down_buffer_ms\": $DOWN_BUFFER_MS, \"base_delay_ms\": $BASE_DELAY_MS,"
	echo "\"kernel\": \"$(uname -r)\", \"kernel_version\": \"$(tr -d '"' </proc/version)\","
	echo "\"available_cc\": \"$(cat /proc/sys/net/ipv4/tcp_available_congestion_control)\","
	echo "\"ts_cli\": $(in_cli cat /proc/sys/net/ipv4/tcp_timestamps), \"ts_srv\": $(in_srv cat /proc/sys/net/ipv4/tcp_timestamps)"
	echo "}"
} >"$out/config.json"
in_rtr tc -s qdisc show >"$out/router-qdisc-before.txt"

add() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.3f", a + b }'; }
sleep_until() {
	local d
	d=$(awk -v t="$1" -v n="$EPOCHREALTIME" 'BEGIN { d = t - n; printf "%.3f", (d > 0 ? d : 0) }')
	sleep "$d"
}

# The ccs of the bulk connections of a scenario.
flows_of() {
	local cc=$1 setup=$2
	case $setup in
	b4) echo "$cc,$cc,$cc,$cc" ;;
	b1) echo "$cc" ;;
	mix) echo "$cc,cubic" ;;
	idle) echo "" ;;
	*) die "unknown scenario $setup" ;;
	esac
}

# run_once DIR CC SETUP DEBUG(0|1)
run_once() {
	local dir=$1 cc=$2 setup=$3 dbg=$4
	mkdir -p "$dir"
	local flows module=""
	flows=$(flows_of "$cc" "$setup")
	local t0 start end until srv_until
	t0=$(add "$EPOCHREALTIME" 1.5)
	start=$(add "$t0" "$warmup")
	end=$(add "$start" "$measure")
	until=$(add "$end" 0.5)
	srv_until=$(add "$until" 1.5)
	if [ "$dbg" -eq 1 ]; then
		module=tcp_$cc
		grep -F "[$module]" /sys/kernel/debug/dynamic_debug/control >"$dir/dyndbg-sites.txt" || true
		cat /proc/sys/kernel/printk >"$dir/printk.txt"
		"$py" "$bench" kmsg --until "$(add "$until" 1)" --out "$dir/kmsg.txt" &
		pids+=($!)
		sleep 0.3
		echo "module $module +p" >/sys/kernel/debug/dynamic_debug/control
	fi
	printf '{"cc": "%s", "setup": "%s", "flows": "%s", "ts": %s, "debug": %s, "start": %s, "end": %s, "mono_ms_t0": %s}\n' \
		"$cc" "$setup" "$flows" "$ts" "$dbg" "$start" "$end" \
		"$("$py" -c 'import time; print(time.clock_gettime_ns(time.CLOCK_MONOTONIC) // 1000000)')" >"$dir/run.json"
	in_srv "$py" "$bench" sink --port $PORT_BULK --until "$srv_until" --out "$dir/sink.json" &
	pids+=($!)
	in_srv "$py" "$bench" echo --port $PORT_ECHO --until "$srv_until" &
	pids+=($!)
	sleep_until "$t0"
	in_cli "$py" "$bench" probe --dst $srv_ip --port $PORT_ECHO --until "$until" --out "$dir/probe.json" &
	pids+=($!)
	if [ -n "$flows" ]; then
		in_cli "$py" "$bench" bulk --dst $srv_ip --port $PORT_BULK --cc "$flows" --until "$until" --out "$dir/bulk.json" &
		pids+=($!)
	fi
	sleep_until "$(add "$start" "$(awk -v m="$measure" 'BEGIN { print m / 2 }')")"
	in_cli ss -tni state established dst $srv_ip >"$dir/ss.txt" 2>&1 || true
	local failed=0
	for p in "${pids[@]}"; do wait "$p" || failed=1; done
	pids=()
	if [ "$dbg" -eq 1 ]; then
		echo "module $module -p" >/sys/kernel/debug/dynamic_debug/control
	fi
	in_rtr tc -s qdisc show dev lpk-rs >"$dir/router.txt"
	[ "$failed" -eq 0 ] || log "$dir: a process failed"
	"$py" "$here/analyze.py" run --dir "$dir" >"$dir/metrics.json"
	"$py" "$here/analyze.py" line --dir "$dir" >&2
	sleep "$settle"
}

scen=(idle)
for cc in $ccs; do scen+=("$cc:b4" "$cc:b1" "$cc:mix"); done

for rep in $(seq 1 "$reps"); do
	for s in "${scen[@]}"; do
		if [ "$s" = idle ]; then
			log "rep $rep: idle"
			run_once "$out/runs/idle-ts$ts@$rep" none idle 0
			continue
		fi
		cc=${s%%:*}
		setup=${s#*:}
		log "rep $rep: $cc $setup"
		run_once "$out/runs/$cc-$setup-ts$ts@$rep" "$cc" "$setup" 0
	done
done

for d in $debug; do
	cc=${d%%:*}
	setup=${d#*:}
	log "debug: $cc $setup"
	run_once "$out/debug/$cc-$setup-ts$ts" "$cc" "$setup" 1
done

"$py" "$here/analyze.py" summary --root "$out" --json "$out/summary.json" >"$out/summary.md"
log "done: $out/summary.md"
