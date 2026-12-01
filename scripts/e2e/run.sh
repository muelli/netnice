#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# End-to-end experiment: does a bulk upload under netnice give way to other traffic?
#
# Topology. This host is the client. Two network namespaces are the router and the server:
#
#   host (client) nne2e-cli <-> nne2e-rc [router] nne2e-rs <-> nne2e-srv [server]
#
# The router has a slow upload with a deep FIFO buffer (bufferbloat), and a faster download.
# Each scenario runs a bulk upload (plain or under netnice) together with interactive flows:
# a TCP latency probe, ping, a video download in segments and a UDP video call upload.
#
# Usage: sudo scripts/e2e/run.sh [--quick] [--reps N] [--out FILE] [--netnice PATH] [--user USER]
#                                [--cc NAME] [--only NAME,...] [--no-check] [--keep]
# The script needs root. It removes its namespaces, qdiscs and the netnice setup on exit.

set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)

# Emulated link. The upload FIFO holds UP_BUFFER_MS of data at UP_RATE.
UP_RATE=20mbit
UP_BUFFER_MS=300
DOWN_RATE=50mbit
DOWN_BUFFER_MS=50
BASE_RTT_MS=20
# netnice setup shapes the client interface to 95 percent of the upload rate.
CAKE_RATE=19mbit
# Flows.
BULK_STREAMS=4
VIDEO_SEGMENT=1250000
VIDEO_PERIOD=0.5
CALL_RATE=6000000
PORT_BULK=5201
PORT_ECHO=5202
PORT_VIDEO=5203
PORT_CALL=5204

reps=3
warmup=4
measure=10
settle=2
out=$PWD/e2e-results.json
netnice=""
user=""
cc="lp"
only=""
check=1
keep=0

die() {
	echo "run.sh: $*" >&2
	exit 2
}
log() { echo "[e2e $(date +%T)] $*" >&2; }

while [ $# -gt 0 ]; do
	case $1 in
	--quick)
		reps=1
		warmup=3
		measure=8
		settle=2
		;;
	--reps) reps=$2; shift ;;
	--out) out=$2; shift ;;
	--netnice) netnice=$2; shift ;;
	--user) user=$2; shift ;;
	--cc) cc=$2; shift ;;
	--only) only=$2; shift ;;
	--no-check) check=0 ;;
	--keep) keep=1 ;;
	-h | --help)
		sed -n '3,17p' "$0" | sed 's/^# \{0,1\}//'
		exit 0
		;;
	*) die "unknown option $1" ;;
	esac
	shift
done

[ "$(id -u)" -eq 0 ] || die "needs root. Run: sudo $0"
for tool in ip tc ss python3 runuser; do
	command -v "$tool" >/dev/null || die "$tool not found"
done
py=$(command -v python3)

if [ -z "$netnice" ]; then
	if [ -x "$repo/target/release/netnice" ]; then
		netnice=$repo/target/release/netnice
	else
		netnice=$(command -v netnice) || die "netnice not found. Run cargo build --release, or use --netnice PATH"
	fi
fi
[ -x "$netnice" ] || die "$netnice is not executable"

# The bulk command runs as this user. The ebpf backend needs a user with a systemd user manager.
if [ -z "$user" ]; then
	if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
		user=$SUDO_USER
	elif id runner >/dev/null 2>&1; then
		user=runner
	else
		user=root
	fi
fi
uid=$(id -u "$user") || die "no user $user"

if [ -e /run/netnice/ebpf ]; then
	die "netnice setup is already active on this host. This script would remove it. Run netnice teardown first"
fi

ns_rtr=nne2e-rtr
ns_srv=nne2e-srv
cli_if=nne2e-cli
cli_ip=10.77.1.1
rtr_cli_ip=10.77.1.2
srv_ip=10.77.2.2

work=$(mktemp -d /tmp/netnice-e2e.XXXXXX)
chmod 755 "$work"
cp "$here/flows.py" "$netnice" "$work/"
chmod 755 "$work/flows.py" "$work/netnice"
nn=$work/netnice
flows=$work/flows.py
allowed_before=$(cat /proc/sys/net/ipv4/tcp_allowed_congestion_control)
timestamps_before=$(cat /proc/sys/net/ipv4/tcp_timestamps)
did_setup=0
did_linger=0
pids=()

cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	pkill -f "$work/flows.py" 2>/dev/null || true
	for ns in "$ns_srv" "$ns_rtr"; do
		if ip netns pids "$ns" >/dev/null 2>&1; then
			ip netns pids "$ns" | xargs -r kill 2>/dev/null || true
		fi
	done
	if [ "$did_setup" -eq 1 ]; then
		if ip link show "$cli_if" >/dev/null 2>&1; then
			"$nn" teardown --interface "$cli_if" >&2 || true
		else
			"$nn" teardown >&2 || true
		fi
	fi
	tc qdisc del dev "$cli_if" root 2>/dev/null || true
	ip route del 10.77.2.0/24 2>/dev/null || true
	ip netns del "$ns_srv" 2>/dev/null || true
	ip netns del "$ns_rtr" 2>/dev/null || true
	ip link del "$cli_if" 2>/dev/null || true
	echo "$allowed_before" >/proc/sys/net/ipv4/tcp_allowed_congestion_control || true
	echo "$timestamps_before" >/proc/sys/net/ipv4/tcp_timestamps || true
	if [ "$did_linger" -eq 1 ]; then loginctl disable-linger "$user" || true; fi
	if [ "$keep" -eq 1 ]; then
		log "kept $work"
	else
		rm -rf "$work"
	fi
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

in_rtr() { ip netns exec "$ns_rtr" "$@"; }
in_srv() { ip netns exec "$ns_srv" "$@"; }

# Build the topology. Remove a leftover of an aborted run first.
ip netns del "$ns_srv" 2>/dev/null || true
ip netns del "$ns_rtr" 2>/dev/null || true
ip link del "$cli_if" 2>/dev/null || true
ip netns add "$ns_rtr"
ip netns add "$ns_srv"
ip link add "$cli_if" type veth peer name nne2e-rc netns "$ns_rtr"
ip link add nne2e-srv netns "$ns_srv" type veth peer name nne2e-rs netns "$ns_rtr"
ip addr add "$cli_ip/24" dev "$cli_if"
ip link set "$cli_if" up
ip route add 10.77.2.0/24 via "$rtr_cli_ip" dev "$cli_if"
in_rtr ip addr add "$rtr_cli_ip/24" dev nne2e-rc
in_rtr ip addr add 10.77.2.1/24 dev nne2e-rs
in_rtr ip link set lo up
in_rtr ip link set nne2e-rc up
in_rtr ip link set nne2e-rs up
in_rtr sysctl -qw net.ipv4.ip_forward=1
in_srv ip addr add "$srv_ip/24" dev nne2e-srv
in_srv ip link set lo up
in_srv ip link set nne2e-srv up
in_srv ip route add default via 10.77.2.1

# The router: upload bottleneck toward the server, download bottleneck toward the client.
# tbf holds rate x latency bytes. That is the FIFO buffer.
in_rtr tc qdisc add dev nne2e-rs root tbf rate "$UP_RATE" burst 20k latency "${UP_BUFFER_MS}ms"
in_rtr tc qdisc add dev nne2e-rc root tbf rate "$DOWN_RATE" burst 40k latency "${DOWN_BUFFER_MS}ms"
# The server adds the base delay of the internet path, if the kernel has netem.
modprobe -q sch_netem 2>/dev/null || true
if in_srv tc qdisc add dev nne2e-srv root netem delay "${BASE_RTT_MS}ms" limit 100000 2>/dev/null; then
	base_rtt=$BASE_RTT_MS
else
	log "no netem: base RTT is about 0 ms"
	base_rtt=0
fi

# Find the features of this host.
qdisc_works() {
	modprobe -q "sch_$1" 2>/dev/null || true
	if tc qdisc add dev "$cli_if" root "$@" 2>/dev/null; then
		tc qdisc del dev "$cli_if" root
		return 0
	fi
	return 1
}
have_cake=0
qdisc_works cake bandwidth "$CAKE_RATE" diffserv4 && have_cake=1
have_prio=0
qdisc_works prio && have_prio=1
modprobe -q "tcp_$cc" 2>/dev/null || true
have_cc=0
if grep -qw "$cc" /proc/sys/net/ipv4/tcp_available_congestion_control; then
	have_cc=1
	# The seccomp backend runs without root. It can set only an allowed congestion control.
	grep -qw "$cc" /proc/sys/net/ipv4/tcp_allowed_congestion_control ||
		echo "$allowed_before $cc" >/proc/sys/net/ipv4/tcp_allowed_congestion_control
fi
as_user() { runuser -u "$user" -- env XDG_RUNTIME_DIR="/run/user/$uid" "$@"; }

have_seccomp=0
seccomp_why="netnice -b seccomp does not work here"
if as_user "$nn" -b seccomp -- true 2>"$work/seccomp.err"; then
	have_seccomp=1
else
	seccomp_why="$seccomp_why: $(tr '\n' ' ' <"$work/seccomp.err")"
fi

have_ebpf=0
ebpf_why=""
ebpf_cgroup=""
if [ "$user" = root ]; then
	ebpf_why="the bulk command runs as root, which has no systemd user manager (use --user)"
elif ! "$nn" setup --tcp-cc "$([ "$have_cc" -eq 1 ] && echo "$cc" || echo keep)" >"$work/setup.log" 2>&1; then
	ebpf_why="netnice setup failed: $(tail -n 3 "$work/setup.log" | tr '\n' ' ')"
else
	did_setup=1
	if [ ! -S "/run/user/$uid/systemd/private" ] && [ -d /run/systemd/system ]; then
		log "starting the systemd user manager of $user (loginctl enable-linger)"
		loginctl enable-linger "$user" && did_linger=1
		for _ in $(seq 1 30); do
			[ -S "/run/user/$uid/systemd/private" ] && break
			sleep 1
		done
	fi
	if ebpf_cgroup=$(as_user "$nn" -b ebpf -- cat /proc/self/cgroup 2>"$work/ebpf.err"); then
		case $ebpf_cgroup in
		*/netnice-*) have_ebpf=1 ;;
		*) ebpf_why="the command did not run in a netnice-* cgroup: $ebpf_cgroup" ;;
		esac
	else
		ebpf_why="netnice -b ebpf failed: $(tr '\n' ' ' <"$work/ebpf.err")"
	fi
fi
log "features: cake=$have_cake prio=$have_prio $cc=$have_cc seccomp=$have_seccomp ebpf=$have_ebpf user=$user"
[ "$have_ebpf" -eq 1 ] && log "ebpf scope: $ebpf_cgroup"
[ -n "$ebpf_why" ] && log "ebpf: $ebpf_why"

# Scenarios: name, label, local qdisc (fifo, cake, prio), bulk launcher (none, plain, seccomp, ebpf),
# cc (keep or the cc), and optionally ts2: net.ipv4.tcp_timestamps=2 (no random offsets) during the run.
scenarios=(
	"idle|Reference: no bulk upload|fifo|none|keep"
	"base|Baseline: router FIFO, no netnice|fifo|plain|keep"
	"A-seccomp|A: TCP-LP, seccomp|fifo|seccomp|$cc"
	"A-ebpf|A: TCP-LP, ebpf|fifo|ebpf|$cc"
	"A-ts2|A diagnosis: TCP-LP, seccomp, timestamps without random offsets|fifo|seccomp|$cc|ts2"
	"A-marks|A0: marks only, no local qdisc (expect no effect)|fifo|seccomp|keep"
	"B-cake|B control: local cake, bulk not marked|cake|plain|keep"
	"B-seccomp|B: local cake + marks, seccomp|cake|seccomp|keep"
	"B-ebpf|B: local cake + marks, ebpf|cake|ebpf|keep"
	"C-ebpf|C: local cake + marks + TCP-LP, ebpf|cake|ebpf|$cc"
	"D-prio|D: prio without shaping + marks (expect no effect)|prio|ebpf|keep"
)

# Print the reason why a scenario cannot run here, or nothing.
unavailable() {
	local qdisc=$2 launcher=$3 scc=$4
	case $qdisc in
	cake) [ "$have_cake" -eq 1 ] || echo "no sch_cake in this kernel" ;;
	prio) [ "$have_prio" -eq 1 ] || echo "no sch_prio in this kernel" ;;
	esac
	case $launcher in
	seccomp) [ "$have_seccomp" -eq 1 ] || echo "$seccomp_why" ;;
	ebpf) [ "$have_ebpf" -eq 1 ] || echo "ebpf backend: $ebpf_why" ;;
	esac
	if [ "$scc" != keep ] && [ "$have_cc" -eq 0 ]; then echo "tcp_$scc is not available"; fi
}

{
	echo "up_rate=$UP_RATE"
	echo "up_buffer_ms=$UP_BUFFER_MS"
	echo "down_rate=$DOWN_RATE"
	echo "down_buffer_ms=$DOWN_BUFFER_MS"
	echo "base_rtt_ms=$base_rtt"
	echo "cake_rate=$CAKE_RATE"
	echo "bulk_streams=$BULK_STREAMS"
	echo "video_segment_bytes=$VIDEO_SEGMENT"
	echo "video_period_s=$VIDEO_PERIOD"
	echo "call_rate_bps=$CALL_RATE"
	echo "probe_interval_s=0.05"
	echo "warmup_s=$warmup"
	echo "measure_s=$measure"
	echo "reps=$reps"
	echo "cc=$cc"
	echo "user=$user"
	echo "env_kernel=$(uname -r)"
	echo "env_netnice=$("$nn" --version)"
	echo "env_cake=$have_cake"
	echo "env_prio=$have_prio"
	echo "env_cc_available=$have_cc"
	echo "env_seccomp=$have_seccomp"
	echo "env_ebpf=$have_ebpf"
	echo "env_ebpf_cgroup=$(echo "$ebpf_cgroup" | tr '\n' ' ')"
	echo "env_ebpf_unavailable=$ebpf_why"
} >"$work/config.env"

: >"$work/scenarios.tsv"
todo=()
for s in "${scenarios[@]}"; do
	IFS='|' read -r name label qdisc launcher scc ts <<<"$s"
	if [ -n "$only" ] && [[ ",$only," != *",$name,"* ]]; then continue; fi
	why=$(unavailable "$name" "$qdisc" "$launcher" "$scc" | head -n 1)
	printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$label" "$why" "$launcher" "$scc" >>"$work/scenarios.tsv"
	if [ -n "$why" ]; then
		log "skip $name: $why"
	else
		todo+=("$s")
	fi
done

# Install the local qdisc of a scenario on the client interface.
apply_qdisc() {
	tc qdisc del dev "$cli_if" root 2>/dev/null || true
	case $1 in
	fifo) ;;
	cake | prio)
		local args=(--interface "$cli_if")
		if [ "$1" = cake ]; then args+=(--bandwidth "$CAKE_RATE"); else args+=(--qdisc prio); fi
		if [ "$have_ebpf" -eq 1 ]; then
			# The same command as a user runs. It also keeps the eBPF hook.
			"$nn" setup "${args[@]}" --tcp-cc "$([ "$have_cc" -eq 1 ] && echo "$cc" || echo keep)" >>"$work/setup.log" 2>&1
		elif [ "$1" = cake ]; then
			# Without the hook, install the qdisc that netnice setup would install.
			tc qdisc replace dev "$cli_if" root cake bandwidth "$CAKE_RATE" diffserv4
		else
			tc qdisc replace dev "$cli_if" root prio
		fi
		;;
	esac
}

now() { echo "$EPOCHREALTIME"; }
add() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.3f", a + b }'; }
sleep_until() {
	local d
	d=$(awk -v t="$1" -v n="$EPOCHREALTIME" 'BEGIN { d = t - n; printf "%.3f", (d > 0 ? d : 0) }')
	sleep "$d"
}

run_once() {
	local name=$1 qdisc=$3 launcher=$4 scc=$5 rep=$6 ts=$7
	local dir=$work/runs/$name@$rep
	mkdir -p "$dir"
	chmod 777 "$dir"
	apply_qdisc "$qdisc"
	if [ "$ts" = ts2 ]; then
		sysctl -qw net.ipv4.tcp_timestamps=2
		in_srv sysctl -qw net.ipv4.tcp_timestamps=2
	fi
	ip tcp_metrics flush all 2>/dev/null || true
	in_srv ip tcp_metrics flush all 2>/dev/null || true

	local t0 start end until
	t0=$(add "$(now)" 1.5)
	start=$(add "$t0" "$warmup")
	end=$(add "$start" "$measure")
	until=$(add "$end" 0.5)
	local srv_until
	srv_until=$(add "$until" 1.5)
	pids=()
	in_srv "$py" "$flows" sink --port $PORT_BULK --until "$srv_until" --out "$dir/sink.json" &
	pids+=($!)
	in_srv "$py" "$flows" echo --port $PORT_ECHO --until "$srv_until" &
	pids+=($!)
	in_srv "$py" "$flows" vserver --port $PORT_VIDEO --until "$srv_until" &
	pids+=($!)
	in_srv "$py" "$flows" usink --port $PORT_CALL --until "$srv_until" --out "$dir/usink.json" &
	pids+=($!)
	sleep_until "$t0"

	"$py" "$flows" probe --dst $srv_ip --port $PORT_ECHO --until "$until" --out "$dir/probe.json" &
	pids+=($!)
	"$py" "$flows" ping --dst $srv_ip --until "$until" --out "$dir/ping.json" &
	pids+=($!)
	"$py" "$flows" video --dst $srv_ip --port $PORT_VIDEO --segment $VIDEO_SEGMENT --period $VIDEO_PERIOD \
		--until "$until" --out "$dir/video.json" &
	pids+=($!)
	"$py" "$flows" usend --dst $srv_ip --port $PORT_CALL --rate $CALL_RATE --until "$until" \
		--out "$dir/usend.json" &
	pids+=($!)
	local bulk=("$py" "$flows" bulk --dst "$srv_ip" --port "$PORT_BULK" --streams "$BULK_STREAMS" --until "$until")
	case $launcher in
	none) ;;
	plain) as_user "${bulk[@]}" & pids+=($!) ;;
	seccomp) as_user "$nn" -b seccomp --tcp-cc "$scc" -- "${bulk[@]}" & pids+=($!) ;;
	ebpf) as_user "$nn" -b ebpf --tcp-cc "$scc" -- "${bulk[@]}" & pids+=($!) ;;
	esac

	# Record the congestion control and the marks of the bulk sockets in the middle of the measurement.
	sleep_until "$(add "$start" "$(awk -v m="$measure" 'BEGIN { print m / 2 }')")"
	ss -tni --tos --cgroup state established dst $srv_ip dport = :$PORT_BULK >"$dir/ss.txt" 2>/dev/null ||
		ss -tni --tos state established dst $srv_ip dport = :$PORT_BULK >"$dir/ss.txt"
	local failed=0
	for p in "${pids[@]}"; do wait "$p" || failed=1; done
	pids=()
	tc -s qdisc show dev "$cli_if" >"$dir/qdisc.txt"
	in_rtr tc -s qdisc show >"$dir/router.txt"
	[ "$failed" -eq 0 ] || log "$name@$rep: a flow failed"
	"$py" "$here/analyze.py" run --dir "$dir" --start "$start" --end "$end" --period $VIDEO_PERIOD \
		--bulk-port $PORT_BULK >"$dir/metrics.json"
	"$py" - "$dir/metrics.json" "$name@$rep" <<-'EOF' >&2
		import json, sys
		m = json.load(open(sys.argv[1]))
		f = lambda k: "n/a" if m.get(k) is None else "%.1f" % m[k]
		print("[e2e]   %s: probe p95 %s ms, video %s Mbit/s, call p95 %s ms, bulk %s Mbit/s, cc %s" % (
		    sys.argv[2], f("probe_p95_ms"), f("video_mbps"), f("call_owd_p95_ms"), f("bulk_mbps"),
		    ",".join(sorted({s["cc"] or "?" for s in m["bulk_sockets"]}))))
	EOF
	tc qdisc del dev "$cli_if" root 2>/dev/null || true
	sysctl -qw net.ipv4.tcp_timestamps="$timestamps_before"
	in_srv sysctl -qw net.ipv4.tcp_timestamps=1
	sleep "$settle"
}

# Run the scenarios round robin, so that a slow phase of the machine affects all of them alike.
for rep in $(seq 1 "$reps"); do
	for s in "${todo[@]}"; do
		IFS='|' read -r name label qdisc launcher scc ts <<<"$s"
		log "run $rep/$reps: $name ($label)"
		run_once "$name" "$label" "$qdisc" "$launcher" "$scc" "$rep" "$ts"
	done
done

report_args=(report --workdir "$work" --out "$out")
[ "$check" -eq 1 ] && report_args+=(--check)
"$py" "$here/analyze.py" "${report_args[@]}"
