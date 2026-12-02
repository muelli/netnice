#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Runs inside the virtme-ng guest that boots a vanilla mainline kernel (see
# .github/workflows/lp-kernel-vanilla.yml). tcp_lp is built in; no other module is loaded,
# so the kernel stays untainted. Records the environment, then runs run.sh.
#
# Usage (as root in the guest): scripts/lp-kernel/guest.sh TS OUTDIR "DEBUG RUNS"

set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ts=${1:?usage: guest.sh TS OUTDIR DEBUG}
out=${2:?usage: guest.sh TS OUTDIR DEBUG}
debug=${3:-}
mkdir -p "$out"

mountpoint -q /sys/kernel/debug || mount -t debugfs none /sys/kernel/debug
mkdir -p /run/netns

{
	echo "uname: $(uname -a)"
	echo "version: $(cat /proc/version)"
	echo "cmdline: $(cat /proc/cmdline)"
	echo "nproc: $(nproc)"
	echo "taint_before: $(cat /proc/sys/kernel/tainted)"
	echo "modules_loaded: $(wc -l </proc/modules 2>/dev/null || echo 'n/a (no /proc/modules)')"
	echo "available_cc: $(cat /proc/sys/net/ipv4/tcp_available_congestion_control)"
	echo "dynamic debug sites:"
	grep -F '[tcp_lp]' /sys/kernel/debug/dynamic_debug/control || echo "none"
} | tee "$out/guest-env.txt"

"$here/run.sh" --ts "$ts" --out "$out/results" --reps 3 --ccs "cubic reno lp" --debug "$debug"

echo "taint_after: $(cat /proc/sys/kernel/tainted)" | tee -a "$out/guest-env.txt"
