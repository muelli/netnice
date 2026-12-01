#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Analysis of the TCP-LP kernel experiment (scripts/lp-kernel/run.sh).

run      metrics of one run directory as JSON
line     one line of text about one run directory
debug    statistics of the dynamic debug lines of a run directory as JSON
summary  markdown tables over all runs below --root (one or more roots)
"""

import argparse
import glob
import json
import os
import re
import statistics
import sys

BOTTLENECK_MBPS = 20.0
U32 = 1 << 32
LINE = re.compile(r"TCP-LP: (\d+)\|\s*(\d+)\|\s*(\d+)\|\s*(\d+)\|\s*(\d+)\|\s*(\d+)")
FLAG_NAMES = [(0o1, "RHZ"), (0o2, "OWD"), (0o4, "BASE"), (0o10, "THR"), (0o20, "INF")]


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def pct(values, q):
    v = sorted(values)
    if not v:
        return None
    k = (len(v) - 1) * q / 100.0
    lo = int(k)
    hi = min(lo + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (k - lo)


def at(samples, t):
    """Bytes at time t, linear between the samples [time, total]."""
    if not samples or t <= samples[0][0]:
        return samples[0][1] if samples else 0
    for (t0, b0), (t1, b1) in zip(samples, samples[1:]):
        if t0 <= t <= t1:
            return b0 if t1 == t0 else b0 + (b1 - b0) * (t - t0) / (t1 - t0)
    return samples[-1][1]


def run_metrics(d):
    run = load(os.path.join(d, "run.json"))
    start, end = run["start"], run["end"]
    m = {"cc": run["cc"], "setup": run["setup"], "ts": run["ts"], "debug": run["debug"]}
    rows = load(os.path.join(d, "probe.json"))["rows"] if os.path.exists(os.path.join(d, "probe.json")) else []
    rtt = [r[1] for r in rows if start <= r[0] < end and r[1] is not None]
    m["probe_n"] = len(rtt)
    m["probe_lost"] = sum(1 for r in rows if start <= r[0] < end and r[1] is None)
    for q in (50, 95, 99):
        m["probe_p%d_ms" % q] = pct(rtt, q)
    sink = load(os.path.join(d, "sink.json"))["conns"] if os.path.exists(os.path.join(d, "sink.json")) else []
    by_port = {c["peer_port"]: c for c in sink}
    bulk = load(os.path.join(d, "bulk.json"))["flows"] if os.path.exists(os.path.join(d, "bulk.json")) else []
    flows = []
    for f in bulk:
        if f is None:
            continue
        c = by_port.get(f["local_port"])
        mbps = None
        off = None
        if c:
            mbps = (at(c["samples"], end) - at(c["samples"], start)) * 8 / (end - start) / 1e6
            off = c["ts_offset"]
        info = [i for i in f["info"] if start <= i[0] < end]
        cw = [i[1] for i in info]
        cuts = sum(1 for a, b in zip(cw, cw[1:]) if a >= 2 and b <= a * 0.6)
        flows.append(
            {
                "cc": f["cc"],
                "cc_readback": f.get("cc_readback"),
                "cc_readback_end": f.get("cc_readback_end"),
                "mbps": mbps,
                "ts_offset_C": None if off is None else (off - U32 if off >= U32 - (1 << 20) else off),
                "C_ge_2_29": None if off is None else (1 << 29) <= off < U32 - (1 << 20),
                "cwnd_p50": pct(cw, 50),
                "cwnd_min": min(cw) if cw else None,
                "cwnd_max": max(cw) if cw else None,
                "cwnd_drops_100ms": cuts,
                "srtt_p50_ms": None if not info else pct([i[3] / 1000 for i in info], 50),
                "retrans_end": info[-1][5] if info else None,
            }
        )
    m["flows"] = flows
    tot = [f["mbps"] for f in flows if f["mbps"] is not None]
    m["bulk_mbps"] = sum(tot) if flows else None
    m["bulk_pct"] = None if m["bulk_mbps"] is None else 100 * m["bulk_mbps"] / BOTTLENECK_MBPS
    try:
        txt = open(os.path.join(d, "router.txt"), encoding="utf-8").read()
        mt = re.search(r"dropped (\d+)", txt)
        m["router_dropped_total"] = int(mt.group(1)) if mt else None
    except OSError:
        m["router_dropped_total"] = None
    if os.path.exists(os.path.join(d, "kmsg.txt")):
        m["debug_stats"] = debug_stats(d, run)
    return m


def parse_kmsg(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            mt = LINE.search(line)
            if not mt:
                continue
            seq, usec = line.split(" ", 2)[:2]
            flag = int(mt.group(1), 8)
            out.append(
                {
                    "seq": int(seq),
                    "usec": int(usec),
                    "flag": flag,
                    "cwnd": int(mt.group(2)),
                    "rhz": int(mt.group(3)),
                    "owd_min": int(mt.group(4)),
                    "owd_max": int(mt.group(5)),
                    "sowd": int(mt.group(6)),
                    "raw": line.split(" ", 2)[2].rstrip("\n"),
                }
            )
    return out


def rng(values):
    if not values:
        return None
    return {"min": min(values), "p5": pct(values, 5), "p50": pct(values, 50), "p95": pct(values, 95), "max": max(values)}


def debug_stats(d, run):
    lines = parse_kmsg(os.path.join(d, "kmsg.txt"))
    meta_path = os.path.join(d, "kmsg.txt.meta.json")
    meta = load(meta_path) if os.path.exists(meta_path) else {}
    n = len(lines)
    s = {"lines": n, "kmsg_meta": meta, "mono_ms_t0": run.get("mono_ms_t0")}
    if not n:
        return s
    s["share_rhz_gt_1000"] = sum(1 for x in lines if x["rhz"] > 1000) / n
    s["share_rhz_eq_0"] = sum(1 for x in lines if x["rhz"] == 0) / n
    s["rhz"] = rng([x["rhz"] for x in lines])
    for bit, name in FLAG_NAMES:
        s["share_flag_" + name] = sum(1 for x in lines if x["flag"] & bit) / n
    s["flag_values"] = {}
    for x in lines:
        k = "%05o" % x["flag"]
        s["flag_values"][k] = s["flag_values"].get(k, 0) + 1
    valid = [x for x in lines if x["owd_min"] != 0xFFFFFFFF]
    s["owd_min"] = rng([x["owd_min"] for x in valid])
    s["owd_max"] = rng([x["owd_max"] for x in valid])
    s["sowd"] = rng([x["sowd"] for x in valid])
    # In tcp_lp_pkts_acked the pr_debug comes right before "if (flag & LP_WITHIN_THR) return;".
    # Each line without LP_WITHIN_THR is thus followed by a cut: to 1 within inference, else to half.
    s["cuts_thr_clear"] = sum(1 for x in lines if not x["flag"] & 0o10)
    s["cuts_to_1"] = sum(1 for x in lines if not x["flag"] & 0o10 and x["flag"] & 0o20)
    s["cuts_to_half"] = s["cuts_thr_clear"] - s["cuts_to_1"]
    cw = [x["cwnd"] for x in lines]
    s["cwnd_halving_transitions"] = sum(1 for a, b in zip(cw, cw[1:]) if a >= 2 and b <= a // 2)
    s["cwnd_to_1_transitions"] = sum(1 for a, b in zip(cw, cw[1:]) if a >= 2 and b == 1)
    s["cwnd"] = rng(cw)
    span = (lines[-1]["usec"] - lines[0]["usec"]) / 1e6
    s["span_s"] = span
    # Representative raw lines: the first lines, evenly spaced lines, the first cuts.
    pick = list(range(min(3, n)))
    pick += [int(n * k / 6) for k in range(1, 6)]
    cut_idx = [i for i, x in enumerate(lines) if not x["flag"] & 0o10 and x["flag"] & 0o3 == 0o3][:3]
    pick += [j for i in cut_idx for j in (i - 1, i, i + 1, i + 2) if 0 <= j < n]
    pick.append(n - 1)
    seen = []
    for i in pick:
        if i not in seen:
            seen.append(i)
    s["examples"] = ["[%5.2f s] %s" % ((lines[i]["usec"] - lines[0]["usec"]) / 1e6, lines[i]["raw"]) for i in sorted(seen)]
    return s


def fmt(v, spec="%.1f"):
    return "n/a" if v is None else spec % v


def med(values):
    v = [x for x in values if x is not None]
    return statistics.median(v) if v else None


def regime(ts):
    return "C random per connection (tcp_timestamps=1)" if ts == 1 else "C = 0 (tcp_timestamps=2, one kernel clock)"


def summary(roots, json_out):
    runs = []
    for root in roots:
        for d in sorted(glob.glob(os.path.join(root, "runs", "*"))) + sorted(glob.glob(os.path.join(root, "debug", "*"))):
            p = os.path.join(d, "metrics.json")
            if os.path.exists(p):
                m = load(p)
                m["dir"] = os.path.relpath(d, root)
                m["root"] = root
                runs.append(m)
    cfgs = {}
    for root in roots:
        p = os.path.join(root, "config.json")
        if os.path.exists(p):
            c = load(p)
            cfgs[c["ts"]] = c
    o = []
    w = o.append
    w("# TCP-LP on a real kernel")
    w("")
    for ts, c in sorted(cfgs.items()):
        w("- ts=%s: kernel `%s`, %s up with %s ms FIFO, %s ms base delay, warmup %s s, measure %s s, %s reps. %s."
          % (ts, c["kernel"], c["up_rate"], c["up_buffer_ms"], c["base_delay_ms"], c["warmup_s"], c["measure_s"], c["reps"], regime(ts)))
    w("- Values are medians over the reps, [min..max] in brackets. Throughput is TCP goodput at the receiver as %% of %d Mbit/s "
      "(with 1448 of 1514 bytes per packet, about 95.6 %% is the maximum)." % BOTTLENECK_MBPS)
    w("")
    meas = [r for r in runs if not r["debug"]]
    groups = {}
    for r in meas:
        groups.setdefault((r["ts"], r["setup"], r["cc"]), []).append(r)

    def cell(rs, key, spec="%.1f"):
        v = [r.get(key) for r in rs if r.get(key) is not None]
        if not v:
            return "n/a"
        return "%s [%s..%s]" % (spec % statistics.median(v), spec % min(v), spec % max(v))

    order = ["cubic", "reno", "lp", "lp_o", "lp_m", "lp_f"]
    ccs = sorted({k[2] for k in groups if k[2] != "none"}, key=lambda c: order.index(c) if c in order else 99)
    tsl = sorted({k[0] for k in groups})
    w("## Queue delay and throughput")
    w("")
    w("| ts | scenario | cc | n | probe RTT p50 ms | probe RTT p95 ms | bulk % of 20 Mbit/s | cwnd p50 (TCP_INFO) |")
    w("|---|---|---|---|---|---|---|---|")
    for ts in tsl:
        rs = groups.get((ts, "idle", "none"), [])
        if rs:
            w("| %s | idle (probe only) | - | %d | %s | %s | - | - |" % (ts, len(rs), cell(rs, "probe_p50_ms"), cell(rs, "probe_p95_ms")))
        for setup, label in (("b4", "4 bulk flows"), ("b1", "1 bulk flow")):
            for cc in ccs:
                rs = groups.get((ts, setup, cc), [])
                if not rs:
                    continue
                cw = [med([f["cwnd_p50"] for f in r["flows"]]) for r in rs]
                w("| %s | %s | %s | %d | %s | %s | %s | %s |" % (
                    ts, label, cc, len(rs), cell(rs, "probe_p50_ms"), cell(rs, "probe_p95_ms"), cell(rs, "bulk_pct"), fmt(med(cw), "%.0f")))
    w("")
    w("## One flow of the cc against one cubic flow, started together")
    w("")
    w("| ts | cc | n | cc flow % of 20 Mbit/s | cubic flow % | share of the cc flow in the total | probe RTT p95 ms |")
    w("|---|---|---|---|---|---|---|")
    for ts in tsl:
        for cc in ccs:
            rs = groups.get((ts, "mix", cc), [])
            if not rs:
                continue
            a, b, sh = [], [], []
            for r in rs:
                fl = r["flows"]
                if len(fl) != 2 or fl[0]["mbps"] is None or fl[1]["mbps"] is None:
                    continue
                a.append(100 * fl[0]["mbps"] / BOTTLENECK_MBPS)
                b.append(100 * fl[1]["mbps"] / BOTTLENECK_MBPS)
                tot = fl[0]["mbps"] + fl[1]["mbps"]
                sh.append(100 * fl[0]["mbps"] / tot if tot else 0)

            def c3(v):
                return "n/a" if not v else "%.1f [%.1f..%.1f]" % (statistics.median(v), min(v), max(v))

            w("| %s | %s | %d | %s | %s | %s %% | %s |" % (ts, cc, len(rs), c3(a), c3(b), c3(sh), cell(rs, "probe_p95_ms")))
    w("")
    w("## Timestamp offset C of the receiver, per bulk connection")
    w("")
    w("C = getsockopt(TCP_TIMESTAMP) - CLOCK_MONOTONIC ms on the accepted socket, exact to about 1 ms (TCP_TIMESTAMP clears bit 0), so C = 0 reads as 0 or -1.")
    w("")
    w("| ts | connections | C = 0 or -1 | C >= 2^29 | C min | C max |")
    w("|---|---|---|---|---|---|")
    for ts in tsl:
        cs = [f["ts_offset_C"] for r in runs if r["ts"] == ts for f in r["flows"] if f["ts_offset_C"] is not None]
        if cs:
            w("| %s | %d | %d | %d | %d | %d |" % (ts, len(cs), sum(1 for c in cs if abs(c) <= 1), sum(1 for c in cs if c >= 1 << 29), min(cs), max(cs)))
    w("")
    w("## Each run with 1 bulk flow, with its C")
    w("")
    w("cwnd from TCP_INFO each 100 ms in the measurement window; drops = samples with cwnd <= 0.6 x the previous sample.")
    w("")
    w("srtt is tcpi_rtt of the bulk socket (p50 of the samples); it includes the delayed ACK time of the receiver, the probe RTT does not.")
    w("")
    w("| run | C | C >= 2^29 | bulk % | probe p50 ms | probe p95 ms | bulk srtt p50 ms | cwnd min/p50/max | cwnd drops | retrans (total) |")
    w("|---|---|---|---|---|---|---|---|---|---|")
    for r in sorted(runs, key=lambda r: (r["ts"], order.index(r["cc"]) if r["cc"] in order else 99, r["dir"])):
        if r["setup"] != "b1" or len(r["flows"]) != 1:
            continue
        f = r["flows"][0]
        w("| %s | %s | %s | %s | %s | %s | %s | %s/%s/%s | %s | %s |" % (
            r["dir"], f["ts_offset_C"], f["C_ge_2_29"], fmt(r["bulk_pct"]), fmt(r["probe_p50_ms"]), fmt(r["probe_p95_ms"]),
            fmt(f["srtt_p50_ms"]), fmt(f["cwnd_min"], "%d"), fmt(f["cwnd_p50"], "%.0f"), fmt(f["cwnd_max"], "%d"),
            f["cwnd_drops_100ms"], f["retrans_end"]))
    w("")
    w("## Check of the congestion control of the bulk sockets")
    w("")
    bad = [(r["dir"], f["cc"], f["cc_readback"], f.get("cc_readback_end")) for r in runs for f in r["flows"]
           if f["cc"] != f["cc_readback"] or f["cc"] != f.get("cc_readback_end")]
    w("All %d bulk sockets read back the requested TCP_CONGESTION at start and end." % sum(len(r["flows"]) for r in runs)
      if not bad else "Mismatch: %s" % bad)
    w("")
    w("## Dynamic debug (pr_debug in tcp_lp_pkts_acked)")
    w("")
    w("Flags (octal): 01 VALID_RHZ, 02 VALID_OWD, 04 VALID_BASE (only in lp_m, lp_f), 010 WITHIN_THR, 020 WITHIN_INF. "
      "Each line without 010 is followed by a cwnd cut in the same call (to 1 if 020, else to half). "
      "With several flows the lines of all flows interleave.")
    w("")
    w("| run | regime | lines (lost) | remote_hz > 1000 | remote_hz p5/p50/p95 | THR set | cuts (to 1 / to half) | owd_min p5..p95 | owd_max p5..p95 | sowd>>3 p5..p95 | bulk % | probe p50/p95 ms | C of the flows |")
    w("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    dbg = [r for r in runs if r["debug"]]
    for r in dbg:
        s = r.get("debug_stats") or {}
        if not s.get("lines"):
            w("| %s | %s | 0 | | | | | | | | %s | | |" % (r["dir"], regime(r["ts"]), fmt(r["bulk_pct"])))
            continue

        def rr(k, s=s):
            x = s.get(k)
            return "n/a" if not x else "%d..%d" % (x["p5"], x["p95"])

        lost = s["kmsg_meta"].get("seq_gap_records", "?")
        w("| %s | %s | %d (%s) | %.1f %% | %d/%d/%d | %.1f %% | %d (%d / %d) | %s | %s | %s | %s | %s/%s | %s |" % (
            r["dir"], "C random" if r["ts"] == 1 else "C = 0", s["lines"], lost, 100 * s["share_rhz_gt_1000"],
            s["rhz"]["p5"], s["rhz"]["p50"], s["rhz"]["p95"], 100 * s["share_flag_THR"], s["cuts_thr_clear"],
            s["cuts_to_1"], s["cuts_to_half"], rr("owd_min"), rr("owd_max"), rr("sowd"), fmt(r["bulk_pct"]),
            fmt(r["probe_p50_ms"]), fmt(r["probe_p95_ms"]), ", ".join(str(f["ts_offset_C"]) for f in r["flows"])))
    w("")
    for r in dbg:
        s = r.get("debug_stats") or {}
        if not s.get("lines"):
            continue
        w("<details><summary>%s: raw lines, flag values, ranges</summary>" % r["dir"])
        w("")
        w("CLOCK_MONOTONIC at the start: %s ms, so -tsecr as u32 is about %d. Flag values: %s. "
          "cwnd halving transitions between consecutive lines: %d, to 1: %d." % (
              s.get("mono_ms_t0"), (U32 - (s.get("mono_ms_t0") or 0)) % U32,
              ", ".join("%s: %d" % kv for kv in sorted(s["flag_values"].items())),
              s["cwnd_halving_transitions"], s["cwnd_to_1_transitions"]))
        w("")
        for k in ("rhz", "owd_min", "owd_max", "sowd", "cwnd"):
            x = s.get(k)
            if x:
                w("- %s: min %d, p50 %d, max %d" % (k, x["min"], x["p50"], x["max"]))
        w("")
        w("```")
        for e in s["examples"]:
            w(e)
        w("```")
        w("</details>")
        w("")
    text = "\n".join(o) + "\n"
    if json_out:
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump(runs, f, indent=1)
    return text


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("run", "line"):
        sub.add_parser(name).add_argument("--dir", required=True)
    sp = sub.add_parser("summary")
    sp.add_argument("--root", action="append", required=True)
    sp.add_argument("--json")
    a = p.parse_args()
    if a.cmd == "run":
        json.dump(run_metrics(a.dir), sys.stdout, indent=1)
    elif a.cmd == "line":
        m = load(os.path.join(a.dir, "metrics.json"))
        extra = ""
        if "debug_stats" in m and m["debug_stats"].get("lines"):
            s = m["debug_stats"]
            extra = ", debug: %d lines, rhz>1000 %.0f%%, THR %.0f%%, cuts %d" % (
                s["lines"], 100 * s["share_rhz_gt_1000"], 100 * s["share_flag_THR"], s["cuts_thr_clear"])
        print("[lpk]   %s: probe p50 %s p95 %s ms, bulk %s %%, flows %s%s" % (
            os.path.basename(a.dir), fmt(m["probe_p50_ms"]), fmt(m["probe_p95_ms"]), fmt(m["bulk_pct"]),
            " ".join("%s=%s" % (f["cc"], fmt(f["mbps"], "%.2f")) for f in m["flows"]), extra))
    else:
        sys.stdout.write(summary(a.root, a.json))


if __name__ == "__main__":
    main()
