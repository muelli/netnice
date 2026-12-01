#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Analysis for the netnice end-to-end experiment.

`run` computes the metrics of one run from the files of the flows.
`report` takes the medians over all runs, writes the JSON results and a
markdown table, and checks the pass criteria.
"""

import argparse
import json
import math
import os
import re
import statistics
import sys

# Pass criteria. The numbers come from real CI runs (see docs/proof.md), with a margin.
# Each entry: (scenario, metric, comparison, value, baseline scenario or None).
# "ratio_le": median(scenario) / median(baseline) <= value. "le": median(scenario) <= value.
# "ratio_ge": median(scenario) / median(baseline) >= value. "ge": median(scenario) >= value.
# CI runs gave for local cake + marks (B-ebpf, B-seccomp): probe p95 48 to 53 ms (baseline 326 ms),
# video 20 Mbit/s (baseline 6.6 to 7.7), call loss 0% (cake without marks: 25%), bulk 12.0 Mbit/s (baseline 13.1).
# TCP-LP alone (A) had no effect, so it has no criterion. INFO below shows its numbers.
CRITERIA = []
for _s in ("B-ebpf", "B-seccomp", "C-ebpf"):
    CRITERIA += [
        (_s, "probe_p95_ms", "le", 100, None),
        (_s, "probe_p95_ms", "ratio_le", 0.33, "base"),
        (_s, "video_mbps", "ge", 18, None),
        (_s, "video_mbps", "ratio_ge", 1.5, "base"),
        (_s, "video_late_pct", "le", 10, None),
        (_s, "call_loss_pct", "le", 2, None),
        (_s, "call_owd_p95_ms", "le", 50, None),
        # netnice must not starve the bulk upload: it still gets most of the capacity that is left.
        (_s, "bulk_mbps", "ratio_ge", 0.75, "base"),
        # The marks reach cake. In CI, 67% of the bytes on the interface go to the Bulk tin. The rest is the call and ACKs.
        (_s, "cake_bulk_tin_pct", "ge", 40, None),
    ]

# Ratios that the report shows, but that never fail the job: (scenario, metric, baseline scenario).
# With base None, the report shows only the value.
INFO = [
    ("A-seccomp", "probe_p95_ms", "base"),
    ("A-ebpf", "probe_p95_ms", "base"),
    ("A-seccomp", "video_mbps", "base"),
    ("A-ts2", "probe_p50_ms", "base"),
    ("A-ts2", "video_mbps", "base"),
    ("A-marks", "probe_p95_ms", "base"),
    ("D-prio", "probe_p95_ms", "base"),
    ("B-cake", "probe_p95_ms", "base"),
    ("B-cake", "call_loss_pct", None),
]

# The job fails if one of these scenarios cannot run.
CORE = ["A-seccomp", "B-ebpf"]

# Columns of the markdown table: (metric, heading, format).
COLUMNS = [
    ("probe_p50_ms", "probe p50 ms", "{:.0f}"),
    ("probe_p95_ms", "probe p95 ms", "{:.0f}"),
    ("ping_p50_ms", "ping p50 ms", "{:.0f}"),
    ("video_mbps", "video Mbit/s", "{:.1f}"),
    ("video_late_pct", "video late %", "{:.0f}"),
    ("call_owd_p95_ms", "call delay p95 ms", "{:.0f}"),
    ("call_loss_pct", "call loss %", "{:.1f}"),
    ("bulk_mbps", "bulk Mbit/s", "{:.1f}"),
]


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def pct(values, q):
    """Percentile q (0..100) with linear interpolation. None for no values."""
    vals = sorted(values)
    if not vals:
        return None
    k = (len(vals) - 1) * q / 100.0
    lo, hi = math.floor(k), math.ceil(k)
    return vals[lo] + (vals[hi] - vals[lo]) * (k - lo)


def at(samples, t):
    """The byte count at time t, by linear interpolation of (time, total) samples."""
    if not samples:
        return 0
    if t <= samples[0][0]:
        return samples[0][1]
    for (t0, b0), (t1, b1) in zip(samples, samples[1:]):
        if t0 <= t <= t1:
            return b0 if t1 == t0 else b0 + (b1 - b0) * (t - t0) / (t1 - t0)
    return samples[-1][1]


def mbps(samples, start, end):
    return (at(samples, end) - at(samples, start)) * 8 / (end - start) / 1e6


def rtt_metrics(rows, start, end, prefix):
    """Percentiles of the RTTs of requests sent in [start, end]. A request without a reply counts as end - send."""
    rtts = []
    lost = 0
    for t, rtt in rows:
        if start <= t <= end:
            if rtt is None:
                lost += 1
                rtt = (end - t) * 1000
            rtts.append(rtt)
    out = {f"{prefix}_count": len(rtts), f"{prefix}_unanswered": lost}
    for q in (50, 95, 99):
        out[f"{prefix}_p{q}_ms"] = pct(rtts, q)
    return out


def parse_ss(text, port):
    """Congestion control, TOS and priority of the bulk sockets, from `ss -tni --tos`."""
    socks = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if not re.search(r":%d\b" % port, line) or i + 1 >= len(lines):
            continue
        info = lines[i + 1].split()
        tos = re.search(r"tos:(0x[0-9a-f]+)", line)
        cls = re.search(r"class_id:(0x[0-9a-f]+)", line)
        cg = re.search(r"cgroup:(\S+)", line)
        cwnd = re.search(r"\bcwnd:(\d+)", lines[i + 1])
        rtt = re.search(r"\brtt:([\d.]+)", lines[i + 1])
        socks.append(
            {
                "cc": info[0] if info else None,
                "cwnd": int(cwnd.group(1)) if cwnd else None,
                "rtt_ms": float(rtt.group(1)) if rtt else None,
                "tos": tos.group(1) if tos else "0x0",
                "class_id": cls.group(1) if cls else "0x0",
                "cgroup": cg.group(1) if cg else None,
            }
        )
    return socks


def parse_cake(text):
    """Bytes per cake tin, from `tc -s qdisc show`. None if there is no cake table."""
    names = None
    for line in text.splitlines():
        if "Best Effort" in line and "Bulk" in line:
            names = ["Bulk", "Best Effort", "Video", "Voice"]
        elif names and line.split()[:1] == ["bytes"]:
            vals = [int(v) for v in line.split()[1:]]
            return dict(zip(names, vals))
    return None


def cmd_run(a):
    d = a.dir
    start, end = a.start, a.end
    m = {}
    sink = load(os.path.join(d, "sink.json"))
    m["bulk_mbps"] = mbps(sink["samples"], start, end) if sink else None
    probe = load(os.path.join(d, "probe.json"))
    m.update(rtt_metrics(probe["rows"] if probe else [], start, end, "probe"))
    ping = load(os.path.join(d, "ping.json"))
    pm = rtt_metrics(ping["rows"] if ping else [], start, end, "ping")
    m["ping_p50_ms"] = pm["ping_p50_ms"]
    m["ping_loss_pct"] = 100.0 * pm["ping_unanswered"] / pm["ping_count"] if pm["ping_count"] else None

    video = load(os.path.join(d, "video.json"))
    if video:
        m["video_mbps"] = mbps(video["samples"], start, end)
        segs = [s for s in video["segments"] if start <= s[0] <= end]
        fetch = [(s[2] if s[2] is not None else end) - s[0] for s in segs]
        m["video_fetch_p95_ms"] = (pct(fetch, 95) or 0) * 1000 if fetch else None
        # A segment is late if it is not complete one period after it was due. Skipped segments are late too.
        ticks = max(1, round((end - start) / a.period))
        on_time = sum(1 for s in segs if s[2] is not None and s[2] - s[0] <= a.period)
        m["video_late_pct"] = 100.0 * max(0, ticks - on_time) / ticks
    usend = load(os.path.join(d, "usend.json"))
    usink = load(os.path.join(d, "usink.json"))
    if usend and usink:
        first = max(0, math.ceil((start - usend["start"]) / usend["interval"]))
        last = min(usend["count"] - 1, math.floor((end - usend["start"]) / usend["interval"]))
        expected = max(0, last - first + 1)
        got = [r[2] for r in usink["rows"] if first <= r[0] <= last]
        m["call_loss_pct"] = 100.0 * (expected - len(got)) / expected if expected else None
        m["call_owd_p50_ms"] = pct(got, 50)
        m["call_owd_p95_ms"] = pct(got, 95)
    try:
        with open(os.path.join(d, "ss.txt"), encoding="utf-8") as f:
            m["bulk_sockets"] = parse_ss(f.read(), a.bulk_port)
    except OSError:
        m["bulk_sockets"] = []
    cwnds = [x["cwnd"] for x in m["bulk_sockets"] if x.get("cwnd")]
    rtts = [x["rtt_ms"] for x in m["bulk_sockets"] if x.get("rtt_ms")]
    m["bulk_cwnd"] = statistics.median(cwnds) if cwnds else None
    m["bulk_srtt_ms"] = statistics.median(rtts) if rtts else None
    try:
        with open(os.path.join(d, "qdisc.txt"), encoding="utf-8") as f:
            m["cake_tin_bytes"] = parse_cake(f.read())
    except OSError:
        m["cake_tin_bytes"] = None
    json.dump(m, sys.stdout, indent=1)
    print()


def median(values):
    vals = [v for v in values if isinstance(v, (int, float))]
    return statistics.median(vals) if vals else None


def summarize_marks(runs):
    """Describe the marks of the bulk sockets over all runs, for example "lp tos 0x20 prio 2 (4/4)"."""
    socks = [s for r in runs for s in r.get("bulk_sockets", [])]
    if not socks:
        return "no sample"
    seen = {}
    for s in socks:
        prio = int(s["class_id"], 16)
        key = f"{s['cc']} tos {s['tos']} prio {prio}"
        seen[key] = seen.get(key, 0) + 1
    return ", ".join(f"{k} ({n}/{len(socks)})" for k, n in sorted(seen.items(), key=lambda kv: -kv[1]))


def check_marks(sc, runs):
    """Check that the bulk sockets have the marks and the congestion control of the scenario."""
    socks = [x for r in runs if r["scenario"] == sc["name"] for x in r["metrics"].get("bulk_sockets", [])]
    if sc["launcher"] in ("", "none") or not any(r["scenario"] == sc["name"] for r in runs):
        return None
    marked = sc["launcher"] in ("seccomp", "ebpf")
    want = "tos 0x20 and priority 2" if marked else "no marks"
    if sc["cc"] not in ("", "keep"):
        want += f", cc {sc['cc']}"

    def good(x):
        ok = (x["tos"] == "0x20" and int(x["class_id"], 16) == 2) if marked else x["tos"] == "0x0"
        return ok and (sc["cc"] in ("", "keep") or x["cc"] == sc["cc"])

    n = sum(1 for x in socks if good(x))
    return {"check": f"{sc['name']} bulk sockets have {want}", "ok": bool(socks) and n == len(socks),
            "detail": f"{n} of {len(socks)} sampled sockets"}


def check(crit, med):
    scen, metric, how, value, base = crit
    s = med.get(scen, {}).get(metric)
    b = med.get(base, {}).get(metric) if base else None
    desc = f"{scen} {metric} " + {
        "ratio_le": f"<= {value} x {base}",
        "ratio_ge": f">= {value} x {base}",
        "le": f"<= {value}",
        "ge": f">= {value}",
    }[how]
    if s is None or (base and not b):
        return desc, None, "not available"
    if how in ("ratio_le", "ratio_ge"):
        ratio = s / b
        ok = ratio <= value if how == "ratio_le" else ratio >= value
        return desc, ok, f"{s:.1f} vs {b:.1f} (ratio {ratio:.2f})"
    ok = s <= value if how == "le" else s >= value
    return desc, ok, f"{s:.1f}"


def value(text):
    for conv in (int, float):
        try:
            return conv(text)
        except ValueError:
            pass
    return text


def collect(workdir):
    """Read the files that run.sh wrote: config.env, scenarios.tsv and runs/SCENARIO@REP/metrics.json."""
    config = {}
    with open(os.path.join(workdir, "config.env"), encoding="utf-8") as f:
        for line in f:
            key, _, val = line.rstrip("\n").partition("=")
            config[key] = value(val)
    scenarios = []
    with open(os.path.join(workdir, "scenarios.tsv"), encoding="utf-8") as f:
        for line in f:
            name, label, unavailable, launcher, cc = (line.rstrip("\n").split("\t") + [""] * 4)[:5]
            scenarios.append(
                {"name": name, "label": label, "unavailable": unavailable or None, "launcher": launcher, "cc": cc}
            )
    runs = []
    rundir = os.path.join(workdir, "runs")
    for entry in sorted(os.listdir(rundir)) if os.path.isdir(rundir) else []:
        name, _, rep = entry.rpartition("@")
        metrics = load(os.path.join(rundir, entry, "metrics.json"))
        if metrics is not None:
            runs.append({"scenario": name, "rep": value(rep), "metrics": metrics})
    env = {k[4:]: v for k, v in config.items() if k.startswith("env_")}
    config = {k: v for k, v in config.items() if not k.startswith("env_")}
    return {"config": config, "env": env, "scenarios": scenarios, "runs": runs}


def cmd_report(a):
    data = collect(a.workdir)
    scenarios = data["scenarios"]
    runs = data["runs"]
    med = {}
    for sc in scenarios:
        mine = [r["metrics"] for r in runs if r["scenario"] == sc["name"]]
        if not mine:
            continue
        keys = sorted({k for r in mine for k, v in r.items() if isinstance(v, (int, float))})
        med[sc["name"]] = {k: median([r.get(k) for r in mine]) for k in keys}
        med[sc["name"]]["runs"] = len(mine)
        med[sc["name"]]["marks"] = summarize_marks(mine)
        tins = [r["cake_tin_bytes"] for r in mine if r.get("cake_tin_bytes")]
        if tins:
            total = sum(sum(t.values()) for t in tins)
            bulk = sum(t["Bulk"] for t in tins)
            med[sc["name"]]["cake_bulk_tin_pct"] = 100.0 * bulk / total if total else 0.0

    lines = ["## netnice end-to-end experiment", ""]
    cfg = data["config"]
    lines.append(
        f"Upload {cfg['up_rate']} with a {cfg['up_buffer_ms']} ms FIFO, download {cfg['down_rate']}, "
        f"base RTT {cfg['base_rtt_ms']} ms, {cfg['bulk_streams']} bulk TCP streams, "
        f"{cfg['measure_s']} s measured after {cfg['warmup_s']} s warm-up, medians of {cfg['reps']} runs. "
        f"Kernel {data['env']['kernel']}."
    )
    lines.append("")
    head = ["scenario", "runs"] + [c[1] for c in COLUMNS] + ["bulk sockets (cc, DSCP, priority)"]
    lines.append("| " + " | ".join(head) + " |")
    lines.append("|" + "---|" * len(head))
    for sc in scenarios:
        name = sc["name"]
        if name not in med:
            reason = sc.get("unavailable") or "did not run"
            lines.append(f"| {name}: {sc['label']} | 0 | " + " | ".join(["n/a"] * len(COLUMNS)) + f" | {reason} |")
            continue
        cells = []
        for key, _, fmt in COLUMNS:
            v = med[name].get(key)
            cells.append(fmt.format(v) if v is not None else "n/a")
        marks = med[name]["marks"]
        if "cake_bulk_tin_pct" in med[name]:
            marks += f"; cake Bulk tin {med[name]['cake_bulk_tin_pct']:.0f}% of bytes"
        lines.append(f"| {name}: {sc['label']} | {med[name]['runs']} | " + " | ".join(cells) + f" | {marks} |")

    results = []
    failed = False
    for name in CORE:
        sc = next((s for s in scenarios if s["name"] == name), None)
        if name not in med:
            failed = True
            why = (sc or {}).get("unavailable") or "did not run"
            results.append({"check": f"core scenario {name} runs", "ok": False, "detail": why})
    for sc in scenarios:
        res = check_marks(sc, runs)
        if res:
            failed |= res["ok"] is False
            results.append(res)
    for scen, metric, base in INFO:
        if base:
            _, _, detail = check((scen, metric, "ratio_le", math.inf, base), med)
            desc = f"{scen} {metric} vs {base} (information only)"
        else:
            v = med.get(scen, {}).get(metric)
            detail = "not available" if v is None else f"{v:.1f}"
            desc = f"{scen} {metric} (information only)"
        results.append({"check": desc, "ok": None, "detail": detail})
    for crit in CRITERIA:
        desc, ok, detail = check(crit, med)
        if ok is False or (ok is None and crit[0] in CORE):
            failed = True
        results.append({"check": desc, "ok": ok, "detail": detail})
    if results:
        lines += ["", "| check | result | values |", "|---|---|---|"]
        for r in results:
            res = {True: "pass", False: "FAIL", None: "info" if "information" in r["check"] else "n/a"}[r["ok"]]
            lines.append(f"| {r['check']} | {res} | {r['detail']} |")
    lines.append("")
    text = "\n".join(lines)
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text + "\n")
    data["medians"] = med
    data["checks"] = results
    data["passed"] = not failed
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    if a.check and failed:
        sys.exit(1)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--dir", required=True)
    r.add_argument("--start", type=float, required=True)
    r.add_argument("--end", type=float, required=True)
    r.add_argument("--period", type=float, required=True)
    r.add_argument("--bulk-port", type=int, required=True)
    r.set_defaults(fn=cmd_run)
    r = sub.add_parser("report")
    r.add_argument("--workdir", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--check", action="store_true")
    r.set_defaults(fn=cmd_report)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
