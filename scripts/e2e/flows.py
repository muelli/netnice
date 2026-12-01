#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Traffic generators and receivers for the netnice end-to-end experiment.

Each role runs until the absolute time --until (seconds since the epoch).
All namespaces of the experiment share one clock, so the receivers can
measure one-way delays. The roles write their samples as JSON to --out.
"""

import argparse
import json
import os
import select
import socket
import struct
import threading
import time

CHUNK = 65536


def now():
    return time.time()


def write_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, separators=(",", ":"))
    os.replace(tmp, path)


class Counter:
    """Count bytes. Keep a sample (time, total) each 100 ms."""

    def __init__(self):
        self.total = 0
        self.samples = [[round(now(), 4), 0]]
        self.lock = threading.Lock()

    def add(self, n):
        with self.lock:
            self.total += n
            t = now()
            if t - self.samples[-1][0] >= 0.1:
                self.samples.append([round(t, 4), self.total])

    def finish(self):
        with self.lock:
            self.samples.append([round(now(), 4), self.total])
            return self.samples


def listen_tcp(addr, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    s.listen(64)
    s.settimeout(0.2)
    return s


def serve(args, handler):
    """Accept connections until --until. Run handler(conn) in a thread for each."""
    srv = listen_tcp(args.bind, args.port)
    threads = []
    while now() < args.until:
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        conn.settimeout(None)
        th = threading.Thread(target=handler, args=(conn,), daemon=True)
        th.start()
        threads.append(th)
    srv.close()


def role_sink(args):
    """Receive the bulk upload. Count the bytes of all connections together."""
    counter = Counter()

    def handle(conn):
        conn.settimeout(0.5)
        while now() < args.until:
            try:
                data = conn.recv(CHUNK)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                break
            counter.add(len(data))
        conn.close()

    serve(args, handle)
    write_json(args.out, {"samples": counter.finish()})


def role_bulk(args):
    """Send as fast as possible on --streams TCP connections."""
    buf = b"\0" * CHUNK

    def stream():
        s = socket.create_connection((args.dst, args.port))
        s.settimeout(0.5)
        while now() < args.until:
            try:
                s.send(buf)
            except socket.timeout:
                continue
            except OSError:
                break
        s.close()

    threads = [threading.Thread(target=stream) for _ in range(args.streams)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()


def recv_exact(conn, n):
    data = b""
    while len(data) < n:
        part = conn.recv(n - len(data))
        if not part:
            raise ConnectionError("closed")
        data += part
    return data


def role_echo(args):
    """Answer each request of the latency probe with the same number of bytes."""

    def handle(conn):
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            while True:
                conn.sendall(recv_exact(conn, args.size))
        except OSError:
            pass
        conn.close()

    serve(args, handle)


def role_probe(args):
    """Send a request each --interval and wait for the reply. Record the round-trip time."""
    s = socket.create_connection((args.dst, args.port))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    req = b"p" * args.size
    rows = []
    nxt = now()
    while nxt < args.until:
        time.sleep(max(0.0, nxt - now()))
        t0 = now()
        s.sendall(req)
        s.settimeout(max(0.05, args.until + 5 - t0))
        try:
            recv_exact(s, args.size)
            rows.append([round(t0, 4), round((now() - t0) * 1000, 3)])
        except (OSError, ConnectionError):
            # No reply before the end. Record it as unanswered.
            rows.append([round(t0, 4), None])
            break
        nxt = max(nxt + args.interval, now())
    s.close()
    write_json(args.out, {"rows": rows})


def role_vserver(args):
    """Video server. Read an 8-byte size, then send that many bytes."""
    buf = b"\1" * CHUNK

    def handle(conn):
        try:
            while True:
                (size,) = struct.unpack("!Q", recv_exact(conn, 8))
                while size > 0:
                    n = conn.send(buf[: min(size, CHUNK)])
                    size -= n
        except OSError:
            pass
        conn.close()

    serve(args, handle)


def role_video(args):
    """Fetch one video segment each --period, like a DASH player.

    If a fetch takes longer than the period, the next request waits for it.
    """
    s = socket.create_connection((args.dst, args.port))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    counter = Counter()
    rows = []
    start = now()
    k = 0
    try:
        while True:
            due = start + k * args.period
            if due >= args.until:
                break
            time.sleep(max(0.0, due - now()))
            t_req = now()
            s.sendall(struct.pack("!Q", args.segment))
            left = args.segment
            s.settimeout(0.5)
            while left > 0 and now() < args.until + 5:
                try:
                    data = s.recv(min(left, CHUNK))
                except socket.timeout:
                    continue
                if not data:
                    raise ConnectionError("closed")
                left -= len(data)
                counter.add(len(data))
            if left > 0:
                rows.append([round(due, 4), round(t_req, 4), None])
                break
            rows.append([round(due, 4), round(t_req, 4), round(now(), 4)])
            k += 1
            # Skip the segments that are already overdue, as a player at its live edge does.
            while start + k * args.period < now() - args.period:
                k += 1
    except (OSError, ConnectionError):
        pass
    s.close()
    write_json(args.out, {"samples": counter.finish(), "segments": rows, "segment": args.segment})


def role_usink(args):
    """Receive the UDP call. Record the sequence number and the one-way delay."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind((args.bind, args.port))
    s.settimeout(0.2)
    rows = []
    while now() < args.until:
        try:
            data = s.recv(2048)
        except socket.timeout:
            continue
        t = now()
        seq, sent = struct.unpack("!Qd", data[:16])
        rows.append([seq, round(sent, 5), round((t - sent) * 1000, 3)])
    write_json(args.out, {"rows": rows})


def role_usend(args):
    """Send UDP datagrams at a constant rate, like the upload of a video call."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    interval = args.size * 8.0 / args.rate
    pad = b"\0" * (args.size - 16)
    start = now()
    seq = 0
    while True:
        due = start + seq * interval
        if due >= args.until:
            break
        delay = due - now()
        if delay > 0:
            time.sleep(delay)
        try:
            s.sendto(struct.pack("!Qd", seq, now()) + pad, (args.dst, args.port))
        except OSError:
            pass
        seq += 1
    write_json(args.out, {"start": start, "interval": interval, "count": seq})


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def role_ping(args):
    """Send ICMP echo requests with a raw socket (needs root). Record the round-trip time."""
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    ident = os.getpid() & 0xFFFF
    sent = {}
    seq = 0
    nxt = now()
    while now() < args.until + 1:
        if now() >= nxt and nxt < args.until:
            hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
            payload = b"n" * 56
            pkt = struct.pack("!BBHHH", 8, 0, checksum(hdr + payload), ident, seq) + payload
            sent[seq] = [round(now(), 4), None]
            s.sendto(pkt, (args.dst, 0))
            seq = (seq + 1) & 0xFFFF
            nxt += args.interval
        ready, _, _ = select.select([s], [], [], max(0.0, min(nxt - now(), 0.05)))
        if not ready:
            continue
        data = s.recv(2048)
        ihl = (data[0] & 0x0F) * 4
        typ, _, _, rid, rseq = struct.unpack("!BBHHH", data[ihl : ihl + 8])
        if typ == 0 and rid == ident and rseq in sent and sent[rseq][1] is None:
            sent[rseq][1] = round((now() - sent[rseq][0]) * 1000, 3)
    write_json(args.out, {"rows": list(sent.values())})


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="role", required=True)

    def add(name, fn, server):
        sp = sub.add_parser(name)
        sp.set_defaults(fn=fn)
        sp.add_argument("--until", type=float, required=True)
        if server:
            sp.add_argument("--bind", default="0.0.0.0")
        else:
            sp.add_argument("--dst", required=True)
        if name != "ping":
            sp.add_argument("--port", type=int, required=True)
        return sp

    add("sink", role_sink, True).add_argument("--out", required=True)
    add("bulk", role_bulk, False).add_argument("--streams", type=int, default=1)
    add("echo", role_echo, True).add_argument("--size", type=int, default=64)
    sp = add("probe", role_probe, False)
    sp.add_argument("--size", type=int, default=64)
    sp.add_argument("--interval", type=float, default=0.05)
    sp.add_argument("--out", required=True)
    add("vserver", role_vserver, True)
    sp = add("video", role_video, False)
    sp.add_argument("--segment", type=int, required=True)
    sp.add_argument("--period", type=float, required=True)
    sp.add_argument("--out", required=True)
    add("usink", role_usink, True).add_argument("--out", required=True)
    sp = add("usend", role_usend, False)
    sp.add_argument("--rate", type=float, required=True)
    sp.add_argument("--size", type=int, default=1200)
    sp.add_argument("--out", required=True)
    sp = add("ping", role_ping, False)
    sp.add_argument("--interval", type=float, default=0.2)
    sp.add_argument("--out", required=True)
    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
