#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Traffic roles for the TCP-LP kernel experiment (scripts/lp-kernel/run.sh).

sink   receives bulk TCP and counts the bytes of each connection. For each
       connection it also records the timestamp offset of the receiver, which
       is the constant C in the raw OWD of TCP-LP on the sender.
bulk   sends as fast as it can, one TCP connection per entry of --cc, with that
       congestion control. It samples TCP_INFO each 100 ms.
echo   answers the probe.
probe  sends 64 bytes each 50 ms and records the round-trip time.
kmsg   copies the TCP-LP lines of /dev/kmsg to a file (dynamic debug output).

All roles run until the absolute time --until (seconds since the epoch).
"""

import argparse
import errno
import json
import os
import socket
import struct
import threading
import time

CHUNK = 65536
TCP_TIMESTAMP = 24
TCP_INFO = 11
TCP_CONGESTION = 13


def now():
    return time.time()


def mono_ms():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC) // 1000000


def write_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, separators=(",", ":"))
    os.replace(tmp, path)


def listen_tcp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(64)
    s.settimeout(0.2)
    return s


def serve(args, handler):
    srv = listen_tcp(args.port)
    threads = []
    while now() < args.until:
        try:
            conn, peer = srv.accept()
        except socket.timeout:
            continue
        conn.settimeout(None)
        th = threading.Thread(target=handler, args=(conn, peer), daemon=True)
        th.start()
        threads.append(th)
    srv.close()
    for th in threads:
        th.join(timeout=2)


def ts_offset(conn):
    """The timestamp offset of this socket: TCP_TIMESTAMP minus the raw TCP clock (ms).

    The TCP clock is CLOCK_MONOTONIC in ms (tcp_clock_ms). getsockopt(TCP_TIMESTAMP)
    returns that clock plus tp->tsoffset, with bit 0 cleared. So the result is exact to
    about 1 ms. Returns None if the kernel does not support it.
    """
    try:
        a = mono_ms()
        v = struct.unpack("I", conn.getsockopt(socket.IPPROTO_TCP, TCP_TIMESTAMP, 4))[0]
        b = mono_ms()
    except OSError:
        return None
    return (v - ((a + b) // 2)) & 0xFFFFFFFF


def role_sink(args):
    conns = []
    lock = threading.Lock()

    def handle(conn, peer):
        rec = {"peer_port": peer[1], "ts_offset": ts_offset(conn), "samples": [[round(now(), 4), 0]]}
        with lock:
            conns.append(rec)
        total = 0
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
            total += len(data)
            t = now()
            if t - rec["samples"][-1][0] >= 0.1:
                rec["samples"].append([round(t, 4), total])
        rec["samples"].append([round(now(), 4), total])
        conn.close()

    serve(args, handle)
    with lock:
        write_json(args.out, {"conns": conns})


def tcp_info(s):
    raw = s.getsockopt(socket.IPPROTO_TCP, TCP_INFO, 104)
    f = struct.unpack_from("8B24I", raw)
    # After 8 bytes: rto ato snd_mss rcv_mss unacked sacked lost retrans fackets
    # last_data_sent last_ack_sent last_data_recv last_ack_recv pmtu rcv_ssthresh
    # rtt rttvar snd_ssthresh snd_cwnd advmss reordering rcv_rtt rcv_space total_retrans
    u = f[8:]
    return {"ca_state": f[1], "rtt_us": u[15], "ssthresh": u[17], "cwnd": u[18], "retrans": u[23]}


def role_bulk(args):
    buf = b"\0" * CHUNK
    ccs = args.cc.split(",")
    flows = [None] * len(ccs)

    def stream(i, cc):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.IPPROTO_TCP, TCP_CONGESTION, cc.encode())
        if args.sport and len(ccs) == 1:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", args.sport))
        s.connect((args.dst, args.port))
        got = s.getsockopt(socket.IPPROTO_TCP, TCP_CONGESTION, 16).split(b"\0")[0].decode()
        rec = {"cc": cc, "cc_readback": got, "local_port": s.getsockname()[1], "info": []}
        flows[i] = rec
        stop = threading.Event()

        def sampler():
            while not stop.wait(0.1):
                try:
                    inf = tcp_info(s)
                except OSError:
                    return
                rec["info"].append([round(now(), 3), inf["cwnd"], inf["ssthresh"], inf["rtt_us"], inf["ca_state"], inf["retrans"]])

        th = threading.Thread(target=sampler, daemon=True)
        th.start()
        s.settimeout(0.5)
        while now() < args.until:
            try:
                s.send(buf)
            except socket.timeout:
                continue
            except OSError:
                break
        rec["cc_readback_end"] = s.getsockopt(socket.IPPROTO_TCP, TCP_CONGESTION, 16).split(b"\0")[0].decode()
        stop.set()
        th.join()
        s.close()

    threads = [threading.Thread(target=stream, args=(i, cc)) for i, cc in enumerate(ccs)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    write_json(args.out, {"flows": flows, "info_fields": ["t", "cwnd", "ssthresh", "rtt_us", "ca_state", "retrans"]})


def role_cprobe(args):
    """Connect from --count source ports, starting at --first, and reset each connection.

    The timestamp offset of a connection depends only on its 4-tuple (siphash with a secret
    of the boot). The sink records it for each source port, so a later connection from the
    same port gets the same offset. The reset leaves no TIME_WAIT on either side.
    """
    done = []
    for port in range(args.first, args.first + args.count):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        try:
            s.bind(("0.0.0.0", port))
            s.connect((args.dst, args.port))
            time.sleep(0.03)
            done.append(port)
        except OSError:
            pass
        s.close()
    write_json(args.out, {"ports": done})


def recv_exact(conn, n):
    data = b""
    while len(data) < n:
        part = conn.recv(n - len(data))
        if not part:
            raise ConnectionError("closed")
        data += part
    return data


def role_echo(args):
    def handle(conn, _peer):
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            while True:
                conn.sendall(recv_exact(conn, 64))
        except (OSError, ConnectionError):
            pass
        conn.close()

    serve(args, handle)


def role_probe(args):
    s = socket.create_connection((args.dst, args.port))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    req = b"p" * 64
    rows = []
    nxt = now()
    while nxt < args.until:
        time.sleep(max(0.0, nxt - now()))
        t0 = now()
        s.sendall(req)
        s.settimeout(max(0.05, args.until + 5 - t0))
        try:
            recv_exact(s, 64)
            rows.append([round(t0, 4), round((now() - t0) * 1000, 3)])
        except (OSError, ConnectionError):
            rows.append([round(t0, 4), None])
            break
        nxt = max(nxt + 0.05, now())
    s.close()
    write_json(args.out, {"rows": rows})


def role_kmsg(args):
    """Copy the TCP-LP lines of /dev/kmsg to --out, with the kmsg sequence numbers.

    A reader that falls behind gets EPIPE. Then the kernel has overwritten records.
    Count the gaps of the sequence numbers instead of failing.
    """
    fd = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
    os.lseek(fd, 0, os.SEEK_END)
    n = 0
    epipe = 0
    last_seq = None
    gap = 0
    with open(args.out, "w", encoding="utf-8") as out:
        while now() < args.until:
            try:
                rec = os.read(fd, 8192)
            except BlockingIOError:
                time.sleep(0.01)
                continue
            except OSError as e:
                if e.errno == errno.EPIPE:
                    epipe += 1
                    continue
                raise
            line = rec.decode("utf-8", "replace").rstrip("\n")
            head, _, msg = line.partition(";")
            parts = head.split(",")
            try:
                seq = int(parts[1])
                usec = int(parts[2])
            except (IndexError, ValueError):
                continue
            if "TCP-LP:" not in msg:
                continue
            if last_seq is not None and seq > last_seq + 1:
                gap += seq - last_seq - 1
            last_seq = seq
            out.write("%d %d %s\n" % (seq, usec, msg.split("\n")[0]))
            n += 1
    os.close(fd)
    write_json(args.out + ".meta.json", {"lines": n, "epipe": epipe, "seq_gap_records": gap})


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="role", required=True)

    def add(name, fn):
        sp = sub.add_parser(name)
        sp.set_defaults(fn=fn)
        sp.add_argument("--until", type=float, required=True)
        return sp

    sp = add("sink", role_sink)
    sp.add_argument("--port", type=int, required=True)
    sp.add_argument("--out", required=True)
    sp = add("bulk", role_bulk)
    sp.add_argument("--dst", required=True)
    sp.add_argument("--port", type=int, required=True)
    sp.add_argument("--cc", required=True, help="comma separated, one connection each")
    sp.add_argument("--sport", type=int, default=0, help="source port, only with one connection")
    sp.add_argument("--out", required=True)
    sp = add("cprobe", role_cprobe)
    sp.add_argument("--dst", required=True)
    sp.add_argument("--port", type=int, required=True)
    sp.add_argument("--first", type=int, default=41000)
    sp.add_argument("--count", type=int, default=64)
    sp.add_argument("--out", required=True)
    sp = add("echo", role_echo)
    sp.add_argument("--port", type=int, required=True)
    sp = add("probe", role_probe)
    sp.add_argument("--dst", required=True)
    sp.add_argument("--port", type=int, required=True)
    sp.add_argument("--out", required=True)
    sp = add("kmsg", role_kmsg)
    sp.add_argument("--out", required=True)
    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
