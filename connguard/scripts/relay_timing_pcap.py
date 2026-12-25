#!/usr/bin/env python3
"""Per-connection TLS reply timing from a server-side pcap.

usage: python3 -I scripts/relay_timing_pcap.py --server 198.51.100.30 [--port 443] [--csv out.csv] a.pcap [b.pcap ...]
       python3 -I scripts/relay_timing_pcap.py --selftest

Capture on a test server only, never where visitors come: headers only,
`tcpdump -i eth0 -nn -p -s 128 --time-stamp-precision=micro -w arm.pcap 'tcp port 443 and host <client>'`.

Reads classic pcap (tcpdump -w), Ethernet or Linux cooked (SLL/SLL2) frames,
IPv4/IPv6 + TCP headers only (a 96-byte snaplen is enough). For every client
connection to --server:--port it prints what the server's sniffer would
compute from INBOUND packets alone, and checks it against the OUTBOUND packets
the sniffer never sees:

  T     SYN -> first segment after it (handshake RTT, sniffer view)
  Tout  the server's SYN-ACK departure -> that segment (true RTT to the TCP endpoint)
  G     first segment after the SYN -> first payload (CONNECT gap)
  H1    latest pure ACK that advanced past the server's ISN+1 -> first payload
        that acknowledges server data, 0 when that payload acknowledges more than the
        pure ACK did (the sniffer's hidden round trip)
  K     the first flight segment's departure -> first ACK of it (TCP-endpoint
        RTT of the flight; a TCP-terminating relay answers it at Tout)
  E2E   the server's last pre-reply segment's departure -> the reply (end to end)
  TRUE  E2E - Tout (the hidden leg the outbound view implies)
  NAGLE gap between the server's first two post-reply segments when the second
        left only after an inbound ACK (a Nagle hold behind the ticket segment)
  Gts/Hts the same two intervals from the client's TCP timestamps (TSval
        delta x tick; tick = T / (ACK TSval - SYN TSval) when that spans >= 30
        ticks, T / (ticks - 1) from 2 to 29, clamped to 1 us-10 ms, else 10 ms):
        stamped by the sender before any queue, so uplink
        queueing, ACK prioritisation, serialisation and the server's receive stalls
        drop out; '-' without timestamps
  Gb/Hb min(G, Gts) and min(H1, Hts): what the sniffer classifies
  CLASS geo_rtt::relay_class of (Gb, Hb), as /me's tls_relay_own (nots_ prefix:
        no timestamps, raw values; '-' no hello, 'pend' no usable reply)
  FULL  1 when the server's pre-reply flight exceeded 1500 bytes (a full handshake),
        0 for a resumed one

All times in ms. No payload is read beyond the TCP header.
"""

import argparse
import csv
import ipaddress
import os
import struct
import sys
import tempfile


def after(a, b):
    """TCP sequence comparison: a is after b (mod 2^32)."""
    d = (a - b) & 0xFFFFFFFF
    return 0 < d < 0x80000000


def frames(path):
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24:
            return
        magic = head[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            end = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            end = ">"
        else:
            raise SystemExit(f"{path}: not a classic pcap (pcapng? use tcpdump -w, or editcap -F pcap)")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        linktype = struct.unpack(end + "I", head[20:24])[0]
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            sec, frac, incl, _ = struct.unpack(end + "IIII", rec)
            data = f.read(incl)
            us = sec * 1_000_000 + (frac // 1000 if nano else frac)
            yield us, linktype, data


def ip_layer(linktype, data):
    if linktype == 1:  # Ethernet
        off, etype = 14, struct.unpack(">H", data[12:14])[0]
        while etype in (0x8100, 0x88A8) and len(data) >= off + 4:
            etype = struct.unpack(">H", data[off + 2:off + 4])[0]
            off += 4
    elif linktype == 113:  # Linux cooked v1
        off, etype = 16, struct.unpack(">H", data[14:16])[0]
    elif linktype == 276:  # Linux cooked v2
        off, etype = 20, struct.unpack(">H", data[0:2])[0]
    elif linktype in (12, 101):  # raw IP
        off = 0
        etype = 0x0800 if data and data[0] >> 4 == 4 else 0x86DD
    else:
        return None
    return etype, data[off:]


def tcp_of(etype, ip):
    """(src, dst, tcp_header_bytes, payload_len) or None."""
    if etype == 0x0800 and len(ip) >= 20:
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        frag = struct.unpack(">H", ip[6:8])[0]
        if ip[9] != 6 or frag & 0x1FFF:
            return None
        src, dst = ipaddress.ip_address(ip[12:16]), ipaddress.ip_address(ip[16:20])
        tcp, seg_len = ip[ihl:], total - ihl
    elif etype == 0x86DD and len(ip) >= 40:
        nxt, plen = ip[6], struct.unpack(">H", ip[4:6])[0]
        src, dst = ipaddress.ip_address(ip[8:24]), ipaddress.ip_address(ip[24:40])
        off = 40
        while nxt in (0, 43, 60) and len(ip) >= off + 8:  # hop-by-hop, routing, dest opts
            nxt, off = ip[off], off + (ip[off + 1] + 1) * 8
        if nxt != 6:
            return None
        tcp, seg_len = ip[off:], plen - (off - 40)
    else:
        return None
    if len(tcp) < 20:
        return None
    doff = (tcp[12] >> 4) * 4
    return src, dst, tcp, max(0, seg_len - doff)


def tsval(tcp):
    """TSval of the TCP timestamp option, or None."""
    doff = (tcp[12] >> 4) * 4
    opts, i = tcp[20:doff], 0
    while i < len(opts):
        kind = opts[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(opts) or opts[i + 1] < 2:
            break
        if kind == 8 and opts[i + 1] == 10 and i + 6 <= len(opts):
            return struct.unpack(">I", opts[i + 2:i + 6])[0]
        i += opts[i + 1]
    return None


# geo_rtt::TLS_RELAY_US / TLS_RELAY_FAR_US (ms) and p0f_fp's reply window and fallback tick (us).
RELAY_MS, RELAY_FAR_MS, WINDOW_US, FALLBACK_TICK_US = 50.0, 100.0, 3_000_000, 10_000


def relay_class(g, h, ts):
    """geo_rtt::relay_class for one connection's bounded G and H (ms)."""
    if g is None:
        return "-"
    if h is None:
        return "pend"
    lo = min(g, h)
    if lo >= RELAY_FAR_MS:
        c = "relay_far"
    elif lo >= RELAY_MS:
        c = "relay"
    elif g >= RELAY_MS:
        c = "gap_only"
    elif h >= RELAY_MS:
        c = "tls_only"
    else:
        c = "near"
    return c if ts else "nots_" + c


class Conn:
    def __init__(self, key, syn_us, syn_ts=None):
        self.key = key
        self.syn = syn_us
        self.syn_ts = syn_ts
        self.est_ts = self.hello_ts = self.ack_ts = self.reply_ts = None
        self.out_bytes = 0
        self.synack = None
        self.est = None
        self.srv_next = None
        self.hello = None
        self.acked = None
        self.ack_us = None
        self.first_adv_ack = None
        self.reply = None
        self.h1 = None
        self.out_first = None
        self.out_last = None
        self.post = []  # departures of the first post-reply payload segments
        self.post_acks = []  # inbound ACK arrivals after the reply

    def inbound(self, us, seq, ack, flags, plen, ts=None):
        if flags & 0x07:  # FIN, SYN, RST
            return
        if not flags & 0x10:
            return
        if self.est is None:
            self.est, self.srv_next, self.acked, self.est_ts = us, ack, ack, ts
            if plen:
                self.hello, self.hello_ts = us, ts
            return
        if self.reply is not None:
            if not plen:
                self.post_acks.append(us)
            return
        if plen:
            if not after(ack, self.srv_next):
                if self.hello is None:
                    self.hello, self.hello_ts = us, ts
                return
            self.reply = us
            if self.hello is None:
                return  # the hello was not captured: no gap, no reply timing
            if us - self.hello > WINDOW_US:
                return  # the 3 s window: a later request is not the reply
            self.reply_ts = ts
            self.h1 = us - self.ack_us if (self.ack_us is not None and ack == self.acked) else 0
            if self.h1 == 0:
                self.ack_ts = self.reply_ts
            return
        if after(ack, self.acked):
            self.acked = ack
            if after(ack, self.srv_next):
                self.ack_us = us
                self.ack_ts = ts
                if self.first_adv_ack is None:
                    self.first_adv_ack = us

    def outbound(self, us, flags, plen):
        if flags & 0x12 == 0x12:
            self.synack = us
            return
        if not plen:
            return
        if self.reply is None:
            if self.out_first is None:
                self.out_first = us
            self.out_last = us
            self.out_bytes += plen
        elif len(self.post) < 2:
            self.post.append(us)

    def row(self):
        ms = lambda v: None if v is None else round(v / 1000, 2)
        t = None if self.est is None else self.est - self.syn
        tout = None if (self.est is None or self.synack is None) else self.est - self.synack
        g = None if (self.hello is None or self.est is None) else self.hello - self.est
        k = None if (self.first_adv_ack is None or self.out_first is None) else self.first_adv_ack - self.out_first
        e2e = None if (self.reply is None or self.out_last is None) else self.reply - self.out_last
        true = None if (e2e is None or tout is None) else e2e - tout
        nagle = None
        if len(self.post) == 2:
            between = [a for a in self.post_acks if self.post[0] <= a <= self.post[1]]
            nagle = self.post[1] - self.post[0] if between else 0
        both = None if (self.h1 is None or g is None) else min(self.h1, g)
        ts_ok = None not in (self.syn_ts, self.est_ts, self.hello_ts, self.ack_ts, self.reply_ts)
        # P0fFp's RelayClock::tick_us: whole us per tick over the handshake; below 30 ticks the
        # longest tick that fits (never shrinks a relay's leg), below 2 the slowest clock in use.
        tick_us = FALLBACK_TICK_US
        if self.syn_ts is not None and self.est_ts is not None and t:
            dticks = (self.est_ts - self.syn_ts) & 0xFFFFFFFF
            if 2 <= dticks < 0x80000000:
                tick_us = min(FALLBACK_TICK_US, max(1, t // (dticks if dticks >= 30 else dticks - 1)))

        def d(a, b):
            ticks = (a - b) & 0xFFFFFFFF
            return None if ticks >= 0x80000000 else ticks * tick_us  # backwards: the arrival value

        gts = d(self.hello_ts, self.est_ts) if ts_ok else None
        hts = (0 if self.h1 == 0 else d(self.reply_ts, self.ack_ts)) if (ts_ok and self.h1 is not None) else None
        gb = g if gts is None or g is None else min(g, gts)
        hb = self.h1 if hts is None or self.h1 is None else min(self.h1, hts)
        cls = relay_class(None if gb is None else gb / 1000, None if hb is None else hb / 1000, ts_ok)
        return {
            "client": f"{self.key[0]}:{self.key[1]}",
            "T": ms(t), "Tout": ms(tout), "G": ms(g), "H1": ms(self.h1), "min_H1_G": ms(both),
            "K": ms(k), "E2E": ms(e2e), "TRUE": ms(true),
            "H1_minus_TRUE": ms(None if (self.h1 is None or true is None or self.h1 == 0) else self.h1 - true),
            "NAGLE": ms(nagle),
            "Gts": ms(gts), "Hts": ms(hts), "Gb": ms(gb), "Hb": ms(hb), "CLASS": cls,
            "FULL": None if self.reply is None else int(self.out_bytes > 1500),
        }


def analyse(paths, server, port):
    server = ipaddress.ip_address(server)
    conns, done = {}, []
    for path in paths:
        for us, lt, data in frames(path):
            got = ip_layer(lt, data)
            if not got:
                continue
            seg = tcp_of(*got)
            if not seg:
                continue
            src, dst, tcp, plen = seg
            sport, dport, seq, ack = struct.unpack(">HHII", tcp[:12])
            flags = tcp[13]
            if dst == server and dport == port:
                key = (src, sport)
                if flags & 0x02 and not flags & 0x10:
                    if key in conns:
                        done.append(conns[key])
                    conns[key] = Conn(key, us, tsval(tcp))
                elif key in conns:
                    conns[key].inbound(us, seq, ack, flags, plen, tsval(tcp))
            elif src == server and sport == port:
                key = (dst, dport)
                if key in conns:
                    conns[key].outbound(us, flags, plen)
    return [c.row() for c in done + list(conns.values())]


def pct(values, q):
    values = sorted(v for v in values if v is not None)
    if not values:
        return None
    return values[min(len(values) - 1, int(round(q * (len(values) - 1))))]


# --selftest: synthetic captures of one TLS 1.3 connection seen from the server.
SYN_FLAG, PSH_FLAG, ACK_FLAG = 0x02, 0x08, 0x10
SELFTEST_SERVER = bytes([198, 51, 100, 30])


def synth_frame(src, dst, sport, dport, seq, ack, flags, plen, ts=None):
    opts = b"" if ts is None else b"\x01\x01\x08\x0a" + struct.pack(">II", ts & 0xFFFFFFFF, 0)
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, (5 + len(opts) // 4) << 4, flags, 65535, 0, 0) + opts
    payload = b"\x17\x03\x03" + b"\x00" * (plen - 3) if plen else b""
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), 0, 0x4000, 64, 6, 0, src, dst)
    return b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + ip + tcp + payload


def synth_write(path, pkts):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for us, data in sorted(pkts, key=lambda p: p[0]):
            f.write(struct.pack("<IIII", us // 1_000_000, us % 1_000_000, len(data), len(data)))
            f.write(data)


def synth_conn(cport, rtt, gap, hidden, *, ts=True, ack_prio=0, ser_hello=0, ser_reply=0, lose_hello=0,
               lose_reply=0, srv_stall=0, piggyback_last=False, idle=0, resumed=False, t0=1_000_000_000):
    """rtt: to the TCP endpoint; hidden: the leg behind it; gap: the endpoint's CONNECT gap.
    Arrival-only delays (not in TSval): ack_prio (data waits in an uplink queue that lets pure
    ACKs pass), ser_* (uplink serialisation), srv_stall (the server's receive stall). Sender-side delays
    (in TSval): lose_* (a retransmission), idle. A 1 kHz client clock."""
    client = bytes([198, 51, 100, cport % 250])
    owd = rtt // 2
    base = 7_000_000

    def cin(arr, seq, ack, fl, n, unstamped=0):
        stamp = None if not ts else base + (arr - owd - unstamped) // 1000
        return arr, synth_frame(client, SELFTEST_SERVER, cport, 443, seq, ack, fl, n, stamp)

    def cout(us, seq, ack, fl, n):
        return us, synth_frame(SELFTEST_SERVER, client, 443, cport, seq, ack, fl, n)

    cisn, sisn = 1000, 50000
    p = [cin(t0, cisn, 0, SYN_FLAG, 0), cout(t0 + 50, sisn, cisn + 1, SYN_FLAG | ACK_FLAG, 0)]
    est = t0 + 50 + rtt
    p.append(cin(est, cisn + 1, sisn + 1, ACK_FLAG, 0))
    delay_h = ack_prio + ser_hello
    hello = est + gap + idle + lose_hello + delay_h
    p.append(cin(hello, cisn + 1, sisn + 1, ACK_FLAG | PSH_FLAG, 1400, unstamped=delay_h))
    p.append(cin(hello + 1000, cisn + 1401, sisn + 1, ACK_FLAG | PSH_FLAG, 400, unstamped=delay_h))
    fl = hello + 1000 + owd + 300
    sizes = (420,) if resumed else (1448, 1448, 900)
    for i, n in enumerate(sizes):
        p.append(cout(fl + i * 20, sisn + 1 + sum(sizes[:i]), cisn + 1801, ACK_FLAG | PSH_FLAG, n))
    end = sisn + 1 + sum(sizes)
    last_out = fl + 20 * (len(sizes) - 1)
    if len(sizes) > 1:
        p.append(cin(fl + 20 + rtt, cisn + 1801, sisn + 1 + 2 * 1448, ACK_FLAG, 0))
    if not piggyback_last:
        p.append(cin(last_out + rtt, cisn + 1801, end, ACK_FLAG, 0))
    delay_r = ack_prio + ser_reply + srv_stall
    reply = last_out + rtt + hidden + 3000 + lose_reply + delay_r
    p.append(cin(reply, cisn + 1801, end, ACK_FLAG | PSH_FLAG, 200, unstamped=delay_r))
    return p


# Each shape and the class /me shows for it.
SELFTEST_CASES = {
    "direct": (dict(rtt=60_000, gap=300, hidden=0), "near"),
    "direct_resumed": (dict(rtt=60_000, gap=300, hidden=0, resumed=True), "near"),
    "direct_far": (dict(rtt=230_000, gap=400, hidden=0), "near"),
    "relay_connect": (dict(rtt=180_000, gap=300_000, hidden=300_000), "relay_far"),
    "relay_connect_130": (dict(rtt=90_000, gap=130_000, hidden=130_000), "relay_far"),
    "relay_connect_70": (dict(rtt=20_000, gap=70_000, hidden=70_000), "relay"),
    "relay_local_confirm": (dict(rtt=180_000, gap=500, hidden=300_000), "tls_only"),
    # A Windows exit: no timestamps, and its delayed ACK rides on the reply (H = 0).
    "relay_windows_nots": (dict(rtt=180_000, gap=300_000, hidden=300_000, ts=False, piggyback_last=True), "nots_gap_only"),
    "direct_win_piggyback": (dict(rtt=60_000, gap=300, hidden=0, piggyback_last=True), "near"),
    "direct_lost_hello": (dict(rtt=60_000, gap=300, hidden=0, lose_hello=220_000), "gap_only"),
    "direct_idle_socket": (dict(rtt=60_000, gap=300, hidden=0, idle=5_000_000), "gap_only"),
    "fp_uplink_ack_priority_400": (dict(rtt=60_000, gap=300, hidden=0, ack_prio=400_000), "near"),
    "fp_uplink_ack_priority_nots": (dict(rtt=60_000, gap=300, hidden=0, ack_prio=400_000, ts=False), "nots_relay_far"),
    "fp_64kbit_serialisation": (dict(rtt=60_000, gap=300, hidden=0, ser_hello=175_000, ser_reply=150_000), "near"),
    "fp_server_receive_stall": (dict(rtt=60_000, gap=300, hidden=0, srv_stall=200_000), "near"),
    # A client 20 ms away: its 1 kHz clock spans 20 ticks over the handshake, under 30.
    "fp_near_ack_priority_300": (dict(rtt=20_000, gap=5_000, hidden=5_000, ack_prio=300_000), "near"),
    "fp_near_64kbit_serialisation": (dict(rtt=20_000, gap=5_000, hidden=5_000, ser_hello=175_000,
                                          ser_reply=150_000), "near"),
    # Hello and reply both lost: the residual the bound cannot remove.
    "fp_double_loss_residual": (dict(rtt=60_000, gap=300, hidden=0, lose_hello=220_000, lose_reply=220_000), "relay_far"),
}


def selftest():
    with tempfile.TemporaryDirectory() as tmp:
        for i, (name, (shape, want)) in enumerate(SELFTEST_CASES.items()):
            path = os.path.join(tmp, name + ".pcap")
            synth_write(path, [pkt for j in range(3) for pkt in synth_conn(41000 + 10 * i + j, **shape)])
            rows = analyse([path], "198.51.100.30", 443)
            assert len(rows) == 3, (name, rows)
            for row in rows:
                assert row["CLASS"] == want, (name, want, row)
                assert row["FULL"] == int(not shape.get("resumed")), (name, row)
        # The bound only lowers: the uplink queue reads as sent, the CONNECT relay keeps its legs.
        path = os.path.join(tmp, "check.pcap")
        synth_write(path, synth_conn(42000, 60_000, 300, 0, ack_prio=400_000) + synth_conn(42001, 180_000, 300_000, 300_000))
        queued, relay = analyse([path], "198.51.100.30", 443)
        assert (queued["G"], queued["H1"]) == (400.3, 403.0) and queued["Gb"] <= 1 and queued["Hb"] <= 4, queued
        assert (relay["Gb"], relay["Hb"]) == (300.0, 303.0) and relay["min_H1_G"] == 300.0, relay
    print(f"relay_timing_pcap self-test: ok ({len(SELFTEST_CASES)} shapes)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--csv")
    ap.add_argument("--selftest", action="store_true", help="check the synthetic shapes, then exit")
    ap.add_argument("pcaps", nargs="*")
    a = ap.parse_args()
    if a.selftest:
        selftest()
        return
    if not a.server or not a.pcaps:
        ap.error("--server and at least one pcap are required")
    rows = analyse(a.pcaps, a.server, a.port)
    cols = ["client", "T", "Tout", "G", "H1", "min_H1_G", "K", "E2E", "TRUE", "H1_minus_TRUE", "NAGLE",
            "Gts", "Hts", "Gb", "Hb", "CLASS", "FULL"]
    if a.csv:
        with open(a.csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            w.writerows(rows)
    print("\t".join(cols))
    for r in rows:
        print("\t".join("-" if r[c] is None else str(r[c]) for c in cols))
    print(f"\nconnections={len(rows)} with_reply={sum(r['H1'] is not None for r in rows)}")
    for c in ("T", "G", "H1", "min_H1_G", "H1_minus_TRUE", "NAGLE", "Gb", "Hb"):
        vals = [r[c] for r in rows]
        print(f"{c:14s} p05={pct(vals, .05)} p50={pct(vals, .5)} p95={pct(vals, .95)} max={pct(vals, 1)}")
    hits = [r for r in rows if r["min_H1_G"] is not None and r["min_H1_G"] >= RELAY_MS]
    print(f"own-connection both views >= {RELAY_MS:g} ms (raw): {len(hits)}; >= {RELAY_FAR_MS:g} ms: {sum(r['min_H1_G'] >= RELAY_FAR_MS for r in hits)}")
    from collections import Counter
    print("classes:", dict(Counter(r["CLASS"] for r in rows)), "full:", dict(Counter(r["FULL"] for r in rows)))


if __name__ == "__main__":
    sys.exit(main())
