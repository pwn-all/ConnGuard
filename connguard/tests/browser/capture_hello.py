#!/usr/bin/env python3
"""ClientHello capture proxy for the fixtures in tests/fixtures (see its README).

Listens on 127.0.0.1:PORT and forwards every connection to a TLS server on
127.0.0.1:UPSTREAM (openssl s_server). For each connection that sends anything,
one JSON line goes to OUT: the client's TLS record headers up to the end of its
ClientHello, the reassembled handshake, the first record, and

  single_record  the whole ClientHello came in one record, the only shape a
                 fixture may have (tls_fp parses one record)
  has_psk        the hello offers a pre_shared_key: a resumption

With --fixture PATH, the first single-record hello whose has_psk matches
--resumed is also written to PATH as one hex line. A hello split over several
records is flagged in OUT and never written.

Loopback test clients only: never point it at visitor traffic.

usage: capture_hello.py PORT UPSTREAM OUT [--label L] [--fixture PATH [--resumed]]
"""
import argparse
import json
import os
import socket
import threading
import time


def extension_types(hello):
    """Extension types of a handshake ClientHello (header first), [] if malformed."""
    try:
        o = 4 + 2 + 32
        o += 1 + hello[o]
        o += 2 + int.from_bytes(hello[o:o + 2], "big")
        o += 1 + hello[o]
        end = o + 2 + int.from_bytes(hello[o:o + 2], "big")
        o += 2
        types = []
        while o + 4 <= end:
            types.append(int.from_bytes(hello[o:o + 2], "big"))
            o += 4 + int.from_bytes(hello[o + 2:o + 4], "big")
        return types if o == end else []
    except IndexError:
        return []


def pump(src, dst):
    try:
        while True:
            b = src.recv(65536)
            if not b:
                break
            dst.sendall(b)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class Capture:
    def __init__(self, args):
        self.args = args
        self.lock = threading.Lock()
        self.written = False

    def record(self, buf, records, hs, need, off, peer):
        hello = hs[: need or len(hs)]
        single = (
            len(records) == 1
            and records[0]["type"] == 0x16
            and need is not None
            and records[0]["len"] == need
        )
        line = {
            "t": time.time(),
            "label": self.args.label,
            "peer_port": peer[1],
            "records_until_hello": records,
            "handshake_len": need,
            "single_record": single,
            "has_psk": 0x0029 in extension_types(hello),
            "handshake_hex": hello.hex(),
            "record_hex": buf[: 5 + records[0]["len"]].hex() if records else "",
            "all_first_flight_hex": buf[:off].hex(),
        }
        with self.lock:
            with open(self.args.out, "a") as f:
                f.write(json.dumps(line) + "\n")
            path = self.args.fixture
            if path and single and not self.written and line["has_psk"] == self.args.resumed:
                with open(path + ".tmp", "w") as f:
                    f.write(line["record_hex"] + "\n")
                os.replace(path + ".tmp", path)
                self.written = True

    def handle(self, c, peer):
        try:
            u = socket.create_connection(("127.0.0.1", self.args.upstream))
        except OSError:
            c.close()
            return
        buf = b""
        records = []
        hs = b""
        need = None
        off = 0
        c.settimeout(5)
        try:
            while True:
                chunk = c.recv(65536)
                if not chunk:
                    break
                u.sendall(chunk)
                buf += chunk
                # Walk the complete records received so far.
                while len(buf) - off >= 5:
                    ln = int.from_bytes(buf[off + 3:off + 5], "big")
                    if len(buf) - off < 5 + ln:
                        break
                    ctype = buf[off]
                    records.append({"type": ctype, "ver": buf[off + 1:off + 3].hex(), "len": ln})
                    if ctype == 0x16:
                        hs += buf[off + 5:off + 5 + ln]
                    off += 5 + ln
                    if need is None and len(hs) >= 4:
                        need = 4 + int.from_bytes(hs[1:4], "big")
                    if need is not None and len(hs) >= need:
                        break
                if need is not None and len(hs) >= need:
                    break
                if len(buf) > 65536:
                    break
        except OSError:
            pass
        if buf:  # a port probe sends nothing
            self.record(buf, records, hs, need, off, peer)
        c.settimeout(None)
        t = threading.Thread(target=pump, args=(u, c), daemon=True)
        t.start()
        pump(c, u)
        t.join(5)
        c.close()
        u.close()

    def serve(self):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", self.args.port))
        s.listen(64)
        while True:
            c, peer = s.accept()
            threading.Thread(target=self.handle, args=(c, peer), daemon=True).start()


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("port", type=int)
    p.add_argument("upstream", type=int)
    p.add_argument("out")
    p.add_argument("--label", default="")
    p.add_argument("--fixture", help="write the first matching single-record hello here")
    p.add_argument("--resumed", action="store_true", help="--fixture takes a PSK hello")
    args = p.parse_args()
    if args.resumed and not args.fixture:
        p.error("--resumed needs --fixture")
    Capture(args).serve()


if __name__ == "__main__":
    main()
