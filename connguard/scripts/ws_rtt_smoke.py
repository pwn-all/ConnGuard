#!/usr/bin/env python3
"""End-to-end smoke test for the token-bound active RTT WebSocket flow.

The TLS certificate is intentionally not verified because this test connects to
the local listener while supplying the public SNI/Host name.
"""

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import struct
from concurrent.futures import ThreadPoolExecutor


WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def receive_exact(stream, size):
    chunks = []
    remaining = size
    while remaining:
        chunk = stream.recv(remaining)
        if not chunk:
            raise RuntimeError("connection closed unexpectedly")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def receive_until(stream, marker):
    data = bytearray()
    while marker not in data:
        chunk = stream.recv(4096)
        if not chunk:
            raise RuntimeError(f"connection closed before {marker!r}")
        data.extend(chunk)
    return bytes(data)


def connect_tls(address, port, server_name):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((address, port), timeout=10)
    return context.wrap_socket(raw, server_hostname=server_name)


def obtain_page_token(address, port, server_name):
    with connect_tls(address, port, server_name) as stream:
        request = (
            "GET / HTTP/1.1\r\n"
            f"Host: {server_name}\r\n"
            "User-Agent: connguard-ws-smoke/1\r\n"
            "Accept: text/html\r\n"
            "Connection: close\r\n\r\n"
        )
        stream.sendall(request.encode("ascii"))
        response = bytearray()
        while True:
            chunk = stream.recv(16384)
            if not chunk:
                break
            response.extend(chunk)

    status = bytes(response).split(b"\r\n", 1)[0]
    if b" 200 " not in status:
        raise RuntimeError(f"home request failed: {status.decode(errors='replace')}")
    match = re.search(rb"/h/([0-9a-f]{32})/", response)
    if not match:
        raise RuntimeError("server-issued page token was not present in home page")
    return match.group(1).decode("ascii")


def send_frame(stream, opcode, payload):
    mask = os.urandom(4)
    size = len(payload)
    if size < 126:
        header = bytes((0x80 | opcode, 0x80 | size))
    elif size <= 0xFFFF:
        header = bytes((0x80 | opcode, 0x80 | 126)) + struct.pack("!H", size)
    else:
        header = bytes((0x80 | opcode, 0x80 | 127)) + struct.pack("!Q", size)
    masked = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
    stream.sendall(header + mask + masked)


def send_json(stream, value):
    send_frame(stream, 0x1, json.dumps(value, separators=(",", ":")).encode())


def receive_frame(stream):
    first, second = receive_exact(stream, 2)
    if not first & 0x80:
        raise RuntimeError("fragmented server frame is unsupported in smoke test")
    opcode = first & 0x0F
    size = second & 0x7F
    if size == 126:
        size = struct.unpack("!H", receive_exact(stream, 2))[0]
    elif size == 127:
        size = struct.unpack("!Q", receive_exact(stream, 8))[0]
    if second & 0x80:
        raise RuntimeError("server incorrectly masked a WebSocket frame")
    return opcode, receive_exact(stream, size)


def read_verdict(address, port, server_name, token):
    with connect_tls(address, port, server_name) as stream:
        body = json.dumps({"hp_token": token}).encode()
        stream.sendall((
            "POST /me HTTP/1.1\r\n"
            f"Host: {server_name}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode() + body)
        response = http.client.HTTPResponse(stream)
        response.begin()
        if response.status != 200:
            raise RuntimeError(f"verdict HTTP status {response.status}")
        return json.loads(response.read())["server"]


def run_exchange(address, port, server_name, token, invalid_digest=False, reject=False):
    with connect_tls(address, port, server_name) as stream:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        request = (
            f"GET /ws?token={token} HTTP/1.1\r\n"
            f"Host: {server_name}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        stream.sendall(request.encode("ascii"))
        response = receive_until(stream, b"\r\n\r\n")
        header = response.split(b"\r\n\r\n", 1)[0]
        status = header.split(b"\r\n", 1)[0]
        if reject:
            if b" 403 " not in status:
                raise RuntimeError(f"invalid token was not rejected: {status!r}")
            return
        if b" 101 " not in status:
            raise RuntimeError(f"upgrade failed: {status.decode(errors='replace')}")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
        )
        if b"sec-websocket-accept: " + expected_accept.lower() not in header.lower():
            raise RuntimeError("invalid Sec-WebSocket-Accept response")

        send_json(stream, {"type": "ready"})
        challenges = 0
        while True:
            opcode, payload = receive_frame(stream)
            if opcode == 0x8:
                if invalid_digest:
                    return
                raise RuntimeError("server closed before completing RTT samples")
            if opcode == 0x9:
                send_frame(stream, 0xA, payload)
                continue
            if opcode != 0x1:
                continue
            message = json.loads(payload)
            if message.get("type") == "complete":
                if invalid_digest:
                    raise RuntimeError("server accepted an invalid digest")
                samples = message.get("samples")
                if not isinstance(samples, int) or samples < 5:
                    raise RuntimeError(f"insufficient completed samples: {samples!r}")
                return challenges, samples, message.get("connections"), stream.getsockname()[1]
            if message.get("type") != "challenge":
                raise RuntimeError(f"unexpected message: {message!r}")
            sequence = message.get("seq")
            nonce = message.get("nonce")
            if not isinstance(sequence, int) or not isinstance(nonce, str):
                raise RuntimeError(f"malformed challenge: {message!r}")
            digest = hashlib.sha256(nonce.encode()).hexdigest()
            if invalid_digest:
                digest = "0" * 64
            send_json(
                stream,
                {"type": "response", "seq": sequence, "digest": digest},
            )
            challenges += 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--address", default="127.0.0.1")
    parser.add_argument("--port", default=443, type=int)
    parser.add_argument("--server-name", required=True)
    parser.add_argument("--parallel", action="store_true")
    args = parser.parse_args()

    token = obtain_page_token(args.address, args.port, args.server_name)
    connection_args = (args.address, args.port, args.server_name)
    run_exchange(*connection_args, "0" * 32, reject=True)
    try:
        run_exchange(*connection_args, token, invalid_digest=True)
    except (RuntimeError, ConnectionError) as exc:
        if str(exc) != "connection closed unexpectedly" and not isinstance(exc, ConnectionError):
            raise
    if read_verdict(*connection_args, token)["ws_rtt_valid"]:
        raise RuntimeError("invalid digest produced a valid record")
    if args.parallel:
        with ThreadPoolExecutor(max_workers=3) as pool:
            futures = [pool.submit(run_exchange, *connection_args, token) for _ in range(3)]
            results = [future.result() for future in futures]
    else:
        results = []
        for count in range(1, 4):
            result = run_exchange(*connection_args, token)
            results.append(result)
            if result[2] != count:
                raise RuntimeError(f"wrong connection count: {result[2]!r}")
            measured = read_verdict(*connection_args, token)
            if measured["ws_rtt_valid"] != (count == 3):
                raise RuntimeError(f"incorrect validity after {count} connections")
    if sorted(result[2] for result in results) != [1, 2, 3]:
        raise RuntimeError("concurrent completions lost or duplicated a connection")
    if len({result[3] for result in results}) != 3:
        raise RuntimeError("probe did not use three independent TCP connections")
    measured = read_verdict(*connection_args, token)
    if not measured["ws_rtt_valid"] or measured["ws_rtt_samples"] != 18 or measured["ws_rtt_connections"] != 3:
        raise RuntimeError("completed batch was not exposed in verdict")
    other_token = obtain_page_token(*connection_args)
    if read_verdict(*connection_args, other_token)["ws_rtt_valid"]:
        raise RuntimeError("measurement leaked to another page token")
    print(
        json.dumps(
            {
                "status": "ok",
                "token_bound": True,
                "challenges": sum(result[0] for result in results),
                "samples": measured["ws_rtt_samples"],
                "connections": measured["ws_rtt_connections"],
                "tcp_median_ms": measured["ws_tcp_rtt_ms"],
                "parallel": args.parallel,
                "invalid_token_rejected": True,
                "invalid_digest_rejected": True,
                "token_isolation": True,
            }
        )
    )


if __name__ == "__main__":
    main()
