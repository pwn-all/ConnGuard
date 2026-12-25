#!/usr/bin/env python3
"""Exercise the reference nginx configuration and real ASGI gate over loopback.

This is an integration test of the relying party, NOT a detector/browser test.
Only the verifier's final redemption decision is stubbed. The stub authenticates
the gate's signed redemption request; it does not claim to run ConnGuard's Rust
scorers, observe a browser, or test the verifier's HTTPS deployment.

Requires nginx with auth_request/SSL modules, openssl, and requirements.txt.
No sudo, external network, production credentials, or privileged ports are used.
Run with --require-nginx in CI so missing prerequisites fail instead of skipping.
"""

from __future__ import annotations

import argparse
import http.client
import http.server
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

sys.path.append(str(Path(__file__).resolve().parent.parent))
from setup import nginx_site
from guard_gate import (
    AUTHORIZE_DOMAIN, REDEEM_DOMAIN, CLEARANCE, TRANSACTION,
    Gate, Rejected, Settings, open_compact,
)


class SmokeFailure(Exception):
    pass


def require(condition: bool, message: str):
    if not condition:
        raise SmokeFailure(message)


def reserve_port() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    return sock


def nginx_path(value: Path) -> str:
    # Quote config paths without permitting interpolation or directive injection.
    text = str(value)
    if any(c in text for c in ('"', "\\", "$", "\n", "\r")):
        raise SmokeFailure("Temporary directory contains unsupported nginx path characters")
    return '"' + text + '"'


def reference_config(source: Path, directory: Path, http_port: int, https_port: int,
                     gate_port: int, origin_port: int) -> Path:
    """Change deployment addresses/paths only; preserve the actual auth rules."""
    text = source.read_text(encoding="utf-8")
    replacements = {
        "listen 80 default_server;": f"listen 127.0.0.1:{http_port} default_server;",
        "listen 80;": f"listen 127.0.0.1:{http_port};",
        "listen [::]:80 default_server;": "", "listen [::]:80;": "",
        "listen [::]:443 ssl default_server;": "", "listen [::]:443 ssl;": "",
        "listen 443 ssl default_server;": f"listen 127.0.0.1:{https_port} ssl default_server;",
        "listen 443 ssl;": f"listen 127.0.0.1:{https_port} ssl;",
        "server 127.0.0.1:981;": f"server 127.0.0.1:{gate_port};",
        "server 127.0.0.1:8000;": f"server 127.0.0.1:{origin_port};",
        "access_log /var/log/nginx/access.log safe;": f"access_log {nginx_path(directory / 'access.log')} safe;",
        "ssl_certificate /etc/letsencrypt/live/site.example.com/fullchain.pem;":
            f"ssl_certificate {nginx_path(directory / 'certificate.pem')};",
        "ssl_certificate_key /etc/letsencrypt/live/site.example.com/privkey.pem;":
            f"ssl_certificate_key {nginx_path(directory / 'private-key.pem')};",
    }
    for before, after in replacements.items():
        require(text.count(before) == 1, "Reference config changed: expected deployment directive " + before)
        text = text.replace(before, after, 1)
    require(text.count("http {") == 1, "Reference config must have one http block")
    # Distribution packages may compile absolute root-owned /var/lib/nginx paths.
    temporary_paths = []
    for directive in ("client_body_temp_path", "proxy_temp_path", "fastcgi_temp_path", "uwsgi_temp_path", "scgi_temp_path"):
        path = directory / directive
        path.mkdir(mode=0o700)
        temporary_paths.append(f"    {directive} {nginx_path(path)};")
    text = text.replace("http {", "http {\n" + "\n".join(temporary_paths), 1)
    text = (f"pid {nginx_path(directory / 'nginx.pid')};\n"
            f"error_log {nginx_path(directory / 'nginx-error.log')} warn;\n"
            "worker_processes 1;\n" + text)
    path = directory / "nginx.conf"
    path.write_text(text, encoding="utf-8")
    return path


class StubVerifier:
    """One explicit, authenticated clean decision; no real detector is run."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self.lock = threading.Lock()
        self.expected = {}
        self.calls = 0

    def register(self, claims: dict) -> str:
        code = secrets.token_hex(32)
        with self.lock:
            self.expected[claims["nonce"]] = (code, claims)
        return code

    def redeem(self, settings: Settings, request: str) -> dict:
        claims = open_compact((settings.shared_key,), REDEEM_DOMAIN, request)
        current = int(time.time())
        if (set(claims) != {"audience", "nonce", "code", "issued_at", "expires_at"}
                or claims["audience"] != settings.audience
                or type(claims["issued_at"]) is not int or type(claims["expires_at"]) is not int
                or not claims["issued_at"] <= current + 5 < claims["expires_at"]
                or not 0 < claims["expires_at"] - claims["issued_at"] <= 30):
            raise Rejected("Invalid stub redemption request")
        with self.lock:
            expected = self.expected.get(claims["nonce"])
            if expected is None or expected[0] != claims["code"]:
                raise Rejected("Unknown or spent stub code")
            _, authorize = self.expected.pop(claims["nonce"])
            self.calls += 1
        return {"audience": settings.audience, "nonce": claims["nonce"],
                "ua_sha256": authorize["ua_sha256"], "expires_at": current + 300,
                "policy_version": "nginx-smoke-stub", "action": "clean",
                "me_score": 1, "v21_score": 0}


class Origin(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), OriginHandler)
        self.received = []
        self.lock = threading.Lock()

    def count(self):
        with self.lock:
            return len(self.received)


class OriginHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    def respond(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        observed = {"path": self.path, "method": self.command,
                    "verified": self.headers.get("X-ConnGuard-Verified"),
                    "headers": dict(self.headers.items()),
                    "body": body.decode("utf-8", errors="replace")}
        with self.server.lock:
            self.server.received.append(observed)
        payload = json.dumps(observed).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = True


# What an application may believe about a client; both frontends set or remove it.
FORGED_NAMES = (
    "Forwarded", "X-Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Port", "X-Forwarded-Prefix",
    "X-Forwarded-Proto", "X-Forwarded-Server", "X-Real-IP", "X-Client-IP", "X-Cluster-Client-IP", "X-Originating-IP",
    "X-Remote-IP", "X-Remote-Addr", "Client-IP", "True-Client-IP", "CF-Connecting-IP", "X-Host",
    "X-HTTP-Host-Override", "X-Original-URL", "X-Rewrite-URL", "X-CG-Mode",
    "X-Forwarded-Scheme", "X-Forwarded-Ssl", "X-Forwarded-Protocol", "X-Forwarded-Uri", "X-Original-Host",
    "X-ConnGuard-Country", "X-ConnGuard-Network", "Proxy", "Fastly-Client-IP",
    "X-CG-Client-IP", "X-Original-URI", "X-Original-Method", "X-ConnGuard-Verified", "Upgrade",
)
# Many applications read an underscore as a hyphen. Apache takes 100 headers.
FORGED = dict.fromkeys(FORGED_NAMES + tuple(name.replace("-", "_") for name in FORGED_NAMES), "forged-value")


class LoopbackHTTPS(http.client.HTTPSConnection):
    """Use a real SNI/Host and certificate check, but never resolve external DNS."""

    def connect(self):
        raw = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def response_header(headers, name: str) -> str:
    values = [value for key, value in headers if key.lower() == name]
    require(len(values) == 1, "Expected exactly one " + name + " header")
    return values[0]


def run_smoke(nginx: str, openssl: str, source: Path):
    import uvicorn

    with tempfile.TemporaryDirectory(prefix="connguard-nginx-smoke-") as temporary:
        directory = Path(temporary)
        certificate = subprocess.run(
            [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=site.example.com", "-addext", "subjectAltName=DNS:site.example.com",
             "-keyout", str(directory / "private-key.pem"), "-out", str(directory / "certificate.pem")],
            capture_output=True, timeout=20, check=False,
        )
        require(certificate.returncode == 0, "Failed to generate temporary self-signed certificate")
        settings = Settings("https://site.example.com", "https://verify.example.com", "site.example.com",
                            secrets.token_bytes(32), (secrets.token_bytes(32),), str(directory / "transactions.sqlite"))
        verifier = StubVerifier(settings)
        gate = Gate(settings, verifier.redeem)
        gate_socket, plain_socket, tls_socket = reserve_port(), reserve_port(), reserve_port()
        gate_socket.listen(128)
        gate_port = gate_socket.getsockname()[1]
        plain_port, tls_port = plain_socket.getsockname()[1], tls_socket.getsockname()[1]
        origin = Origin()
        origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)
        server = uvicorn.Server(uvicorn.Config(gate, log_level="error", access_log=False,
                                              proxy_headers=False, lifespan="off", timeout_keep_alive=2,
                                              limit_concurrency=32))
        gate_errors = []

        def serve_gate():
            try:
                server.run(sockets=[gate_socket])
            except BaseException as exc:
                gate_errors.append(type(exc).__name__)

        gate_thread = threading.Thread(target=serve_gate, daemon=True)
        nginx_process = None
        nginx_output = None
        try:
            origin_thread.start()
            gate_thread.start()
            deadline = time.monotonic() + 8
            while not server.started and gate_thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.02)
            require(server.started and not gate_errors, "ASGI gate did not start")
            conf = reference_config(source, directory, plain_port, tls_port, gate_port, origin.server_port)
            invocation = [nginx, "-p", str(directory) + "/", "-c", str(conf), "-e", str(directory / "nginx-error.log")]
            validated = subprocess.run([*invocation, "-t"], capture_output=True, timeout=10, check=False)
            if validated.returncode:
                # Before requests, diagnostics contain config paths, not credentials.
                raise SmokeFailure("nginx -t failed:\n" + validated.stderr.decode(errors="replace")[-3000:])
            print("PASS nginx -t: rewritten reference configuration", flush=True)
            # What setup.py generates, inside a distribution's plain http block.
            site = nginx_site("site.example.com", f"127.0.0.1:{origin.server_port}",
                              str(directory / "certificate.pem"), str(directory / "private-key.pem"))
            for before, after in {"listen [::]:80;": "", "listen [::]:443 ssl;": "",
                                  "listen 80;": f"listen 127.0.0.1:{plain_port};",
                                  "listen 443 ssl;": f"listen 127.0.0.1:{tls_port} ssl;",
                                  "/var/log/nginx/": f"{directory}/"}.items():
                require(site.count(before) == 1, "Generated config changed: expected " + before)
                site = site.replace(before, after)
            generated = directory / "generated.conf"
            paths = "".join(line + "\n" for line in conf.read_text().splitlines() if "_temp_path" in line)
            generated.write_text(f"pid {nginx_path(directory / 'generated.pid')};\nevents {{}}\n"
                                 f"http {{\naccess_log off;\n{paths}{site}}}\n")
            validated = subprocess.run([nginx, "-p", str(directory) + "/", "-c", str(generated), "-t",
                                        "-e", str(directory / "nginx-error.log")],
                                       capture_output=True, timeout=10, check=False)
            require(validated.returncode == 0,
                    "nginx -t failed for the generated site:\n" + validated.stderr.decode(errors="replace")[-3000:])
            print("PASS nginx -t: generated site", flush=True)
            plain_socket.close()
            tls_socket.close()
            nginx_output = (directory / "nginx-process.log").open("wb")
            nginx_process = subprocess.Popen([*invocation, "-g", "daemon off; master_process off;"],
                                             stdout=nginx_output, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                require(nginx_process.poll() is None, "nginx exited during startup")
                try:
                    with socket.create_connection(("127.0.0.1", tls_port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.02)
            else:
                raise SmokeFailure("nginx did not open its loopback HTTPS listener")

            context = ssl.create_default_context(cafile=str(directory / "certificate.pem"))
            base = {"Host": "site.example.com", "User-Agent": "Mozilla/5.0 ConnGuard-nginx-smoke",
                    "Accept": "text/html", "Sec-Fetch-Dest": "document"}

            def request(path, method="GET", body=None, extra=None):
                headers = dict(base)
                headers.update(extra or {})
                conn = LoopbackHTTPS("site.example.com", tls_port, timeout=5, context=context)
                try:
                    conn.request(method, path, body=body, headers=headers)
                    response = conn.getresponse()
                    payload = response.read(65537)
                    require(len(payload) <= 65536, "Unexpected oversized smoke response")
                    return response.status, response.getheaders(), payload
                finally:
                    conn.close()

            def expected(status, result, description):
                require(result[0] == status, f"{description}: expected HTTP {status}, received {result[0]}")
                print("PASS " + description, flush=True)
                return result

            first = expected(303, request("/protected?item=one"), "first protected GET starts verification")
            redirect = response_header(first[1], "location")
            url = urlsplit(redirect)
            require(url.scheme == "https" and url.netloc == "verify.example.com" and url.path == "/guard/check",
                    "Verification redirect has wrong destination")
            signed = parse_qs(url.query, strict_parsing=True)
            require(set(signed) == {"request"} and len(signed["request"]) == 1, "Invalid authorization query")
            authorize = open_compact((settings.shared_key,), AUTHORIZE_DOMAIN, signed["request"][0])
            require(authorize.get("audience") == settings.audience, "Authorization audience mismatch")
            tx_header = response_header(first[1], "set-cookie")
            require(tx_header.startswith(TRANSACTION + "=") and "Secure; HttpOnly; SameSite=Lax" in tx_header,
                    "Transaction cookie lacks expected protections")
            tx_cookie = tx_header.split(";", 1)[0]
            expected(401, request("/api/data", extra={"Accept": "application/json", "Sec-Fetch-Dest": "empty"}),
                     "unverified API receives 401")
            expected(401, request("/purchase", method="POST", body=b"must-not-reach-origin"),
                     "unverified POST receives 401 without replay")
            expected(303, request("/protected", extra={"X-ConnGuard-Verified": "1", "X-CG-Mode": "auth"}),
                     "forged verification headers do not bypass the gate")
            expected(404, request("/__connguard/auth"), "internal auth location is not publicly callable")
            require(origin.count() == 0, "Unverified request or body reached protected origin")
            print("PASS origin received no unverified requests or POST bodies", flush=True)

            code = verifier.register(authorize)
            callback = "/__connguard/callback?" + urlencode({"code": code, "state": authorize["nonce"]})
            done = expected(303, request(callback, extra={"Cookie": tx_cookie}),
                            "authenticated stub redemption issues clearance")
            require(response_header(done[1], "location") == "/protected?item=one", "Original GET was not preserved")
            clearance_header = response_header(done[1], "set-cookie")
            require(clearance_header.startswith(CLEARANCE + "=") and "Secure; HttpOnly; SameSite=Lax" in clearance_header,
                    "Clearance cookie lacks expected protections")
            clearance_cookie = clearance_header.split(";", 1)[0]
            allowed = expected(200, request("/protected?item=one", extra={"Cookie": clearance_cookie, **FORGED}),
                               "valid clearance reaches origin")
            require(b"forged-value" not in allowed[2], f"A forged header reached the origin: {allowed[2]!r}")
            require(response_header(allowed[1], "strict-transport-security"), "HSTS is missing")
            data = json.loads(allowed[2])
            require(data["verified"] == "1" and data["path"] == "/protected?item=one",
                    "Origin did not receive the proxy's overwritten verification header")
            print("PASS nginx overwrites X-ConnGuard-Verified on accepted requests", flush=True)
            expected(200, request("/api/data", extra={"Cookie": clearance_cookie, "Accept": "application/json",
                                                      "Sec-Fetch-Dest": "empty"}), "API also validates clearance")
            replay = expected(403, request(callback, extra={"Cookie": tx_cookie}), "callback replay is rejected")
            require(not any(key.lower() == "set-cookie" for key, _ in replay[1]), "Replay issued another cookie")
            require(verifier.calls == 1, "Verifier code was redeemed more than once")
            require(origin.count() == 2, "Unexpected origin traffic")
            print("PASS loopback nginx/gate smoke; verifier decision was stubbed, detector/browser were not tested", flush=True)
        finally:
            if nginx_process is not None and nginx_process.poll() is None:
                nginx_process.terminate()
                try:
                    nginx_process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    nginx_process.kill()
                    nginx_process.wait(timeout=5)
            if nginx_output is not None:
                nginx_output.close()
            server.should_exit = True
            if gate_thread.is_alive():
                gate_thread.join(timeout=5)
            if origin_thread.is_alive():
                origin.shutdown()
                origin_thread.join(timeout=5)
            origin.server_close()
            for sock in (gate_socket, plain_socket, tls_socket):
                sock.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-nginx", "--require-tools", action="store_true",
                        help="fail if nginx, openssl or uvicorn is missing (recommended in CI)")
    parser.add_argument("--nginx", help="path to the nginx executable")
    parser.add_argument("--config", type=Path, default=Path(__file__).with_name("nginx.conf.example"))
    args = parser.parse_args()
    nginx = args.nginx or shutil.which("nginx")
    if not nginx and os.access("/usr/sbin/nginx", os.X_OK):
        nginx = "/usr/sbin/nginx"
    openssl = shutil.which("openssl")
    missing = []
    if not nginx or not os.access(nginx, os.X_OK):
        missing.append("nginx")
    if not openssl:
        missing.append("openssl")
    if importlib.util.find_spec("uvicorn") is None:
        missing.append("uvicorn (install integrations/nginx/requirements.txt)")
    if missing:
        print(("FAIL" if args.require_nginx else "SKIP") + " nginx smoke: missing " + ", ".join(missing)
              + "; no nginx integration assertions were executed", file=sys.stderr)
        return 1 if args.require_nginx else 0
    try:
        run_smoke(nginx, openssl, args.config.resolve())
    except (SmokeFailure, OSError, ValueError, Rejected, subprocess.SubprocessError, http.client.HTTPException) as exc:
        # Never dump response headers/bodies, cookies, signed URLs, keys or DB.
        print("FAIL nginx smoke: " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
