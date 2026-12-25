#!/usr/bin/env python3
"""Verify Apache access control, callback and cookie exchange on loopback."""

import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from setup import NGINX, apache_site
sys.path.insert(0, str(NGINX))
from guard_gate import AUTHORIZE_DOMAIN, Gate, Settings, open_compact
from smoke_nginx import FORGED, LoopbackHTTPS, Origin, StubVerifier, require, reserve_port, response_header

import uvicorn


def main():
    with tempfile.TemporaryDirectory(prefix="cg-apache-") as temporary:
        root = Path(temporary)
        root.chmod(0o755)
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-subj", "/CN=site.example.com", "-addext",
                        "subjectAltName=DNS:site.example.com", "-out", cert, "-keyout", key],
                       check=True, capture_output=True)
        gate_socket, apache_socket, plain_socket = reserve_port(), reserve_port(), reserve_port()
        gate_socket.listen(32)
        gate_port, port = gate_socket.getsockname()[1], apache_socket.getsockname()[1]
        settings = Settings("https://site.example.com", "https://verify.example.com", "site.example.com",
                            secrets.token_bytes(32), (secrets.token_bytes(32),), str(root / "gate.sqlite"))
        stub = StubVerifier(settings)
        gate = uvicorn.Server(uvicorn.Config(Gate(settings, stub.redeem), log_level="error",
                                            access_log=False, proxy_headers=False))
        origin = Origin()
        gate_thread = threading.Thread(target=gate.run, kwargs={"sockets": [gate_socket]}, daemon=True)
        origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)
        process = None
        try:
            gate_thread.start()
            origin_thread.start()
            runtime = root / "guard.lua"
            runtime.write_text((HERE / "guard.lua").read_text().replace(":981", f":{gate_port}"))
            username = "www-data" if os.geteuid() == 0 else "#" + str(os.getuid())
            group = "www-data" if os.geteuid() == 0 else "#" + str(os.getgid())
            vhost = apache_site("site.example.com", f"127.0.0.1:{origin.server_port}", str(cert), str(key))
            plain = plain_socket.getsockname()[1]
            vhost = (vhost.replace("*:443", f"127.0.0.1:{port}").replace("*:80>", f"127.0.0.1:{plain}>")
                     .replace("/var/www/html", str(root / "www"))
                     .replace("/opt/connguard-integration/guard.lua", str(runtime))
                     .replace("${APACHE_LOG_DIR}", str(root)))
            modules = ("mpm_event", "alias", "authz_core", "ssl", "headers", "lua", "proxy", "proxy_http")
            conf = root / "httpd.conf"
            conf.write_text(
                f'ServerRoot "{root}"\nPidFile "{root / "httpd.pid"}"\n'
                f'ErrorLog "{root / "error.log"}"\nListen 127.0.0.1:{port}\nListen 127.0.0.1:{plain}\n'
                f'ServerName site.example.com\nUser {username}\nGroup {group}\n'
                + "".join(f"LoadModule {m}_module /usr/lib/apache2/modules/mod_{m}.so\n" for m in modules)
                + vhost
            )
            subprocess.run(["apache2", "-t", "-f", str(conf)], check=True, capture_output=True)
            apache_socket.close()
            plain_socket.close()
            process = subprocess.Popen(["apache2", "-f", str(conf), "-DFOREGROUND"],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(150):
                if gate.started:
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        pass
                time.sleep(0.02)
            else:
                raise RuntimeError("Apache or the gate failed to start")

            def request(path, method="GET", **extra):
                headers = {"Host": "site.example.com", "User-Agent": "ConnGuard smoke", "Accept": "text/html",
                           "Sec-Fetch-Dest": "document", **extra}
                conn = LoopbackHTTPS("site.example.com", port, timeout=10,
                                     context=ssl.create_default_context(cafile=str(cert)))
                try:
                    conn.request(method, path, headers=headers)
                    response = conn.getresponse()
                    return response.status, response.getheaders(), response.read()
                finally:
                    conn.close()

            challenge = root / "www/.well-known/acme-challenge"
            challenge.mkdir(parents=True)
            (challenge / "token").write_text("proof")
            conn = http.client.HTTPConnection("127.0.0.1", plain, timeout=10)
            for path, want in (("/a?b=1", (308, "https://site.example.com/a?b=1", b"")),
                               ("/.well-known/acme-challenge/token", (200, None, b"proof"))):
                conn.request("GET", path, headers={"Host": "site.example.com"})
                response = conn.getresponse()
                body = response.read()
                got = (response.status, response.getheader("location"), b"" if want[0] == 308 else body)
                require(got == want, f"Apache port 80 answered {got} to {path}")
            conn.close()
            status, headers, _ = request("/protected?item=one")
            require(status == 303, f"Apache browser check returned {status}")
            tx = response_header(headers, "set-cookie").split(";", 1)[0]
            signed = parse_qs(urlsplit(response_header(headers, "location")).query)["request"][0]
            claims = open_compact((settings.shared_key,), AUTHORIZE_DOMAIN, signed)
            require(request("/api/data", Host="other.example.com")[0] == 421, "Apache accepted the wrong hostname")
            require(request("/api/data", **{"X-ConnGuard-Verified": "1"})[0] == 401, "Apache API bypass")
            require(request("/protected", method="POST")[0] == 401, "Apache POST bypass")
            require(request("/__connguard/auth")[0] == 404, "Apache internal namespace exposed")
            require(origin.count() == 0, "Unverified request reached origin")
            callback = "/__connguard/callback?" + urlencode({"code": stub.register(claims), "state": claims["nonce"]})
            status, headers, _ = request(callback, Cookie=tx)
            require(status == 303, f"Apache callback returned {status}")
            clearance = response_header(headers, "set-cookie").split(";", 1)[0]
            status, _, body = request("/protected?item=one", Cookie=clearance, **FORGED)
            require(b"forged-value" not in body, f"A forged header reached the origin: {body!r}")
            require(status == 200 and json.loads(body)["verified"] == "1", "Authentic clearance did not reach origin")
            require(request(callback, Cookie=tx)[0] == 403 and stub.calls == 1, "Apache callback replay")
            print("PASS Apache HTTPS, browser redirect, API refusal, clearance, origin isolation and callback replay")
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError, http.client.HTTPException):
            error = root / "error.log"
            if error.exists():
                print(error.read_text()[-4000:], file=sys.stderr)
            raise
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
            gate.should_exit = True
            gate_thread.join(timeout=5)
            origin.shutdown()
            origin.server_close()
            for sock in (gate_socket, apache_socket, plain_socket):
                sock.close()


if __name__ == "__main__":
    main()
