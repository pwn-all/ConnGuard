"""TCP visitors judged by the ClientHello the TLS listener reads (src/hello_tap.rs).

The real server on a loopback port, as in test_quic.py: the packet capture
only listens on ports 80, 443 and 8443, so a TCP JA4 here can only come from
the listener. Chrome 155, the headless shell and the full build, over HTTP/2
passes on its own hello; curl under the same Chrome UA is another TLS stack;
OpenSSL's s_client with -max_send_frag 512 sends its hello in four TLS records
and gets the JA4 of the unsplit hello, and so does its hello re-sent through a
proxy in 1-byte DTLS-versioned records after warning alerts, which the
listener's rustls takes (tls_fp::HelloStream reads what rustls reads). Full
Chrome loading the homepage behind a TLS-inspecting proxy (Python's OpenSSL
re-originating each connection) gets the same stack finding from both scorers,
and v21 reads it as the proxy once the page rendered.
Loopback is the host's own traffic, so none of it moves the capture-health counters.
Needs a release build: cargo build --release. Run: python3 -m unittest
discover -s tests/browser
"""

import json
import os
import select
import socket
import ssl
import subprocess
import threading
import time
import unittest

import cdp
import chrome
import harness
from test_quic import BINARY, CHROME_UA, FULL_CHROME, HOST, Server, codes

DEBUG_TOKEN = "hello-tap-test"
# Findings a foreign TLS stack under a browser UA produces.
TLS_CODES = {"protocol.tls_fingerprint", "network.interception"}


# A warning alert (user_canceled), which rustls lets pass before a hello.
WARNING = bytes([0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5a])


class Reframer:
    """A loopback TCP proxy to `upstream` that re-sends each client's
    ClientHello after `alerts` warning alerts, as handshake records of `size`
    bytes and record version `version`, then passes bytes through."""

    def __init__(self, upstream, size, version, alerts):
        self.upstream, self.size, self.alerts = upstream, size, alerts
        self.version = version.to_bytes(2, "big")
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def close(self):
        self.sock.close()

    def serve(self):
        while True:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def handle(self, client):
        with client, socket.create_connection(("127.0.0.1", self.upstream)) as server:
            buf, hs = b"", b""
            while len(hs) < 4 or len(hs) < 4 + int.from_bytes(hs[1:4], "big"):
                while len(buf) < 5 or len(buf) < 5 + int.from_bytes(buf[3:5], "big"):
                    data = client.recv(65536)
                    if not data:
                        return
                    buf += data
                end = 5 + int.from_bytes(buf[3:5], "big")
                hs, buf = hs + buf[5:end], buf[end:]
            records = b"".join(
                b"\x16" + self.version + len(body).to_bytes(2, "big") + body
                for body in (hs[i:i + self.size] for i in range(0, len(hs), self.size)))
            server.sendall(WARNING * self.alerts + records + buf)
            back = threading.Thread(target=self.pipe, args=(server, client), daemon=True)
            back.start()
            self.pipe(client, server)
            back.join(10)

    @staticmethod
    def pipe(src, dst):
        try:
            while data := src.recv(65536):
                dst.sendall(data)
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class Inspector:
    """A loopback TLS-inspecting proxy to `upstream`: it terminates the
    browser's TLS with the site's own certificate and opens its own TLS
    connection (OpenSSL's ClientHello, the ALPN the browser agreed to)."""

    def __init__(self, upstream, ssl_dir):
        self.upstream = upstream
        self.front = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.front.load_cert_chain(os.path.join(ssl_dir, "fullchain.pem"),
                                   os.path.join(ssl_dir, "privkey.pem"))
        self.front.set_alpn_protocols(["h2", "http/1.1"])
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def close(self):
        self.sock.close()

    def serve(self):
        while True:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(raw,), daemon=True).start()

    def handle(self, raw):
        try:
            client = self.front.wrap_socket(raw, server_side=True)
        except OSError:
            raw.close()
            return
        back = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        back.check_hostname = False
        back.verify_mode = ssl.CERT_NONE
        back.set_alpn_protocols([client.selected_alpn_protocol() or "http/1.1"])
        upstream = socket.create_connection(("127.0.0.1", self.upstream))
        with client, back.wrap_socket(upstream, server_hostname=HOST) as server:
            self.relay(client, server)

    @staticmethod
    def relay(a, b):
        """Copies both ways in one thread: an SSL connection read in one
        thread while another writes it can hang."""
        for sock in (a, b):
            sock.setblocking(False)
        peer = {a: b, b: a}
        while True:
            ready = [s for s in (a, b) if s.pending()] or select.select([a, b], [], [], 60)[0]
            if not ready:
                return
            for src in ready:
                try:
                    data = src.recv(65536)
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    continue
                except OSError:
                    return
                if not data:
                    return
                dst = peer[src]
                while data:
                    try:
                        data = data[dst.send(data):]
                    except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                        select.select([dst], [dst], [], 5)
                    except OSError:
                        return


def openssl_ja4(port, *flags):
    """The `server.ja4` an HTTP/1.1 GET /me over `openssl s_client` reports,
    if it is the connection's own (not the address's last one)."""
    request = (f"GET /me HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: openssl\r\n"
               "Connection: close\r\n\r\n")
    out = subprocess.run(
        ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-servername", HOST,
         "-alpn", "http/1.1", "-quiet", "-ign_eof", *flags],
        input=request.encode(), capture_output=True, timeout=10).stdout
    head, _, body = out.partition(b"\r\n\r\n")
    if b"transfer-encoding: chunked" in head.lower():
        size, _, rest = body.partition(b"\r\n")
        body = rest[:int(size, 16)]
    server = json.loads(body)["server"]
    return server["ja4"] if server["ja4_exact"] else None


@unittest.skipUnless(os.path.exists(BINARY), "cargo build --release first")
class ListenerHello(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = Server({"FP_DEBUG_TOKEN": DEBUG_TOKEN})

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def curl(self, path, *flags):
        out = subprocess.run(
            ["curl", "-s", "--max-time", "10", "-k", *flags,
             "--connect-to", f"{HOST}:443:127.0.0.1:{self.server.port}", f"https://{HOST}{path}"],
            capture_output=True, text=True, check=True).stdout
        return json.loads(out)

    def chrome_verdict(self, binary, env):
        flags = [
            f"--user-agent={CHROME_UA}",
            "--disable-quic",
            f"--host-resolver-rules=MAP {HOST} 127.0.0.1:{self.server.port}",
            f"--ignore-certificate-errors-spki-list={self.server.spki}",
        ]
        browser = cdp.Browser(binary, flags=flags, env=env)
        self.addCleanup(browser.close)
        page = browser.page()
        self.addCleanup(page.close)
        page.goto(f"https://{HOST}/")
        page.wait_for(f"location.host === '{HOST}' && document.readyState !== 'loading'")
        return page.evaluate(
            "fetch('/me', {method: 'POST', headers: {'content-type': 'application/json'},"
            " body: '{}'}).then((r) => r.json())")

    def assert_passes(self, verdict):
        server = verdict["server"]
        self.assertEqual(server["protocol"], "h2", server)
        # Chromium's cipher hash, read from this connection's own hello.
        self.assertTrue(server["ja4"].startswith("t13d15"), server["ja4"])
        self.assertIn("_8daaf6152771_", server["ja4"])
        self.assertTrue(server["ja4_exact"], server)
        self.assertFalse(TLS_CODES & set(codes(verdict)), codes(verdict))

    def test_chrome_headless_shell_is_judged_by_its_own_hello(self):
        binary, env = chrome.chrome()
        if binary is None:
            self.skipTest(env)
        self.assert_passes(self.chrome_verdict(binary, env))

    def test_full_chrome_is_judged_by_its_own_hello(self):
        if not os.path.exists(FULL_CHROME):
            self.skipTest("no full Chrome: run tests/browser/chrome.py --fetch")
        env = dict(os.environ, LD_LIBRARY_PATH=":".join(chrome._lib_dirs()))
        self.assert_passes(self.chrome_verdict(FULL_CHROME, env))

    def test_curl_under_a_chrome_ua_is_another_tls_stack(self):
        verdict = self.curl("/me", "--http2", "-A", CHROME_UA)
        self.assertTrue(verdict["server"]["ja4"].startswith("t13d"), verdict["server"])
        self.assertIn("protocol.tls_fingerprint", codes(verdict))

    def test_a_hello_split_over_records_has_the_unsplit_ja4(self):
        whole = openssl_ja4(self.server.port)
        self.assertTrue(whole.startswith("t13d"), whole)
        self.assertEqual(openssl_ja4(self.server.port, "-max_send_frag", "512"), whole)

    def reframed_ja4(self, size, version, alerts):
        proxy = Reframer(self.server.port, size, version, alerts)
        self.addCleanup(proxy.close)
        return openssl_ja4(proxy.port)

    def test_a_hello_after_alerts_in_one_byte_dtls_records_has_the_unsplit_ja4(self):
        whole = openssl_ja4(self.server.port)
        self.assertEqual(self.reframed_ja4(1, 0xFEFD, 4), whole)
        self.assertEqual(self.reframed_ja4(700, 0x0002, 1), whole)
        # rustls ends the connection at a fifth warning alert: no handshake.
        with self.assertRaises(ValueError):
            self.reframed_ja4(700, 0x0301, 5)

    def test_own_traffic_leaves_the_capture_counters_alone(self):
        self.curl("/me")
        openssl_ja4(self.server.port, "-max_send_frag", "512")
        # Not TLS at all.
        subprocess.run(["curl", "-s", "--max-time", "5", f"http://127.0.0.1:{self.server.port}/"],
                       capture_output=True)
        capture = self.curl("/api/fp/debug", "-H", f"Authorization: Bearer {DEBUG_TOKEN}")["capture"]
        for counter in ("tls_hellos", "tls_hellos_without_syn", "tls_hellos_multi_record",
                        "tls_hellos_after_alert", "tls_hellos_unparsed"):
            self.assertEqual(capture[counter], 0, (counter, capture))


# Client hints matching CHROME_UA, so the page's own view agrees with it.
CHROME_UA_METADATA = {
    "brands": [{"brand": "Google Chrome", "version": chrome.MAJOR}, {"brand": "Chromium", "version": chrome.MAJOR},
               {"brand": "Not=A?Brand", "version": "24"}],
    "fullVersionList": [{"brand": "Google Chrome", "version": f"{chrome.MAJOR}.0.0.0"},
                        {"brand": "Chromium", "version": f"{chrome.MAJOR}.0.0.0"},
                        {"brand": "Not=A?Brand", "version": "24.0.0.0"}],
    "platform": "Linux", "platformVersion": "6.12.0", "architecture": "x86", "model": "",
    "mobile": False, "bitness": "64", "wow64": False,
}


@unittest.skipUnless(os.path.exists(BINARY), "cargo build --release first")
class TlsInspectingProxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = Server()

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def verdicts(self, port):
        """Both scorers' answers to the probe of a homepage loaded by full
        Chrome over HTTP/2 through `port`, without the automation flag and
        with client hints that match its UA. The flags give a headless browser
        on a host without a mouse what a visitor's has: its UA in every worker,
        and a pointer."""
        browser = harness.launch(flags=(
            "--disable-quic", "--disable-blink-features=AutomationControlled",
            f"--user-agent={CHROME_UA}",
            "--blink-settings=primaryPointerType=4,availablePointerTypes=4,"
            "primaryHoverType=2,availableHoverTypes=2",
            f"--host-resolver-rules=MAP {HOST} 127.0.0.1:{port}",
            f"--ignore-certificate-errors-spki-list={self.server.spki}"), full=True)
        self.addCleanup(browser.close)
        page = browser.page(init_script=harness.RECORDER)
        self.addCleanup(page.close)
        page.send("Emulation.setUserAgentOverride", {
            "userAgent": CHROME_UA, "platform": "Linux x86_64", "acceptLanguage": "en-US",
            "userAgentMetadata": CHROME_UA_METADATA})
        page.goto(f"https://{HOST}/")
        page.wait_for(harness.FINISHED)
        found = {}
        deadline = time.monotonic() + 10
        while len(found) < 2 and time.monotonic() < deadline:
            for r in json.loads(page.evaluate("JSON.stringify(window.__cgTest.responses)")):
                if r["method"] == "POST" and r["url"].endswith("/me"):
                    found.setdefault("me", r["body"])
                elif r["url"].endswith("/api/fp/observation"):
                    found.setdefault("v21", r["body"]["risk"])
            time.sleep(0.2)
        return found["me"], found["v21"]

    def test_chromes_own_hello_is_no_finding_in_either_scorer(self):
        me, v21 = self.verdicts(self.server.port)
        self.assertTrue(me["server"]["ja4_exact"], me["server"])
        self.assertIn("_8daaf6152771_", me["server"]["ja4"])
        self.assertFalse(TLS_CODES & set(codes(me)), codes(me))
        self.assertFalse(TLS_CODES & set(codes(v21)), codes(v21))

    def test_a_rendered_page_behind_tls_inspection_is_the_proxy_in_v21(self):
        proxy = Inspector(self.server.port, os.path.join(self.server.dir, "ssl"))
        self.addCleanup(proxy.close)
        me, v21 = self.verdicts(proxy.port)
        # The proxy's own hello, the same stack finding in both scorers.
        stack = next(s["message"] for s in me["signals"] if s["code"] == "protocol.tls_fingerprint")
        self.assertTrue(stack.startswith("TLS ClientHello is not Chromium's"), stack)
        self.assertNotIn("protocol.tls_fingerprint", codes(v21))
        proxied = next(s for s in v21["signals"] if s["code"] == "network.interception")
        self.assertIn(f"({stack})", proxied["message"])
        self.assertIn("TLS interception", v21["anonymity_flags"])
        self.assertEqual(v21["final_action"], "allow", v21["reasons"])

if __name__ == "__main__":
    unittest.main()
