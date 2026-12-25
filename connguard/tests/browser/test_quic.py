"""HTTP/3 visitors judged by their own QUIC ClientHello (src/quic_hello.rs) and
HTTP/3 request preface (src/h3_tap.rs).

The real server runs on a loopback port with a throwaway certificate. Chrome
155, the headless shell and the full build, is forced onto QUIC for the site
and must pass the transport-parameter, ALPS and preface checks; curl --http3
(ngtcp2 or OpenSSL's QUIC stack, nghttp3) under the same Chrome UA must not. The
packet capture only listens on ports 80, 443 and 8443, so on this port only the
in-process taps can fill `ja4` and `h3`. Needs a release build: cargo build
--release. Run: python3 -m unittest discover -s tests/browser
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

import cdp
import chrome
import harness

CRATE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BINARY = os.path.join(CRATE, "target", "release", "axum-static-https")
FULL_CHROME = chrome.FULL_BINARY
HOST = "bot.pwn-all.com"
# A regular desktop UA: the headless shell's own says HeadlessChrome, which is
# not expected to speak HTTP/3 and so is not judged.
CHROME_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
             f"Chrome/{chrome.MAJOR}.0.0.0 Safari/537.36")


def curl_has_http3():
    try:
        out = subprocess.run(["curl", "--version"], capture_output=True, text=True).stdout
    except OSError:
        return False
    return "HTTP3" in out


def free_port():
    """A port free on loopback for both TCP and UDP."""
    while True:
        with socket.socket() as tcp:
            tcp.bind(("127.0.0.1", 0))
            port = tcp.getsockname()[1]
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    udp.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port


def free_ports(count):
    """`count` distinct ports, each free on loopback for TCP and UDP."""
    ports = []
    while len(ports) < count:
        port = free_port()
        if port not in ports:
            ports.append(port)
    return ports


def tcp_listening(port, pid):
    """Whether process `pid` listens on 127.0.0.1:port, read from the
    kernel's tables rather than by connecting (the server's taps would see
    that). Only its own socket counts: a process that took the port first
    listens there too, until the server's bind fails."""
    with open("/proc/net/tcp") as f:
        rows = [line.split() for line in f.readlines()[1:]]
    sockets = {f"socket:[{r[9]}]" for r in rows if r[1] == f"0100007F:{port:04X}" and r[3] == "0A"}
    fds = f"/proc/{pid}/fd"
    try:
        names = os.listdir(fds) if sockets else []
    except OSError:
        return False
    for name in names:
        try:
            if os.readlink(os.path.join(fds, name)) in sockets:
                return True
        except OSError:
            pass
    return False


def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def make_certificate(ssl_dir):
    """A CA and a leaf for HOST, where the server reads them; returns the
    base64 SHA-256 of the leaf's public key for Chrome's SPKI allow-list."""
    os.makedirs(ssl_dir)
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    openssl("req", "-x509", *ec, "-keyout", "ca.key", "-out", "ca.crt", "-days", "2",
            "-subj", "/CN=connguard test CA", cwd=ssl_dir)
    openssl("req", *ec, "-keyout", "privkey.pem", "-out", "leaf.csr", "-subj", f"/CN={HOST}",
            cwd=ssl_dir)
    with open(os.path.join(ssl_dir, "leaf.ext"), "w") as f:
        f.write(f"subjectAltName=DNS:{HOST}\nextendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", "leaf.crt", "-days", "2", "-extfile", "leaf.ext",
            cwd=ssl_dir)
    with open(os.path.join(ssl_dir, "fullchain.pem"), "w") as chain:
        for name in ("leaf.crt", "ca.crt"):
            with open(os.path.join(ssl_dir, name)) as f:
                chain.write(f.read())
    pubkey = subprocess.run(["openssl", "x509", "-in", "leaf.crt", "-pubkey", "-noout"],
                            cwd=ssl_dir, check=True, capture_output=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "der"], input=pubkey,
                         check=True, capture_output=True).stdout
    digest = subprocess.run(["openssl", "dgst", "-sha256", "-binary"], input=der,
                            check=True, capture_output=True).stdout
    return subprocess.run(["base64"], input=digest, check=True,
                          capture_output=True).stdout.decode().strip()


class Server:
    """The service on 127.0.0.1:port (TCP and UDP), in a scratch directory."""

    # Another process can take a port between free_ports() and the server's bind
    # (a busy machine runs other servers and browsers), which leaves the HTTP/3
    # listener down: start again on fresh ports.
    ATTEMPTS = 3
    START_TIMEOUT = 30

    def __init__(self, extra_env=None):
        self.dir = tempfile.mkdtemp(prefix="connguard-quic-")
        self.proc = self.log = None
        try:
            self.spki = make_certificate(os.path.join(self.dir, "ssl"))
            os.symlink(os.path.join(CRATE, "static-web"), os.path.join(self.dir, "static-web"))
            for attempt in range(self.ATTEMPTS):
                if attempt:
                    print("test_quic.Server: a port was taken, starting again", file=sys.stderr)
                failure = self._start(extra_env)
                if failure is None:
                    return
                if "Address already in use" not in failure:
                    break
        except BaseException:
            self.close()
            raise
        self.close()
        raise RuntimeError("server did not start: " + failure)

    def _start(self, extra_env):
        """Start on fresh ports. None once both listeners are up, else why
        not, with the log (read here: close() deletes it)."""
        self.port, http, turn, beacon = free_ports(4)
        env = dict(os.environ)
        env.update({
            "IFACE": "lo",
            "HTTPS_BIND_ADDR": f"127.0.0.1:{self.port}",
            "HTTP_BIND_ADDR": f"127.0.0.1:{http}",
            "TURN_BIND_ADDR": f"127.0.0.1:{turn}",
            "BEACON_PORT": str(beacon),
            **(extra_env or {}),
        })
        for name in ("RDNS_LOOKUPS", "DNS_BIND_ADDR", "REQUEST_LOG_PATH"):
            env.pop(name, None)
        self.log = open(os.path.join(self.dir, "server.log"), "w")
        self.proc = subprocess.Popen([BINARY], cwd=self.dir, env=env, stdout=self.log,
                                     stderr=subprocess.STDOUT)
        deadline = time.monotonic() + self.START_TIMEOUT
        while True:
            exited = self.proc.poll() is not None
            out = self.output()
            if exited:
                why = f"exited with {self.proc.returncode}"
                break
            if "Address already in use" in out:
                why = "a port was taken"
                break
            # The HTTP/3 line can come before the TCP listener has bound,
            # which happens after that task is spawned.
            if "HTTP/3 (QUIC) listening" in out and tcp_listening(self.port, self.proc.pid):
                return None
            if time.monotonic() > deadline:
                why = f"not listening after {self.START_TIMEOUT} s"
                break
            time.sleep(0.1)
        self._stop()
        return f"{why}\n{self.output()}"

    def output(self):
        with open(os.path.join(self.dir, "server.log")) as f:
            return f.read()

    def _stop(self):
        if self.proc is not None:
            self.proc.kill()
            self.proc.wait()
            self.proc = None
        if self.log is not None:
            self.log.close()
            self.log = None

    def close(self):
        self._stop()
        shutil.rmtree(self.dir, ignore_errors=True)


def codes(verdict):
    return [s["code"] for s in verdict["signals"]]


def grease(setting_id):
    """A reserved HTTP/3 setting id, 0x1f * N + 0x21."""
    return setting_id >= 0x21 and (setting_id - 0x21) % 0x1F == 0


@unittest.skipUnless(os.path.exists(BINARY), "cargo build --release first")
class QuicTransportParameters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = Server()

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def chrome_verdict(self, binary, env, extra=()):
        flags = [
            f"--user-agent={CHROME_UA}",
            f"--origin-to-force-quic-on={HOST}:443",
            f"--host-resolver-rules=MAP {HOST} 127.0.0.1:{self.server.port}",
            f"--ignore-certificate-errors-spki-list={self.server.spki}",
            *extra,
        ]
        browser = cdp.Browser(binary, flags=flags, env=env)
        self.addCleanup(browser.close)
        page = browser.page()
        self.addCleanup(page.close)
        page.goto(f"https://{HOST}/")
        page.wait_for(f"location.host === '{HOST}' && document.readyState !== 'loading'")
        # A POST, the only /me that reads the HTTP/3 preface.
        return page.evaluate(
            "fetch('/me', {method: 'POST', headers: {'content-type': 'application/json'},"
            " body: '{}'}).then((r) => r.json())")

    def assert_passes(self, verdict):
        server = verdict["server"]
        self.assertEqual(server["protocol"], "h3", server)
        self.assertTrue(verdict["expected_h3"])
        self.assertTrue(server["ja4"].startswith("q13d031"), server["ja4"])
        self.assertEqual(server["quic_tp"], "g1v1r1")
        # quiche asks for ALPS on every HTTP/3 connection.
        self.assertNotEqual(server["tls_marks"] & 0b11, 0, server["tls_marks"])
        self.assertIsNone(server["quic_stack"])
        self.assertNotIn("protocol.quic_fingerprint", codes(verdict))
        # Chrome's preface. A pseudo order read at all pins the server's
        # promise of no QPACK dynamic table (Required Insert Count 0).
        self.assertEqual(server["h3"]["pseudo"], "m,a,s,p", server["h3"])
        self.assertTrue(any(grease(k) for k, _ in server["h3"]["settings"]), server["h3"])
        self.assertNotIn("protocol.h3_fingerprint", codes(verdict))

    def test_chrome_headless_shell_sends_quiche_transport_parameters(self):
        binary, env = chrome.chrome()
        if binary is None:
            self.skipTest(env)
        self.assert_passes(self.chrome_verdict(binary, env))

    def test_full_chrome_sends_quiche_transport_parameters(self):
        if not os.path.exists(FULL_CHROME):
            self.skipTest("no full Chrome: run tests/browser/chrome.py --fetch")
        # Its extra shared libraries are the headless shell's.
        env = dict(os.environ, LD_LIBRARY_PATH=":".join(chrome._lib_dirs()))
        self.assert_passes(self.chrome_verdict(FULL_CHROME, env))

    def test_chrome_s_alps_switch_only_picks_the_codepoint(self):
        # Chromium's one Finch knob for QUIC ALPS (the feature, or the QUIC
        # trial's use_new_alps_codepoint) moves it back to 0x4469; nothing
        # turns it off (stack_fp::quic_alps_mismatch).
        binary, env = chrome.chrome()
        if binary is None:
            self.skipTest(env)
        verdict = self.chrome_verdict(
            binary, env, ["--disable-features=UseNewAlpsCodepointQUIC"])
        self.assertEqual(verdict["server"]["tls_marks"] & 0b11, 0b01, verdict["server"])
        self.assert_passes(verdict)

    @unittest.skipUnless(curl_has_http3(), "curl without HTTP/3")
    def test_curl_http3_under_a_chrome_ua_is_another_quic_stack(self):
        out = subprocess.run(
            ["curl", "-s", "--max-time", "10", "--http3-only", "-k", "-A", CHROME_UA,
             "--connect-to", f"{HOST}:443:127.0.0.1:{self.server.port}", f"https://{HOST}/me"],
            capture_output=True, text=True, check=True).stdout
        verdict = json.loads(out)
        self.assertEqual(verdict["server"]["protocol"], "h3")
        # v1 with ngtcp2 (curl 8.24), v0 with OpenSSL's own QUIC.
        self.assertRegex(verdict["server"]["quic_tp"], r"^g0v[01]r0$")
        self.assertIn("protocol.quic_fingerprint", codes(verdict))
        self.assertIn("without ALPS", verdict["server"]["quic_stack"][1])
        self.assertIsNone(verdict["server"]["h3"], "GET /me does not read the preface")
        self.assertIsNone(verdict["server"]["quic_rtt_ms"], "nor the QUIC RTT")

    @unittest.skipUnless(curl_has_http3(), "curl without HTTP/3")
    def test_curl_http3_post_under_a_chrome_ua_is_another_http3_stack(self):
        out = subprocess.run(
            ["curl", "-s", "--max-time", "10", "--http3-only", "-k", "-A", CHROME_UA,
             "-X", "POST", "-H", "content-type: application/json", "-d", "{}",
             "--connect-to", f"{HOST}:443:127.0.0.1:{self.server.port}", f"https://{HOST}/me"],
            capture_output=True, text=True, check=True).stdout
        verdict = json.loads(out)
        self.assertEqual(verdict["server"]["protocol"], "h3")
        # A one-shot POST comes after the handshake's few ACK frames, short
        # of the 16 the QUIC RTT is read at.
        self.assertIsNone(verdict["server"]["quic_rtt_ms"])
        # nghttp3 sends :scheme before :authority.
        self.assertEqual(verdict["server"]["h3"]["pseudo"], "m,s,a,p", verdict["server"]["h3"])
        # One stack finding with the transport parameters in it, named by the
        # preface as an HTTP/2 preface names a joined TLS part.
        self.assertIn("protocol.h3_fingerprint", codes(verdict))
        self.assertNotIn("protocol.quic_fingerprint", codes(verdict))
        stack = [s for s in verdict["signals"] if s["code"] == "protocol.h3_fingerprint"]
        self.assertTrue(stack[0]["message"].startswith("QUIC transport parameters"), stack)


@unittest.skipUnless(os.path.exists(BINARY), "cargo build --release first")
class WebSocketHelloStandsIn(unittest.TestCase):
    """An HTTP/3 /me has only a QUIC ClientHello. The homepage's three /ws
    connections are TCP and go through the TLS listener's tap: their hello is
    judged in its place, and a real Chrome's, which
    offers only http/1.1 and no ALPS there, must pass."""

    @classmethod
    def setUpClass(cls):
        cls.server = Server()

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def probe_verdict(self, full):
        browser = harness.launch((
            f"--origin-to-force-quic-on={HOST}:443",
            f"--host-resolver-rules=MAP {HOST} 127.0.0.1:{self.server.port}",
            f"--ignore-certificate-errors-spki-list={self.server.spki}",
        ), full=full)
        self.addCleanup(browser.close)
        state = harness.run_homepage(browser, f"https://{HOST}/", user_agent=CHROME_UA,
                                     platform="Linux x86_64")
        self.addCleanup(state["page"].close)
        me = [r["body"] for r in state["rec"]["responses"]
              if r["method"] == "POST" and r["url"].endswith("/me")]
        self.assertEqual(len(me), 1, [r["url"] for r in state["rec"]["responses"]])
        return me[0]

    def assert_judged_and_passes(self, verdict):
        server = verdict["server"]
        self.assertEqual(server["protocol"], "h3", server)
        self.assertTrue(server["ja4"].startswith("q13d031"), server["ja4"])
        self.assertTrue(server["ws_rtt_valid"], server)
        hello = server["sibling_hello"]
        self.assertIsNotNone(hello, server)
        self.assertRegex(hello["ja4"], r"^t13d151[5-8]h1_8daaf6152771_")
        self.assertTrue(hello["grease"])
        self.assertEqual(hello["marks"] & 0b11, 0, "ALPS on a /ws hello")
        self.assertEqual(hello["legacy"], 0)
        self.assertIn("tls", verdict["evidence_families"])
        found = codes(verdict)
        self.assertNotIn("protocol.tls_fingerprint", found)
        self.assertNotIn("network.interception", found)

    def test_headless_shell_websocket_hello_passes(self):
        self.assert_judged_and_passes(self.probe_verdict(full=False))

    def test_full_chrome_websocket_hello_passes(self):
        self.assert_judged_and_passes(self.probe_verdict(full=True))

    def test_the_verdict_carries_its_quic_connections_rtt(self):
        # quinn's own estimate of this connection, read once Chrome has sent
        # 16 ACK frames (a cold page load sends about 70 before POST /me)
        # and its minimum was set after the handshake.
        server = self.probe_verdict(full=False)["server"]
        rtt = server["quic_rtt_ms"]
        self.assertIsInstance(rtt, list, server)
        self.assertEqual(len(rtt), 2, rtt)
        low, smoothed = rtt
        self.assertTrue(0 < low <= smoothed, rtt)
        self.assertLess(low, 20, "loopback")


if __name__ == "__main__":
    unittest.main()
