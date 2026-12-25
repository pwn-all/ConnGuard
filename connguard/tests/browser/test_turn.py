"""The server's WebRTC endpoint (src/turn.rs) against Chrome's real TURN client.

The endpoint runs alone (`axum-static-https --turn-selftest`), the homepage is
the real page from the stub site carrying the endpoint's single-use
credentials, and the probe's RTCPeerConnection does the rest. Needs a release
build: cargo build --release. Run: python3 -m unittest discover -s tests/browser
"""

import os
import queue
import socket
import struct
import subprocess
import threading
import time
import unittest

from harness import FINISHED, RECORDER, launch
from stub_site import StubSite, me_verdict, observation, reply

CRATE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BINARY = os.path.join(CRATE, "target", "release", "axum-static-https")


# Installed before the probe runs: an RTCPeerConnection that rejects any ICE
# server named by an IPv6 literal, as a browser without IPv6 TURN support might.
REJECT_IPV6_LITERAL = r"""
(() => {
  const Real = window.RTCPeerConnection;
  window.RTCPeerConnection = function (config) {
    const urls = ((config && config.iceServers) || []).flatMap((s) => [].concat(s.urls));
    if (urls.some((u) => u.includes("["))) throw new DOMException("no IPv6 literal", "SyntaxError");
    return new Real(config);
  };
  window.RTCPeerConnection.prototype = Real.prototype;
})();
"""


def has_ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


class Endpoint:
    """The endpoint in selftest mode; reads the lines it prints."""

    def __init__(self, bind="127.0.0.1:0"):
        self.proc = subprocess.Popen([BINARY, "--turn-selftest", bind],
                                     stdout=subprocess.PIPE, text=True)
        self.lines = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        self.port = int(self.line("listening").split(":")[-1])
        _, self.user, self.password = self.line("credentials").split(" ")

    def _read(self):
        for text in self.proc.stdout:
            self.lines.put(text.strip())

    def line(self, prefix, timeout=5.0):
        deadline = time.monotonic() + timeout
        while (left := deadline - time.monotonic()) > 0:
            try:
                text = self.lines.get(timeout=left)
            except queue.Empty:
                return None
            if text.startswith(prefix):
                return text
        return None

    def close(self):
        self.proc.kill()
        self.proc.wait()


@unittest.skipUnless(os.path.exists(BINARY), "cargo build --release first")
class TurnEndpoint(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.browser = launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()

    def setUp(self):
        self.endpoint = Endpoint()
        self.addCleanup(self.endpoint.close)

    def load(self, password, extra="", init=""):
        load_page(self, self.browser, self.endpoint, password, extra, init)

    def test_chrome_authenticates_with_the_page_credential_and_is_recorded(self):
        self.load(self.endpoint.password)
        egress = self.endpoint.line("egress", timeout=3)
        self.assertEqual(egress, "egress 0123456789abcdef0123456789abcdef 127.0.0.1")

    def test_a_wrong_password_is_never_recorded(self):
        self.load("not-the-page-password")
        self.assertIsNone(self.endpoint.line("egress", timeout=3))

    @unittest.skipUnless(has_ipv6_loopback(), "no IPv6 loopback")
    def test_chrome_asks_over_ipv4_and_at_the_ipv6_address(self):
        # One dual-stack socket, as the service binds ([::]:3478): the page's
        # host name reaches it over IPv4 and data-turn-v6 over IPv6.
        self.endpoint.close()
        self.endpoint = Endpoint("[::]:0")
        self.addCleanup(self.endpoint.close)
        self.load(self.endpoint.password, ' data-turn-v6="::1"')
        lines = [self.endpoint.line("egress", timeout=3) for _ in range(2)]
        self.assertNotIn(None, lines)
        self.assertEqual({line.split(" ")[2] for line in lines}, {"::ffff:127.0.0.1", "::1"})

    def test_a_browser_rejecting_the_ipv6_literal_still_asks_over_ipv4(self):
        self.load(self.endpoint.password, ' data-turn-v6="::1"', REJECT_IPV6_LITERAL)
        egress = self.endpoint.line("egress", timeout=3)
        self.assertEqual(egress, "egress 0123456789abcdef0123456789abcdef 127.0.0.1")

    def test_plain_stun_binding_gets_no_answer(self):
        # What any STUN client sends: a Binding request without credentials.
        request = struct.pack("!HHI12s", 0x0001, 0, 0x2112A442, os.urandom(12))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1.0)
            s.sendto(request, ("127.0.0.1", self.endpoint.port))
            with self.assertRaises(socket.timeout):
                s.recvfrom(1500)


@unittest.skipUnless(os.path.exists(BINARY), "cargo build --release first")
class TurnEndpointProxiedOnly(unittest.TestCase):
    """A browser told to send WebRTC through a proxy only never reaches the
    endpoint directly, over either IP version: nothing to record, nothing scored."""

    @classmethod
    def setUpClass(cls):
        cls.browser = launch(flags=["--force-webrtc-ip-handling-policy=disable_non_proxied_udp"])

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()

    def test_no_allocate_arrives(self):
        endpoint = Endpoint()
        self.addCleanup(endpoint.close)
        load_page(self, self.browser, endpoint, endpoint.password, ' data-turn-v6="::1"')
        self.assertIsNone(endpoint.line("egress", timeout=3))


def load_page(test, browser, endpoint, password, extra="", init=""):
    """The homepage with the endpoint's attributes (plus `extra`), until the
    probe finished."""
    e = endpoint
    turn = f' data-turn-port="{e.port}" data-turn-user="{e.user}" data-turn-pass="{password}"{extra}'
    with StubSite({"turn": turn, "me_post": reply(me_verdict(1, "clean", [])),
                   "observation": reply(observation(1, "allow", []))}) as site:
        page = browser.page(init_script=init + RECORDER)
        test.addCleanup(page.close)
        page.goto(site.url)
        page.wait_for(FINISHED)


if __name__ == "__main__":
    unittest.main()
