"""The WebSocket ping after each /ws challenge (src/ws_rtt.rs).

The real server on a loopback port, as in test_quic.py. Chrome 155, the
headless shell and the full build, loads the homepage; the probe's three /ws
connections get a ping after each challenge's reply, which Chrome answers in
its network service without running page script. Over loopback the ping round
trip stays near zero even when the page sends its challenge replies 30 ms
late, and the app RTT the rules compare (`ws_net_rtt_ms`) is capped at it
+ 10 ms. A connection the browser opens after the other two still gets its
rounds. Needs a release build: cargo build --release.
Run: python3 -m unittest discover -s tests/browser
"""

import json
import os
import unittest
from urllib.parse import urlsplit

import cdp
import chrome
from harness import FINISHED, RECORDER
from test_quic import BINARY, CHROME_UA, FULL_CHROME, HOST, Server

# Sends the page's challenge replies 30 ms late, as a busy renderer would.
SLOW_REPLIES = r"""
(() => {
  const send = WebSocket.prototype.send;
  WebSocket.prototype.send = function (data) {
    if (typeof data === "string" && data.includes('"response"')) {
      setTimeout(() => send.call(this, data), 30);
    } else {
      send.call(this, data);
    }
  };
})();
"""


# A slow path, ten times faster: each /ws connection starts 1 s after the one
# before (browsers hold the others until one is open, RFC 6455 4.1), each
# challenge reply leaves 100 ms late, and the probe's 24 s per-connection
# limit runs as 2.4 s. The third connection opens 2 s after it was made and
# needs about 0.6 s more for its six rounds.
QUEUED_OPENS = r"""
(() => {
  const realSetTimeout = window.setTimeout;
  window.setTimeout = function (fn, ms, ...args) {
    return realSetTimeout.call(window, fn, ms === 24000 ? 2400 : ms, ...args);
  };
  const Real = window.WebSocket;
  let made = 0;
  window.WebSocket = function (url) {
    const self = this;
    let ws = null, closed = false;
    this.readyState = 0;
    realSetTimeout(() => {
      if (closed) return;
      ws = new Real(url);
      ws.onopen = (e) => { self.readyState = 1; if (self.onopen) self.onopen(e); };
      ws.onmessage = (e) => { if (self.onmessage) self.onmessage(e); };
      ws.onerror = (e) => { if (self.onerror) self.onerror(e); };
      ws.onclose = (e) => { self.readyState = 3; if (self.onclose) self.onclose(e); };
    }, 1000 * made++);
    this.send = (data) => {
      const late = typeof data === "string" && data.includes('"response"') ? 100 : 0;
      realSetTimeout(() => ws.send(data), late);
    };
    this.close = () => { closed = true; self.readyState = 3; if (ws) ws.close(); };
  };
})();
"""


@unittest.skipUnless(os.path.exists(BINARY), "cargo build --release first")
class WebSocketPing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = Server()

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def me_server(self, browser, init_script):
        """The `server` part of the probe's own POST /me answer."""
        page = browser.page(init_script=init_script)
        self.addCleanup(page.close)
        page.goto(f"https://{HOST}/")
        page.wait_for(FINISHED)
        responses = json.loads(page.evaluate("JSON.stringify(window.__cgTest.responses)"))
        me = [r["body"] for r in responses if r["method"] == "POST" and urlsplit(r["url"]).path == "/me"]
        self.assertEqual(len(me), 1, [r["url"] for r in responses])
        server = me[0]["server"]
        self.assertTrue(server["ws_rtt_valid"], server)
        return server

    def assert_pings_are_answered_without_page_script(self, binary, env):
        flags = [
            f"--user-agent={CHROME_UA}",
            "--disable-quic",
            f"--host-resolver-rules=MAP {HOST} 127.0.0.1:{self.server.port}",
            f"--ignore-certificate-errors-spki-list={self.server.spki}",
        ]
        browser = cdp.Browser(binary, flags=flags, env=env)
        self.addCleanup(browser.close)

        server = self.me_server(browser, RECORDER)
        self.assertLess(server["ws_stack_rtt_ms"], 10, server)
        # A busy machine slows the renderer by a few ms, not by the 30 ms held
        # below.
        self.assertLess(server["ws_rtt_ms"] - server["ws_stack_rtt_ms"], 20, server)
        self.assertLessEqual(server["ws_net_rtt_ms"], server["ws_stack_rtt_ms"] + 10 + 1e-6, server)
        # No sniffer on this port: no handshake RTTs to pair the pings with.
        self.assertIn(server["ws_ping"], ("near", "nobase"), server)

        slow = self.me_server(browser, RECORDER + SLOW_REPLIES)
        self.assertGreaterEqual(slow["ws_rtt_ms"], 25, slow)
        self.assertLess(slow["ws_stack_rtt_ms"], 10, slow)
        self.assertLessEqual(slow["ws_net_rtt_ms"], slow["ws_stack_rtt_ms"] + 10 + 1e-6, slow)

    def test_chrome_headless_shell_answers_pings_in_its_network_stack(self):
        binary, env = chrome.chrome()
        if binary is None:
            self.skipTest(env)
        self.assert_pings_are_answered_without_page_script(binary, env)

    def test_a_connection_queued_behind_the_others_still_runs_its_rounds(self):
        binary, env = chrome.chrome()
        if binary is None:
            self.skipTest(env)
        flags = [
            f"--user-agent={CHROME_UA}",
            "--disable-quic",
            f"--host-resolver-rules=MAP {HOST} 127.0.0.1:{self.server.port}",
            f"--ignore-certificate-errors-spki-list={self.server.spki}",
        ]
        browser = cdp.Browser(binary, flags=flags, env=env)
        self.addCleanup(browser.close)
        # A limit counted from the connection's creation ends the third one
        # before its last round, and /me has no batch of three.
        server = self.me_server(browser, RECORDER + QUEUED_OPENS)
        self.assertEqual(server["ws_rtt_connections"], 3, server)
        self.assertGreaterEqual(server["ws_rtt_ms"], 95, server)

    def test_full_chrome_answers_pings_in_its_network_stack(self):
        if not os.path.exists(FULL_CHROME):
            self.skipTest("no full Chrome: run tests/browser/chrome.py --fetch")
        # Its extra shared libraries are the headless shell's.
        env = dict(os.environ, LD_LIBRARY_PATH=":".join(chrome._lib_dirs()))
        self.assert_pings_are_answered_without_page_script(FULL_CHROME, env)


if __name__ == "__main__":
    unittest.main()
