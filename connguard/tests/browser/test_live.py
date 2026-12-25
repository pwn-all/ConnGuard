"""End-to-end against a running ConnGuard: real Chrome, real server, both real
scorers. Opt-in, since every test is a page load on that server:

    CONNGUARD_LIVE_URL=https://connguard.example/ \
    CONNGUARD_LIVE_RESOLVE=203.0.113.13 \
    python3 -m unittest discover -s tests/browser -p test_live.py

CONNGUARD_LIVE_RESOLVE optionally pins the host to an address. Verdict numbers
depend on where the browser runs (a datacenter headless Chrome scores high), so
the tests assert invariants between what the page shows and the answers the
probe actually received, which the recorder captures inside the browser.
"""

import os
import unittest
from urllib.parse import urlsplit

from chrome import MAJOR
from harness import HomepageAssertions, launch, run_homepage

LIVE_URL = os.environ.get("CONNGUARD_LIVE_URL")
# A current desktop Chrome on the OS the headless shell really runs on, so the
# server expects HTTP/3 and the UA does not itself contradict navigator.platform.
CHROME_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
             f"Chrome/{MAJOR}.0.0.0 Safari/537.36")
# Independent copy of the page's action scale (botguard-probe.js ACTION_RANK).
RANK = {"clean": 0, "allow": 0, "observe": 1, "allow_log": 1, "challenge": 2, "block": 3, "review_block": 3}
LABEL = ["ALLOW", "OBSERVE", "CHALLENGE", "BLOCK"]


def codes(signals):
    return {s["code"] for s in signals}


@unittest.skipUnless(LIVE_URL, "set CONNGUARD_LIVE_URL to run against a live server")
class LiveHomepage(HomepageAssertions, unittest.TestCase):
    def load(self, *flags):
        host = urlsplit(LIVE_URL).hostname
        if os.environ.get("CONNGUARD_LIVE_RESOLVE"):
            flags += (f"--host-resolver-rules=MAP {host} {os.environ['CONNGUARD_LIVE_RESOLVE']}",)
        browser = launch(flags)
        self.addCleanup(browser.close)
        state = run_homepage(browser, LIVE_URL, user_agent=CHROME_UA, platform="Linux x86_64")
        self.addCleanup(state["page"].close)
        responses = state["rec"]["responses"]
        me = [r["body"] for r in responses if r["method"] == "POST" and urlsplit(r["url"]).path == "/me"]
        obs = [r["body"] for r in responses if urlsplit(r["url"]).path == "/api/fp/observation"]
        self.assertEqual((len(me), len(obs)), (1, 1), [r["url"] for r in responses])
        # One page load's own series (its tiles and this POST) stays below the
        # cadence rule's 10 samples.
        self.assertLess(me[0]["server"]["behavior_samples"], 10)
        self.assertNotIn("behavior.request_timing", codes(me[0]["signals"]))
        return state, me[0], obs[0]["risk"]

    def assert_fused(self, state, me, risk):
        """The page shows the more severe answer, every finding of both, once.
        v21 sees neither decoys nor request timing, so it lifts the page to
        challenge at most."""
        self.assertTrue(me["expected_h3"], "server did not take the UA for a browser")
        self.assert_painted_once(state)
        worst = max(RANK[me["action"]], min(RANK[risk["final_action"]], RANK["challenge"]))
        self.assertEqual(self.verdict(state)[0], LABEL[worst])
        rows = {r["text"] for r in state["rows"]}
        by_code = {}
        for s in me["signals"] + risk["signals"]:
            by_code.setdefault(s["code"], set()).add(s["message"])
        for code, messages in by_code.items():
            if code == "none" or code.startswith("coverage."):
                self.assertFalse(messages & rows, f"{code} shown as a finding")
            elif code == "unclassified":
                self.assertTrue(messages <= rows, f"missing {messages - rows}")
            else:
                self.assertTrue(messages & rows, f"no finding shown for {code}")

    def test_chrome_kept_off_quic_is_flagged_and_shows_http2(self):
        state, me, risk = self.load("--disable-quic")
        self.assert_fused(state, me, risk)
        self.assertEqual(me["protocol"], "h2")
        self.assertIn("protocol.http3", codes(me["signals"]))
        self.assertIn("protocol.http3", codes(risk["signals"]))
        self.assertEqual(self.segment(state, "HTTP/"), ("HTTP/2 · no HTTP/3", "warn"))

    def test_chrome_on_quic_is_not_flagged_and_shows_http3(self):
        host = urlsplit(LIVE_URL).hostname
        state, me, risk = self.load(f"--origin-to-force-quic-on={host}:443")
        self.assert_fused(state, me, risk)
        self.assertEqual(me["protocol"], "h3")
        self.assertNotIn("protocol.http3", codes(me["signals"]) | codes(risk["signals"]))
        self.assertEqual(self.segment(state, "HTTP/"), ("HTTP/3", "ok"))


if __name__ == "__main__":
    unittest.main()
