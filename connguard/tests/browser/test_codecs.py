"""MediaSource codec bits as the probe reports them, in the page and in its
dedicated worker. Every Google Chrome build has H.264 and AAC; the server
scores a "Google Chrome" brand on an engine that has neither in both contexts
(bot_score::chromium_posing_as_chrome). A page-side wrapper must leave the
worker alone. The headless shell and Chrome for Testing 155 (full, via
CONNGUARD_TEST_CHROME) report 110101; with CONNGUARD_TEST_CHROMIUM set to a
Chromium built without proprietary codecs, both contexts report 010001.
Run: python3 -m unittest discover -s tests/browser
"""

import json
import os
import time
import unittest

import cdp
from harness import FINISHED, launch
from stub_site import StubSite, me_verdict, observation, reply

GOOGLE_CHROME = "110101"
CODECLESS = "010001"

# Three ways a page-side isTypeSupported wrapper hides H.264 and AAC (an
# extension such as enhanced-h264ify with H.264 blocked, or an init script):
# a Proxy and a bound function both read as native code. The worker is untouched.
BLOCK = "if (/avc1|mp4a/.test(type)) return false; return real.call(MediaSource, type);"
WRAPPERS = {
    "proxy": "MediaSource.isTypeSupported = new Proxy(real, {apply(t, ctx, args) {"
             " const type = args[0]; " + BLOCK + " }});",
    "bind": "MediaSource.isTypeSupported = (function (type) { " + BLOCK + " }).bind(MediaSource);",
    "function": "MediaSource.isTypeSupported = function (type) { " + BLOCK + " };",
}


def wrapper(kind):
    return "(() => { const real = MediaSource.isTypeSupported; " + WRAPPERS[kind] + " })();"


def probe_posts(browser, test, init_script=None):
    """(contexts of the first POST /me, the first POST /api/fp/observation body)."""
    site = StubSite({
        "me_post": reply(me_verdict(1, "clean", [])),
        "observation": reply(observation(1, "allow", [])),
    })
    site.__enter__()
    test.addCleanup(site.__exit__, None, None, None)
    page = browser.page(init_script=init_script)
    test.addCleanup(page.close)
    page.goto(site.url)
    page.wait_for(FINISHED)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        posts = [(r[1], json.loads(r[2])) for r in site.requests if r[0] == "POST"]
        me = next((body for path, body in posts if path == "/me"), None)
        obs = next((body for path, body in posts if path == "/api/fp/observation"), None)
        if me and obs:
            return me["contexts"], obs
        time.sleep(0.2)
    test.fail("the probe did not post /me and the observation")


class MediaCodecs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.browser = launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()

    def test_google_chrome_has_h264_and_aac_in_page_and_worker(self):
        contexts, obs = probe_posts(self.browser, self)
        self.assertEqual(contexts["main"]["codecs"], GOOGLE_CHROME)
        self.assertEqual(contexts["worker"]["codecs"], GOOGLE_CHROME)
        self.assertEqual(obs["media_codecs"], contexts["main"]["codecs"])
        self.assertEqual(obs["media_codecs_worker"], contexts["worker"]["codecs"])

    def test_a_page_wrapper_does_not_reach_the_worker(self):
        for kind in WRAPPERS:
            with self.subTest(kind):
                contexts, obs = probe_posts(self.browser, self, wrapper(kind))
                self.assertEqual(contexts["main"]["codecs"], CODECLESS)
                self.assertEqual(contexts["worker"]["codecs"], GOOGLE_CHROME)
                self.assertEqual((obs["media_codecs"], obs["media_codecs_worker"]),
                                 (CODECLESS, GOOGLE_CHROME))


@unittest.skipUnless(os.environ.get("CONNGUARD_TEST_CHROMIUM"),
                     "set CONNGUARD_TEST_CHROMIUM to a Chromium built without proprietary codecs")
class CodeclessChromium(unittest.TestCase):
    def test_no_h264_or_aac_in_page_or_worker(self):
        browser = cdp.Browser(os.environ["CONNGUARD_TEST_CHROMIUM"], env=dict(os.environ))
        self.addCleanup(browser.close)
        contexts, obs = probe_posts(browser, self)
        self.assertEqual(contexts["main"]["codecs"], CODECLESS)
        self.assertEqual(contexts["worker"]["codecs"], CODECLESS)
        self.assertEqual((obs["media_codecs"], obs["media_codecs_worker"]), (CODECLESS, CODECLESS))


if __name__ == "__main__":
    unittest.main()
