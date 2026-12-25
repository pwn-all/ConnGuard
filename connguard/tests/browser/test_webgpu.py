"""The WebGPU adapter as the probe reports it (bot_score::WebGpu). The server
compares its vendor with the WebGL GPU across the Apple hardware boundary only
(bot_score::gpu_api_conflict). Chrome 155's headless shell exposes
navigator.gpu but hands out no adapter; full Chrome for Testing 155 with
--enable-unsafe-webgpu hands out SwiftShader's fallback adapter (vendor
"google"), which the v21 body leaves out. Neither may be the probe's
{reported: false} timeout answer.
Run: python3 -m unittest discover -s tests/browser
"""

import json
import time
import unittest

from harness import FINISHED, launch
from stub_site import StubSite, me_verdict, observation, reply

FULL_FLAGS = ("--headless=new", "--enable-unsafe-webgpu", "--enable-features=Vulkan")


def probe_posts(browser, test):
    """(the first POST /me body, the first POST /api/fp/observation body)."""
    site = StubSite({
        "me_post": reply(me_verdict(1, "clean", [])),
        "observation": reply(observation(1, "allow", [])),
    })
    site.__enter__()
    test.addCleanup(site.__exit__, None, None, None)
    page = browser.page()
    test.addCleanup(page.close)
    page.goto(site.url)
    page.wait_for(FINISHED)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        posts = [(r[1], json.loads(r[2])) for r in site.requests if r[0] == "POST"]
        me = next((body for path, body in posts if path == "/me"), None)
        obs = next((body for path, body in posts if path == "/api/fp/observation"), None)
        if me and obs:
            return me, obs
        time.sleep(0.2)
    test.fail("the probe did not post /me and the observation")


class WebGpu(unittest.TestCase):
    def test_headless_shell_has_webgpu_but_no_adapter(self):
        browser = launch()
        self.addCleanup(browser.close)
        me, obs = probe_posts(browser, self)
        self.assertEqual(me["webgpu"], {"reported": True, "present": True, "adapter": False,
                                        "vendor": "", "fallback": False})
        self.assertEqual((obs["webgpu"], obs["webgpu_vendor"]), ("1", ""))

    def test_full_chrome_fallback_adapter_stays_out_of_v21(self):
        browser = launch(FULL_FLAGS, full=True)
        self.addCleanup(browser.close)
        me, obs = probe_posts(browser, self)
        self.assertTrue(me["webgpu"].get("reported"), me["webgpu"])
        if not me["webgpu"]["adapter"]:
            self.skipTest("no WebGPU adapter on this host")
        self.assertEqual(me["webgpu"], {"reported": True, "present": True, "adapter": True,
                                        "vendor": "google", "fallback": True})
        self.assertEqual((obs["webgpu"], obs["webgpu_vendor"]), ("1", ""))


if __name__ == "__main__":
    unittest.main()
