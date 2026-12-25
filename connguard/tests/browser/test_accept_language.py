"""Accept-Language on the probe's POSTs (bot_score::accept_language_finding):
Chrome 155's headless shell sends none, while its navigator.languages says
en-US; full Chrome for Testing sends one that agrees with the page. The binary
run, not the UA, picks the assertion: CONNGUARD_TEST_CHROME is not used here.
Run: python3 -m unittest discover -s tests/browser
"""

import json
import os
import time
import unittest

import cdp
import chrome
from harness import FINISHED, launch
from stub_site import StubSite, me_verdict, observation, reply

POSTS = {("POST", "/me"), ("POST", "/api/fp/observation")}


class ProbeAcceptLanguage(unittest.TestCase):
    def posts(self, browser):
        """Load the homepage; return each probe POST's headers and the /me body."""
        site = StubSite({
            "me_post": reply(me_verdict(1, "clean", [])),
            "observation": reply(observation(1, "allow", [])),
        })
        site.__enter__()
        self.addCleanup(site.__exit__, None, None, None)
        page = browser.page()
        self.addCleanup(page.close)
        page.goto(site.url)
        page.wait_for(FINISHED)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if POSTS <= {(m, p) for m, p, _ in site.headers}:
                break
            time.sleep(0.2)
        else:
            self.fail("the probe did not post /me and the observation")
        headers = {(m, p): h for m, p, h in site.headers if (m, p) in POSTS}
        body = next(r[2] for r in site.requests if r[:2] == ("POST", "/me"))
        return headers, json.loads(body)

    def test_headless_shell_sends_none_while_the_page_reports_languages(self):
        if not os.path.exists(chrome.BINARY):
            self.skipTest("no headless shell: run tests/browser/chrome.py --fetch")
        env = dict(os.environ, LD_LIBRARY_PATH=":".join(chrome._lib_dirs()))
        browser = cdp.Browser(chrome.BINARY, env=env)
        self.addCleanup(browser.close)
        headers, me = self.posts(browser)
        self.assertEqual(me["js"]["languages"], ["en-US"])
        for request, h in headers.items():
            with self.subTest(request=request):
                self.assertNotIn("accept-language", h)

    def test_full_chrome_sends_the_page_language(self):
        browser = launch(full=True)
        self.addCleanup(browser.close)
        headers, me = self.posts(browser)
        first = me["js"]["languages"][0].split("-")[0].lower()
        for request, h in headers.items():
            with self.subTest(request=request):
                self.assertIn("accept-language", h)
                self.assertEqual(h["accept-language"].split(",")[0].split("-")[0].lower(), first)


if __name__ == "__main__":
    unittest.main()
