"""The Fetch-Metadata of the probe's own requests (web_service::fetch_metadata_flags):
Chrome 155's headless shell sends the same-origin/cors/empty tuple on GET /me,
POST /me and POST /api/fp/observation, never Sec-Fetch-User (navigations only),
and Origin on both POSTs. The stub site speaks HTTP/1.1; HTTP/2 and full Chrome
are in the captured fixture (tests/fixtures/fetch_metadata_requests.json).
A navigation to /me (someone opening the URL) carries a navigation's tuple, the
shape curl_cffi's profiles send on every request.
Run: python3 -m unittest discover -s tests/browser
"""

import time
import unittest

from harness import FINISHED, launch
from stub_site import StubSite, me_verdict, observation, reply

SCORED = {("GET", "/me"), ("POST", "/me"), ("POST", "/api/fp/observation")}


class ProbeFetchMetadata(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.browser = launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()

    def scored_requests(self):
        site = StubSite({
            "me_post": reply(me_verdict(1, "clean", [])),
            "observation": reply(observation(1, "allow", [])),
        })
        site.__enter__()
        self.addCleanup(site.__exit__, None, None, None)
        page = self.browser.page()
        self.addCleanup(page.close)
        page.goto(site.url)
        page.wait_for(FINISHED)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            seen = {(m, p) for m, p, _ in site.headers}
            if {("POST", "/me"), ("POST", "/api/fp/observation")} <= seen:
                break
            time.sleep(0.2)
        else:
            self.fail("the probe did not post /me and the observation")
        return site.url.rstrip("/"), site.headers

    def test_scored_requests_carry_what_a_browser_sends(self):
        origin, requests = self.scored_requests()
        scored = [r for r in requests if r[:2] in SCORED]
        self.assertEqual({r[:2] for r in scored}, SCORED)
        for method, path, headers in scored:
            with self.subTest(method=method, path=path):
                tuple3 = tuple(headers.get(f"sec-fetch-{h}") for h in ("site", "mode", "dest"))
                self.assertEqual(tuple3, ("same-origin", "cors", "empty"))
                self.assertNotIn("sec-fetch-user", headers)
                if method == "POST":
                    self.assertEqual(headers.get("origin"), origin)
        # Sec-Fetch-User is the navigation's.
        navigation = next(h for m, p, h in requests if (m, p) == ("GET", "/"))
        self.assertEqual((navigation.get("sec-fetch-mode"), navigation.get("sec-fetch-user")),
                         ("navigate", "?1"))

    def test_a_navigation_to_me_is_a_navigation(self):
        # Only the tuple: the shell sends no Accept-Language, so its header
        # names are not curl_cffi's (the fixture compares full Chrome's).
        site = StubSite({})
        site.__enter__()
        self.addCleanup(site.__exit__, None, None, None)
        page = self.browser.page()
        self.addCleanup(page.close)
        page.goto(site.url + "me")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            gets = [h for m, p, h in site.headers if (m, p) == ("GET", "/me")]
            if gets:
                break
            time.sleep(0.2)
        else:
            self.fail("the navigation did not reach /me")
        self.assertEqual(
            tuple(gets[0].get(f"sec-fetch-{h}") for h in ("site", "mode", "dest", "user")),
            ("none", "navigate", "document", "?1"),
        )

    def test_every_request_for_the_page_carries_the_tuple(self):
        # web_service::page_fetch_metadata_flags: typed, reloaded, linked
        # (clicked, so with activation), scripted and fetched, each request
        # for the page sends Sec-Fetch-Site, -Mode and -Dest, and
        # Sec-Fetch-User only on a navigation (the full matrix, Firefox
        # included, is tests/fixtures/page_navigation_fetch_metadata.json).
        link = ("<a id=l href='/' style='display:block;width:300px;height:100px'>page</a>"
                "<script>if (location.hash === '#script') setTimeout(() => { location.href = '/'; }, 100)</script>")
        site = StubSite({"pages": {"/from.html": link}})
        site.__enter__()
        self.addCleanup(site.__exit__, None, None, None)
        page = self.browser.page()
        self.addCleanup(page.close)

        def pages():
            return [h for m, p, h in site.headers if (m, p) == ("GET", "/")]

        def settle(count):
            deadline = time.monotonic() + 10
            while len(pages()) < count:
                if time.monotonic() > deadline:
                    self.fail(f"{count} requests for the page expected, saw {len(pages())}")
                time.sleep(0.2)
            time.sleep(0.5)

        page.send("Page.navigate", {"url": site.url, "transitionType": "typed"})
        settle(1)
        page.send("Page.reload")
        settle(2)
        page.goto(site.url + "from.html")
        time.sleep(1)
        x, y = page.evaluate("(() => { const r = l.getBoundingClientRect(); return [r.x + 20, r.y + 20]; })()")
        for kind in ("mousePressed", "mouseReleased"):
            page.send("Input.dispatchMouseEvent", {"type": kind, "x": x, "y": y, "button": "left", "clickCount": 1})
        settle(3)
        page.goto(site.url + "from.html#script")
        settle(4)
        page.evaluate("fetch('/').then(r => r.text()).then(() => 1)")
        settle(5)
        seen = []
        for headers in pages():
            tuple4 = tuple(headers.get(f"sec-fetch-{h}") for h in ("site", "mode", "dest", "user"))
            seen.append(tuple4)
            self.assertNotIn(None, tuple4[:3], tuple4)
            if tuple4[3] is not None:
                self.assertEqual(tuple4[1:], ("navigate", "document", "?1"))
        self.assertEqual(seen, [
            ("none", "navigate", "document", "?1"),
            ("none", "navigate", "document", "?1"),
            ("same-origin", "navigate", "document", "?1"),
            ("same-origin", "navigate", "document", None),
            ("same-origin", "cors", "empty", None),
        ])


if __name__ == "__main__":
    unittest.main()
