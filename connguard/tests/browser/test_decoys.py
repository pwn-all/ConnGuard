"""What a real headless Chrome fetches of the homepage decoys (honeypot.rs), and
which pointer beacon full Chrome and Firefox request.

The markup is exactly what honeypot.rs generates (decoys.json, kept in sync by
its `decoy_fixture_matches_the_generator` test), placed in the real
homepage with its CSP and probe. The stub records every tile request in order,
which is what the server scores. Run: python3 -m unittest discover -s tests/browser
(the Firefox cases need CONNGUARD_TEST_FIREFOX, see firefox.py).
"""

import json
import time
import unittest

import firefox
from chrome import MAJOR
from harness import FINISHED, RECORDER, launch
from stub_site import DECOYS, StubSite, me_verdict, observation, reply

ROLES = DECOYS["roles"]


def tiles(*tags):
    return {n for n, tag in ROLES.items() if tag in tags}


def tile_requests(site):
    """Decoy tile numbers in the order the stub received their requests."""
    prefix = f"/h/{DECOYS['token']}/"
    return [r[1][len(prefix):-len(".bmp")] for r in site.requests
            if r[0] == "GET" and r[1].startswith(prefix)]


def pointer_beacons(fetched):
    return [n for n in fetched if ROLES[n] in ("c", "f", "n")]


def stub(**extra):
    return StubSite({"me_post": reply(me_verdict(1, "clean", [])),
                     "observation": reply(observation(1, "allow", [])), **extra})


# Each lazy decoy's tile number -> [its box's position, its image's margin-top],
# as the page's CSS engine resolved them.
LAZY_PLACEMENT = """JSON.stringify(Object.fromEntries(
  [...document.querySelectorAll('#cg-assets img[loading="lazy"]')].map((img) => [
    img.getAttribute("src").split("/").pop().replace(".bmp", ""),
    [getComputedStyle(img.parentElement).position, getComputedStyle(img).marginTop],
  ])))"""


class Decoys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.browser = launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()

    def visit(self, setup=None, after=None, init_script="", inspect=None):
        """Load the homepage, let the probe post its verdict request, and
        return (tile numbers in request order, the POST /me body), plus what
        `inspect` evaluated in the page when given."""
        scenario = {"me_post": reply(me_verdict(1, "clean", [])),
                    "observation": reply(observation(1, "allow", []))}
        with StubSite(scenario) as site:
            page = self.browser.page(init_script=init_script + RECORDER)
            self.addCleanup(page.close)
            if setup:
                setup(page)
            page.goto(site.url)
            page.wait_for(FINISHED)
            if after:
                after(page)
            time.sleep(1.0)
            inspected = json.loads(page.evaluate(inspect)) if inspect else None
            prefix = f"/h/{DECOYS['token']}/"
            fetched = [r[1][len(prefix):-len(".bmp")] for r in site.requests
                       if r[0] == "GET" and r[1].startswith(prefix)]
            me = next(json.loads(r[2]) for r in site.requests if r[0] == "POST" and r[1] == "/me")
        return (fetched, me, inspected) if inspect else (fetched, me)

    def test_desktop_fetches_eager_then_lazy_in_view_and_never_the_trap(self):
        fetched, me, placed = self.visit(inspect=LAZY_PLACEMENT)
        self.assertEqual(len(fetched), len(set(fetched)), fetched)
        # The cascade gave every lazy tile its role's geometry: the in-view
        # ones a fixed box with the image at its top edge, the trap an
        # absolute clip box with its image tens of thousands of pixels down.
        self.assertEqual(set(placed), tiles("l", "t"))
        for n, (position, margin) in placed.items():
            if ROLES[n] == "l":
                self.assertEqual((position, margin), ("fixed", "0px"), n)
            else:
                self.assertEqual(position, "absolute", n)
                self.assertTrue(40000 <= float(margin[:-2]) < 60000, margin)
        self.assertLessEqual(tiles("e", "l"), set(fetched))
        self.assertNotIn(*tiles("t"), fetched)
        # Exactly one pointer beacon. Headless Chrome has no pointing device,
        # which is what the server flags under a desktop User-Agent.
        self.assertEqual(set(fetched) & tiles("c", "f", "n"), tiles("n"))
        self.assertFalse(set(fetched) & tiles("s"), "800x600 is not a phone screen")
        # Lazy images wait for layout: every eager one goes out first, although
        # this fixture puts a lazy one ahead of them in the document.
        last_eager = max(fetched.index(n) for n in tiles("e"))
        first_lazy = min(fetched.index(n) for n in tiles("l"))
        self.assertLess(last_eager, first_lazy, fetched)

        assets, media = me["assets"], me["media"]
        self.assertEqual(assets["total"], len(tiles("e", "l", "t")))
        self.assertEqual(assets["loaded"], len(tiles("e", "l")))
        self.assertFalse(assets["page_hidden"])
        self.assertTrue(media["reported"])
        self.assertEqual(media["pointer"], "none")
        self.assertEqual((media["device_width"], media["device_height"]),
                         (me["screen"]["width"], me["screen"]["height"]))
        self.assertIs(media["dpr_match"], True)

    def test_a_hidden_page_asks_for_its_verdict_once_shown_after_its_in_view_decoys(self):
        # A hidden Chrome 133+ page requests no lazy image, and the server reads a
        # stack mismatch as a relay or interception only once every in-view
        # decoy was requested: a verdict asked for while hidden would stay a
        # challenge after the tab is brought forward. The probe waits.
        scenario = {"me_post": reply(me_verdict(1, "clean", [])),
                    "observation": reply(observation(1, "allow", []))}
        prefix = f"/h/{DECOYS['token']}/"

        def requests(site):
            return [r[1][len(prefix):-len(".bmp")] if r[1].startswith(prefix) else "me"
                    for r in site.requests
                    if (r[0] == "GET" and r[1].startswith(prefix)) or (r[0] == "POST" and r[1] == "/me")]

        with StubSite(scenario) as site:
            page = self.browser.page(init_script=RECORDER)
            self.addCleanup(page.close)
            window = self.browser.send("Browser.getWindowForTarget", {"targetId": page.target})["windowId"]

            def window_state(state):
                self.browser.send("Browser.setWindowBounds",
                                  {"windowId": window, "bounds": {"windowState": state}})

            window_state("minimized")
            page.goto(site.url)
            # Without the wait the probe asks within about 7 s of a hidden load.
            time.sleep(10)
            self.assertEqual(page.evaluate("document.visibilityState"), "hidden")
            hidden = requests(site)
            self.assertEqual(set(hidden), tiles("e", "n"), hidden)
            window_state("normal")
            page.wait_for(FINISHED)
            time.sleep(1.0)
            shown = requests(site)
            me = next(json.loads(r[2]) for r in site.requests if r[0] == "POST" and r[1] == "/me")
        self.assertNotIn(*tiles("t"), shown)
        self.assertLessEqual(tiles("l"), set(shown[:shown.index("me")]), shown)
        self.assertTrue(me["assets"]["page_hidden"])

    def lapse_while_hidden(self, wake):
        """Load the homepage in a minimized window, move the page's wall clock
        past its token's life while the probe holds its verdict, `wake` the
        page, and return the verdict requests it made and its summary line."""
        scenario = {"me_post": reply(me_verdict(1, "clean", [])),
                    "observation": reply(observation(1, "allow", []))}
        clock = """(() => {
  const now = Date.now;
  window.__cgSkewMs = 0;
  Date.now = function () { return now.call(Date) + window.__cgSkewMs; };
})();"""
        with StubSite(scenario) as site:
            page = self.browser.page(init_script=clock + RECORDER)
            self.addCleanup(page.close)
            window = self.browser.send("Browser.getWindowForTarget", {"targetId": page.target})["windowId"]
            self.browser.send("Browser.setWindowBounds",
                              {"windowId": window, "bounds": {"windowState": "minimized"}})
            page.goto(site.url)
            time.sleep(10)
            self.assertEqual(page.evaluate("document.visibilityState"), "hidden")
            # A machine asleep, or a tab frozen, for ten minutes: no timer ran.
            page.evaluate("window.__cgSkewMs = 10 * 60 * 1000")
            wake(page, window)
            page.wait_for(FINISHED)
            time.sleep(1.0)
            posts = [r[1] for r in site.requests if r[0] == "POST"]
            summary = page.evaluate("document.getElementById('cg-summary').textContent")
        return posts, summary

    def test_a_page_shown_after_its_token_lapsed_asks_for_a_reload_not_a_verdict(self):
        # A verdict request on a lapsed page token is scored as a page that
        # fetched no image (+15 automation beside, say, a relay's SYN
        # mismatch). The hold counts wall-clock time, so a page shown after
        # the machine slept asks for a reload instead.
        def show(page, window):
            self.browser.send("Browser.setWindowBounds",
                              {"windowId": window, "bounds": {"windowState": "normal"}})

        posts, summary = self.lapse_while_hidden(show)
        self.assertNotIn("/me", posts)
        self.assertNotIn("/api/fp/observation", posts)
        self.assertIn("reload", summary)

    def test_a_frozen_hidden_page_resumed_after_its_token_lapsed_asks_for_a_reload(self):
        # Chrome Android freezes a background tab; it may resume still hidden.
        def resume(page, window):
            page.send("Page.setWebLifecycleState", {"state": "frozen"})
            page.send("Page.setWebLifecycleState", {"state": "active"})

        posts, summary = self.lapse_while_hidden(resume)
        self.assertEqual(posts, [])
        self.assertIn("reload", summary)

    def test_a_verdict_held_past_a_minute_measures_the_websocket_rtt_again(self):
        # The server keeps the /ws connections' SYN, handshake RTT and hello
        # about 90 s, and an HTTP/3 /me has no handshake of its own: a page
        # shown more than a minute after its /ws batch runs one more batch
        # before it asks. Shown sooner, it does not.
        # A machine that sleeps past the token's life during that batch asks
        # for a reload instead.
        scenario = {"me_post": reply(me_verdict(1, "clean", [])),
                    "observation": reply(observation(1, "allow", []))}
        clock = """(() => {
  const now = Date.now;
  window.__cgSkewMs = 0;
  Date.now = function () { return now.call(Date) + window.__cgSkewMs; };
})();"""
        asleep = """(() => {
  const WS = window.WebSocket;
  let opened = 0;
  window.WebSocket = function (url, protocols) {
    if (++opened === 4) window.__cgSkewMs = 10 * 60 * 1000;
    return new WS(url, protocols);
  };
  window.WebSocket.prototype = WS.prototype;
})();"""
        for skew_s, batches, sleeps in ((0, 1, False), (61, 2, False), (61, 2, True)):
            with self.subTest(hidden_for=skew_s, asleep_again=sleeps), StubSite(scenario) as site:
                page = self.browser.page(init_script=clock + (asleep if sleeps else "") + RECORDER)
                self.addCleanup(page.close)
                window = self.browser.send("Browser.getWindowForTarget", {"targetId": page.target})["windowId"]
                self.browser.send("Browser.setWindowBounds",
                                  {"windowId": window, "bounds": {"windowState": "minimized"}})
                page.goto(site.url)
                time.sleep(10)
                self.assertEqual(page.evaluate("document.visibilityState"), "hidden")
                page.evaluate(f"window.__cgSkewMs = {skew_s * 1000}")
                self.browser.send("Browser.setWindowBounds",
                                  {"windowId": window, "bounds": {"windowState": "normal"}})
                page.wait_for(FINISHED)
                order = [r[1] for r in site.requests if r[:2] in (("GET", "/ws"), ("POST", "/me"))]
                self.assertEqual(order, ["/ws"] * 3 * batches + ([] if sleeps else ["/me"]), order)
                if sleeps:
                    time.sleep(1.0)
                    self.assertEqual([r[1] for r in site.requests if r[0] == "POST"], [])
                    summary = page.evaluate("document.getElementById('cg-summary').textContent")
                    self.assertIn("reload", summary)

    def test_page_and_worker_see_the_same_navigator_in_a_real_browser(self):
        _, me = self.visit()
        ctx = me["contexts"]
        self.assertTrue(ctx["reported"])
        self.assertIn(ctx["worker"].pop("nan_byte"), (127, 255))  # the worker's alone: the CPU
        self.assertIsInstance(ctx["worker"].pop("webgl_renderer"), str)  # and its GPU
        self.assertEqual(ctx["worker"], ctx["main"])
        self.assertEqual(ctx["non_native"], [])
        self.assertGreater(me["screen"]["outer_width"], 0)

    def test_page_level_navigator_overrides_show_against_the_worker(self):
        # What puppeteer-extra-style init scripts do, and what a CDP User-Agent
        # override does: both stop at the page.
        stealth = ("Object.defineProperty(Navigator.prototype, 'platform', {get: () => 'Win32'});"
                   "Object.defineProperty(Navigator.prototype, 'hardwareConcurrency', {get: () => 16});")
        _, me = self.visit(init_script=stealth)
        ctx = me["contexts"]
        self.assertEqual(ctx["main"]["platform"], "Win32")
        self.assertNotEqual(ctx["worker"]["platform"], "Win32")
        self.assertEqual(sorted(ctx["non_native"]), ["hardwareConcurrency", "platform"])

        def cdp_override(page):
            page.send("Emulation.setUserAgentOverride", {
                "userAgent": f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{MAJOR}.0.0.0 Safari/537.36",
                "platform": "Win32", "acceptLanguage": "de-DE"})
        _, me = self.visit(setup=cdp_override)
        ctx = me["contexts"]
        self.assertEqual(ctx["non_native"], [], "a CDP override is native, only the worker shows it")
        self.assertEqual((ctx["main"]["platform"], ctx["main"]["languages"][0]), ("Win32", "de-DE"))
        self.assertNotEqual(ctx["worker"]["platform"], "Win32")
        self.assertNotEqual(ctx["worker"]["languages"][0], "de-DE")

    def test_scrolling_a_giant_viewport_never_reaches_the_trap(self):
        def giant(page):
            page.send("Emulation.setDeviceMetricsOverride",
                      {"width": 1920, "height": 30000, "deviceScaleFactor": 1, "mobile": False})

        def scroll(page):
            page.evaluate("window.scrollTo(0, document.documentElement.scrollHeight); true")

        fetched, _ = self.visit(setup=giant, after=scroll)
        self.assertLessEqual(tiles("e", "l"), set(fetched))
        self.assertNotIn(*tiles("t"), fetched)

    def test_phone_emulation_fetches_the_coarse_and_small_screen_beacons(self):
        def phone(page):
            page.send("Emulation.setDeviceMetricsOverride",
                      {"width": 390, "height": 844, "deviceScaleFactor": 3, "mobile": True})
            page.send("Emulation.setTouchEmulationEnabled", {"enabled": True, "maxTouchPoints": 5})

        fetched, me = self.visit(setup=phone)
        self.assertEqual(set(fetched) & tiles("c", "f", "n", "s"), tiles("c", "s"))
        self.assertNotIn(*tiles("t"), fetched)
        self.assertEqual(me["media"]["pointer"], "coarse")
        self.assertTrue(me["media"]["touch_events"])

    def test_screen_values_redefined_in_js_disagree_with_css_media(self):
        inject = ("Object.defineProperty(Screen.prototype, 'width', {get: () => 2560});"
                  "Object.defineProperty(window, 'devicePixelRatio', {get: () => 2});")
        _, me = self.visit(init_script=inject)
        self.assertEqual(me["screen"]["width"], 2560)
        self.assertNotEqual(me["media"]["device_width"], 2560)
        self.assertIs(me["media"]["dpr_match"], False)


# A shadow rule: every CSS engine matches exactly one `pointer` value, so
# a page whose required images all arrived with no pointer beacon had them
# fetched by something that did not evaluate its CSS. Real browsers request
# exactly one, in forced colours and in hidden pages too.
FORCED = "matchMedia('(forced-colors: active)').matches"
PRERENDER = """<!doctype html><meta charset="utf-8"><title>launch</title>
<script type="speculationrules">{"prerender":[{"source":"list","urls":["/"],"eagerness":"immediate"}]}</script>"""


class FullChromePointerBeacon(unittest.TestCase):
    def test_full_chrome_requests_one_pointer_beacon_in_forced_colours_too(self):
        for flags in ((), ("--force-high-contrast",)):
            browser = launch(flags=flags, full=True)
            try:
                with stub() as site:
                    page = browser.page(init_script=RECORDER)
                    page.goto(site.url)
                    page.wait_for(FINISHED)
                    time.sleep(1.0)
                    forced = page.evaluate(FORCED)
                    page.close()
                    fetched = tile_requests(site)
            finally:
                browser.close()
            self.assertEqual(forced, bool(flags))
            self.assertEqual(len(pointer_beacons(fetched)), 1, (flags, fetched))
            self.assertLessEqual(tiles("e", "l"), set(fetched), flags)
            self.assertNotIn(*tiles("t"), fetched)

    def test_hidden_full_chrome_requests_its_pointer_beacon(self):
        # A background tab and a speculation-rules prerender (which engages
        # only while no DevTools session is attached to the page): the eager
        # images and the beacon, no lazy one, and no verdict asked for yet.
        browser = launch(full=True)
        self.addCleanup(browser.close)
        for how in ("background", "prerender"):
            with stub(pages={"/launch": PRERENDER}) as site:
                context = browser.send("Target.createBrowserContext")["browserContextId"]
                try:
                    if how == "background":
                        browser.send("Target.createTarget", {"url": "about:blank", "browserContextId": context})
                        tab = browser.send("Target.createTarget", {
                            "url": site.url, "browserContextId": context, "background": True})["targetId"]
                    else:
                        browser.send("Target.createTarget", {
                            "url": site.url + "launch", "browserContextId": context})
                    time.sleep(8)
                    fetched = tile_requests(site)
                    posts = [r[1] for r in site.requests if r[0] == "POST"]
                    if how == "background":
                        session = browser.send("Target.attachToTarget", {"targetId": tab, "flatten": True})["sessionId"]
                        state = browser.send("Runtime.evaluate", {
                            "expression": "document.visibilityState", "returnByValue": True}, session=session)
                        self.assertEqual(state["result"]["value"], "hidden")
                    else:
                        purpose = [h[2].get("sec-purpose") for h in site.headers if h[1] == "/"]
                        self.assertEqual(purpose, ["prefetch;prerender"])
                finally:
                    browser.send("Target.disposeBrowserContext", {"browserContextId": context})
            self.assertEqual(posts, [], how)
            self.assertEqual(len(pointer_beacons(fetched)), 1, (how, fetched))
            self.assertEqual(set(fetched) - set(pointer_beacons(fetched)), tiles("e"), (how, fetched))


class FirefoxPointerBeacon(unittest.TestCase):
    """Firefox (CONNGUARD_TEST_FIREFOX; skipped without it)."""

    @classmethod
    def setUpClass(cls):
        firefox.require()

    def load(self, prefs=None, background=False):
        """The tiles a fresh Firefox with `prefs` requested of the homepage, its
        forced-colours state and, for `background`, those requested while
        its tab was still behind another and that tab's visibility."""
        browser = firefox.Firefox(prefs)
        try:
            with stub() as site:
                hidden = None
                if background:
                    tab = browser.background_tab()
                    browser.goto(site.url, wait=False)
                    time.sleep(10)
                    hidden = (browser.evaluate("return document.visibilityState"), tile_requests(site))
                    browser.bring_to_front(tab)
                else:
                    browser.goto(site.url)
                browser.wait_for("return " + FINISHED)
                time.sleep(1.0)
                forced = browser.evaluate("return " + FORCED)
                return tile_requests(site), forced, hidden
        finally:
            browser.close()

    def test_firefox_requests_one_pointer_beacon_with_page_colours_overridden_too(self):
        # Settings > Colors > "Override the colors specified by the page":
        # Always. Firefox keeps url() background images behind a backplate.
        for prefs in ({}, {"browser.display.document_color_use": 2}):
            fetched, forced, _ = self.load(prefs)
            self.assertEqual(forced, bool(prefs))
            self.assertEqual(len(pointer_beacons(fetched)), 1, (prefs, fetched))
            self.assertLessEqual(tiles("e", "l"), set(fetched), prefs)
            self.assertNotIn(*tiles("t"), fetched)

    def test_a_firefox_background_tab_requests_its_pointer_beacon(self):
        fetched, _, (state, while_hidden) = self.load(background=True)
        self.assertEqual(state, "hidden")
        self.assertEqual(len(pointer_beacons(while_hidden)), 1, while_hidden)
        self.assertLessEqual(tiles("e"), set(while_hidden))
        self.assertNotIn(*tiles("t"), fetched)

    def test_overridden_colours_without_the_backplate_drop_the_beacon(self):
        # A real browser setting (about:config only) that fetches every required
        # image and no pointer beacon: the rule fires on it.
        fetched, forced, _ = self.load({"browser.display.document_color_use": 2,
                                        "browser.display.permit_backplate": False})
        self.assertTrue(forced)
        self.assertEqual(pointer_beacons(fetched), [], fetched)
        self.assertLessEqual(tiles("e", "l"), set(fetched))


if __name__ == "__main__":
    unittest.main()
