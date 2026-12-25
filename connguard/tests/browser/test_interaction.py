"""Live re-scoring of how the visitor moves the page, in a real headless Chrome.

The probe counts what started each scroll (finger, wheel, key, pointer, or
nothing) and script-dispatched input from page start. After the verdict, a
change that could matter on this device is POSTed to /me again and the page
escalates in place and never repaints a milder answer. Input is driven through
CDP the way a browser receives it: Input.dispatchTouchEvent is a finger,
Input.dispatchMouseEvent a wheel, and window.scrollBy() is a script.
Runtime.evaluate with userGesture is what Puppeteer's and Playwright's evaluate
send: it activates the page with no input event. Input.dispatchMouseEvent
without `force` is the press Puppeteer and chromedriver send: pressure 0 with
the button down, where a mouse reports 0.5. A move onto the privacy notice's
button and a press right after it, within 150 ms of the notice painting, is
what their click does right after the page loads.
Run: python3 -m unittest discover -s tests/browser
"""

import contextlib
import io
import json
import os
import re
import sys
import time
import unittest

from cdp import CdpError
from harness import FINISHED, RECORDER, launch
from stub_site import STATIC, StubSite, me_verdict, observation, reply

IPHONE = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 "
          "(KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1")

# What Vimium, Vimium C and Surfingkeys do from a document_start content
# script: a window-capture listener, ahead of the page's, that swallows the
# keys it handles and scrolls from script.
KEY_SWALLOWER = r"""
(() => {
  for (const t of ["keydown", "keypress", "keyup"]) {
    window.addEventListener(t, (e) => {
      if (!e.isTrusted || e.key !== "j") return;
      e.preventDefault(); e.stopImmediatePropagation();
      if (t === "keydown") window.scrollBy(0, 60);
    }, true);
  }
})();
"""

# Vimium's link-hint click (DomUtils.simulateClick, lib/dom_utils.js): seven
# plain MouseEvents, pointer types included, dispatched in one loop from its
# isolated-world content script, on "Got it" while the notice shows. The page
# asks for it with a message; a swallowed `f` is a hint typed at once.
VIMIUM_CLICK = r"""
(() => {
  const click = () => {
    const el = document.getElementById("cg-privacy").hidden ? document.body : document.getElementById("cg-privacy-ok");
    for (const type of ["pointerover", "mouseover", "pointerdown", "mousedown", "pointerup", "mouseup", "click"]) {
      el.dispatchEvent(new MouseEvent(type, {bubbles: true, cancelable: true, composed: true, view: window, detail: 1}));
    }
  };
  window.addEventListener("message", (e) => { if (e.data === "cg-vimium-click") click(); });
  for (const t of ["keydown", "keypress", "keyup"]) {
    window.addEventListener(t, (e) => {
      if (!e.isTrusted || e.key !== "f") return;
      e.preventDefault(); e.stopImmediatePropagation();
      if (t === "keydown") click();
    }, true);
  }
})();
"""

# Vimium C 2.12's link-hint click in Blink, as full Chrome 155 delivered it to
# the page from the real extension: a hover, then a PointerEvent pointerdown
# shaped like Chrome's mouse (and Cypress's), a mousedown, a focus() call, a
# pointerup and mouseup, and a PointerEvent click, one microtask apart. Its
# mouse events and the click carry a sourceCapabilities object.
VIMIUM_C_CLICK = r"""
(() => {
  const caps = new InputDeviceCapabilities({firesTouchEvents: false});
  const click = async () => {
    const el = document.getElementById("cg-privacy").hidden ? document.body : document.getElementById("cg-privacy-ok");
    const r = el.getBoundingClientRect(), x = Math.round(r.left + r.width / 2), y = Math.round(r.top + r.height / 2);
    const at = {bubbles: true, cancelable: true, composed: true, view: window, screenX: x, screenY: y, clientX: x, clientY: y, button: 0};
    const mouse = {...at, sourceCapabilities: caps};
    const pointer = {...at, isPrimary: true, pointerId: 1, pointerType: "mouse"};
    const send = async (ev) => { el.dispatchEvent(ev); await 0; };
    await send(new MouseEvent("mouseover", {...mouse, detail: 0}));
    await send(new MouseEvent("mouseenter", {...mouse, bubbles: false, cancelable: false, detail: 0}));
    await send(new PointerEvent("pointerdown", {...pointer, buttons: 1, pressure: 0.5, detail: 0}));
    await send(new MouseEvent("mousedown", {...mouse, buttons: 1, detail: 1}));
    el.focus();
    await send(new PointerEvent("pointerup", {...pointer, pressure: 0, detail: 0}));
    await send(new MouseEvent("mouseup", {...mouse, detail: 1}));
    await send(new PointerEvent("click", {...pointer, ...mouse, isPrimary: false, pressure: 0, detail: 1}));
  };
  window.addEventListener("message", (e) => { if (e.data === "cg-vimium-c-click") click(); });
})();
"""

# Cypress's click (packages/driver/src/cy/mouse.ts): the same PointerEvent
# pointerdown as Vimium C's, but no sourceCapabilities on anything.
CYPRESS_CLICK = r"""(() => {
  const el = document.body, at = {bubbles: true, cancelable: true, composed: true, view: window, button: 0};
  const pointer = {...at, pointerId: 1, pointerType: "mouse", isPrimary: true};
  el.dispatchEvent(new PointerEvent("pointerdown", {...pointer, buttons: 1, pressure: 0.5, detail: 0}));
  el.dispatchEvent(new MouseEvent("mousedown", {...at, buttons: 1, detail: 1}));
  el.dispatchEvent(new PointerEvent("pointerup", {...pointer, pressure: 0, detail: 0}));
  el.dispatchEvent(new MouseEvent("mouseup", {...at, detail: 1}));
  el.dispatchEvent(new PointerEvent("click", {...pointer, detail: 1}));
  return true;
})()"""

# Vimium C 2.12's link-hint click in Firefox 158: a pointerdown copying
# Firefox's mouse (pointer id 0, primary, half pressure), then plain
# MouseEvents.
GECKO_DOWN = ("const down = (init) => document.body.dispatchEvent(new PointerEvent('pointerdown',"
              " {bubbles: true, pointerType: 'mouse', ...init}));")
VIMIUM_C_GECKO_CLICK = (
    f"(() => {{ {GECKO_DOWN} down({{pointerId: 0, isPrimary: true, pressure: 0.5, buttons: 1}});"
    " document.body.dispatchEvent(new MouseEvent('mousedown', {bubbles: true, buttons: 1, detail: 1}));"
    " document.body.dispatchEvent(new MouseEvent('click', {bubbles: true, detail: 1})); return true; })()")

# What Vimium, Vimium C and Surfingkeys do on `f`: swallow the key and draw
# the hints in a <div> added straight under <html>. Nothing is clicked.
HINT_HOST = r"""
(() => {
  for (const t of ["keydown", "keypress", "keyup"]) {
    window.addEventListener(t, (e) => {
      if (!e.isTrusted || e.key !== "f") return;
      e.preventDefault(); e.stopImmediatePropagation();
      if (t === "keydown") document.documentElement.appendChild(document.createElement("div")).attachShadow({mode: "closed"});
    }, true);
  }
})();
"""

# nodriver 0.50's Tab.flash_point, which its element click and mouse click send
# as a Runtime.evaluate with userGesture: a keyframes rule in the first
# stylesheet that takes one, then a red dot put first in <body> that runs it,
# removed after the duration. zendriver 0.17's clicks send the same dot through
# Element.flash, a Runtime.callFunctionOn on the clicked element.
NODRIVER_FLASH = (
    "var css = document.styleSheets[0];for( let css of [...document.styleSheets]) {try {css.insertRule(`"
    "@keyframes show-pointer-ani {0% { opacity: 1; transform: scale(1, 1);}50% { transform: scale(3, 3);}"
    "100% { transform: scale(1, 1); opacity: 0;}}`,css.cssRules.length);break;} catch (e) {console.log(e)}};"
    "var _d = document.createElement('div');_d.style = `position:fixed;z-index:99999999;padding:0;margin:0;"
    "left:92.0px; top: 92.0px;opacity:1;width:10px;height:10px;border-radius:50%;background:red;"
    "animation:show-pointer-ani 0.50s ease 1;`;_d.id = `3f9a0c1d7e2b4a65`;"
    "document.body.insertAdjacentElement('afterBegin', _d);"
    "setTimeout( () => document.getElementById('3f9a0c1d7e2b4a65').remove(), 500);")


def phone(page):
    page.send("Emulation.setDeviceMetricsOverride",
              {"width": 390, "height": 844, "deviceScaleFactor": 3, "mobile": True})
    page.send("Emulation.setTouchEmulationEnabled", {"enabled": True, "maxTouchPoints": 5})


# window.scrollBy() once the page's layout has been still for 500 ms. The probe
# files a scroll that follows a layout change by under 300 ms as the page's own
# ("other"), and on a slow machine a live answer can repaint mid-sequence.
SCRIPTED_SCROLL = """(async () => {
  if (window.__layoutAt === undefined) {
    window.__layoutAt = performance.now();
    new ResizeObserver(() => { window.__layoutAt = performance.now(); }).observe(document.documentElement);
  }
  while (performance.now() - window.__layoutAt < 500) await new Promise((r) => setTimeout(r, 50));
  window.scrollBy(0, 200);
  return true;
})()"""


def wait_until(check, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.2)
    return check()


class LiveInteraction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.browser = launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()

    def open(self, setup=None, live_codes=("behavior.touchless_scroll",), me_posts=None, obs=None,
             **page_opts):
        """The homepage after its first verdict. Unless `me_posts` scripts the
        /me answers, a later POST /me answers with `live_codes` at score 40,
        as the server would after re-scoring."""
        if me_posts is None:
            me_posts = [reply(me_verdict(1, "clean", [])),
                        reply(me_verdict(40, "observe", list(live_codes)))]
        site = StubSite({
            "me_post": me_posts,
            "observation": obs if obs is not None else reply(observation(1, "allow", [])),
        })
        site.__enter__()
        self.addCleanup(site.__exit__, None, None, None)
        page = self.browser.page(init_script=RECORDER, **page_opts)
        self.addCleanup(page.close)
        if setup:
            setup(page)
        page.goto(site.url)
        page.wait_for(FINISHED)
        time.sleep(0.5)
        return site, page

    @staticmethod
    def me_posts(site):
        return [json.loads(r[2]) for r in site.requests if r[0] == "POST" and r[1] == "/me"]

    def live_post(self, site, timeout=10.0):
        posts = wait_until(lambda: self.me_posts(site)[1:], timeout)
        self.assertTrue(posts, "no live POST /me")
        return posts[0]

    def hold_case(self, me_posts, obs):
        """The page once a script click's live POST /me has been answered and
        had time to repaint, were it going to."""
        site, page = self.open(me_posts=me_posts, obs=obs)
        page.evaluate("document.body.dispatchEvent(new MouseEvent('click', {bubbles: true})); true")
        self.live_post(site)
        time.sleep(1.5)
        return page

    def test_permission_state_is_awaited_before_the_first_post(self):
        # The permissions API answers asynchronously; the first POST must carry
        # the browser's own answer, not whatever had arrived by then.
        site, page = self.open()
        sent = self.me_posts(site)[0]["js"]["permission_anomaly"]
        own = page.evaluate(
            "(async () => !!(window.Notification && navigator.permissions &&"
            " Notification.permission === 'denied' &&"
            " (await navigator.permissions.query({name: 'notifications'})).state === 'prompt'))()"
        )
        self.assertIs(sent, own)

    def test_observation_carries_no_webauthn_fields(self):
        # No WebAuthn ceremony exists: the probe neither asks for a platform
        # authenticator nor posts client-asserted fields.
        site, page = self.open()
        bodies = wait_until(lambda: [json.loads(r[2]) for r in site.requests
                                     if r[0] == "POST" and r[1] == "/api/fp/observation"])
        self.assertTrue(bodies, "no POST /api/fp/observation")
        for key in ("webauthn_registered", "webauthn_available", "platform_attestation_type"):
            self.assertNotIn(key, bodies[0])
        self.assertTrue(page.evaluate("window.__cgTest.verdicts"), "no verdict rendered")

    def test_scripted_scroll_on_an_emulated_phone_is_rescored_live(self):
        site, page = self.open(setup=phone)
        first = self.me_posts(site)[0]["interaction"]
        self.assertEqual(first["scroll_none"], 0, first)
        self.assertGreater(page.evaluate("document.documentElement.scrollHeight - innerHeight"), 600)
        for _ in range(3):
            page.evaluate(SCRIPTED_SCROLL)
            time.sleep(0.6)

        sent = wait_until(lambda: [p for p in self.me_posts(site)[1:]
                                   if p["interaction"]["scroll_none"] >= 3])[0]["interaction"]
        self.assertEqual(sent["scroll_none_px"], 600, sent)
        self.assertEqual(sent["scroll_touch"], 0, sent)
        self.assertEqual(sent["touches"], 0, sent)

        # The page escalates in place: a second verdict, and the new finding
        # joins the log marked live.
        row = wait_until(lambda: page.evaluate(
            "(() => { const r = document.querySelector('#cg-findings [data-code=\"behavior.touchless_scroll\"]');"
            " return r && r.querySelector('.val').textContent; })()"))
        self.assertIn("live", row or "")
        verdicts = page.evaluate("window.__cgTest.verdicts")
        self.assertEqual([v["score"] for v in verdicts], [1, 40])
        self.assertIn("OBSERVE", page.evaluate("document.getElementById('cg-summary').textContent"))

    def test_finger_scrolling_on_a_phone_sends_nothing_more(self):
        site, page = self.open(setup=phone)
        y0 = page.evaluate("pageYOffset")
        for _ in range(3):
            page.send("Input.dispatchTouchEvent", {"type": "touchStart", "touchPoints": [{"x": 200, "y": 700}]})
            for step in range(1, 11):
                page.send("Input.dispatchTouchEvent",
                          {"type": "touchMove", "touchPoints": [{"x": 200, "y": 700 - step * 50}]})
            page.send("Input.dispatchTouchEvent", {"type": "touchEnd", "touchPoints": []})
            time.sleep(0.6)
        self.assertGreater(page.evaluate("pageYOffset"), y0, "the finger did not scroll the page")
        time.sleep(2.5)
        self.assertEqual(len(self.me_posts(site)), 1, "finger scrolling must not be re-scored")

    def test_mouse_wheel_under_a_phone_user_agent_is_rescored_live(self):
        site, page = self.open(user_agent=IPHONE, live_codes=("consistency.os_user_agent",))
        page.send("Input.dispatchMouseEvent",
                  {"type": "mouseWheel", "x": 200, "y": 300, "deltaX": 0, "deltaY": 400})
        sent = self.live_post(site)["interaction"]
        self.assertGreater(sent["wheel_events"], 0, sent)

    def test_script_dispatched_click_is_rescored_live(self):
        site, page = self.open(live_codes=("automation.webdriver",))
        page.evaluate("document.body.dispatchEvent(new MouseEvent('click', {bubbles: true})); true")
        sent = self.live_post(site)["interaction"]
        self.assertEqual(sent["untrusted"], 1, sent)
        self.assertEqual(sent["untrusted_types"], ["click"])

    def test_desktop_wheel_and_mouse_send_nothing_more(self):
        site, page = self.open()
        page.send("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": 100, "y": 100})
        page.send("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": 220, "y": 180})
        page.send("Input.dispatchMouseEvent",
                  {"type": "mouseWheel", "x": 200, "y": 300, "deltaX": 0, "deltaY": 400})
        page.evaluate("window.scrollBy(0, 300); true")
        time.sleep(3.0)
        self.assertEqual(len(self.me_posts(site)), 1)
        # Neither these nor an evaluate without a gesture activate the page.
        self.assertIs(page.evaluate("navigator.userActivation.hasBeenActive"), False)

    # ---- a change still queued when the page goes away ----------------------

    SCRIPT_CLICK = "document.body.dispatchEvent(new MouseEvent('click', {bubbles: true})); true"

    def record_keepalive(self, page):
        """From now on, window.__keepalive lists each /me POST's keepalive flag."""
        page.evaluate(
            "(() => { const prev = window.fetch; window.__keepalive = [];"
            " window.fetch = function (url, opts) {"
            "   if (String(url) === '/me' && opts && opts.method === 'POST') window.__keepalive.push(!!opts.keepalive);"
            "   return prev.apply(this, arguments); }; return true; })()")

    def hide(self, page, state="hidden"):
        page.evaluate(
            f"Object.defineProperty(document, 'visibilityState', {{value: {json.dumps(state)}, configurable: true}});"
            " document.dispatchEvent(new Event('visibilitychange')); true")

    def test_change_pending_at_navigation_is_flushed(self):
        # The timer would die with the page; pagehide sends the change at once.
        site, page = self.open(live_codes=("automation.synthetic_input",))
        page.evaluate(self.SCRIPT_CLICK)
        page.send("Page.navigate", {"url": "about:blank"})
        sent = self.live_post(site)
        self.assertIs(sent["live"], True)
        self.assertEqual(sent["interaction"]["untrusted"], 1, sent["interaction"])

    def test_no_pending_change_sends_nothing_at_navigation(self):
        site, page = self.open()
        page.send("Page.navigate", {"url": "about:blank"})
        time.sleep(2.0)
        self.assertEqual(len(self.me_posts(site)), 1)

    def test_flushed_change_is_sent_once(self):
        site, page = self.open(live_codes=("automation.synthetic_input",))
        self.record_keepalive(page)
        page.evaluate(self.SCRIPT_CLICK)
        self.hide(page)
        time.sleep(3.0)
        live = self.me_posts(site)[1:]
        self.assertEqual([p["interaction"]["untrusted"] for p in live], [1], live)
        self.assertEqual(page.evaluate("window.__keepalive"), [True])
        # A page that was only hidden handles the answer like any live one.
        self.hide(page, "visible")
        row = wait_until(lambda: page.evaluate(
            "(() => { const r = document.querySelector('#cg-findings [data-code=\"automation.synthetic_input\"]');"
            " return r && r.querySelector('.val').textContent; })()"))
        self.assertIn("live", row or "")

    def test_change_sent_on_the_timer_is_not_keepalive(self):
        site, page = self.open(live_codes=("automation.synthetic_input",))
        self.record_keepalive(page)
        page.evaluate(self.SCRIPT_CLICK)
        self.live_post(site)
        self.assertEqual(page.evaluate("window.__keepalive"), [False])

    # ---- user activation without input ----------------------------------

    def gesture_evaluate(self, page):
        """What Puppeteer's and Playwright's evaluate send."""
        page.send("Runtime.evaluate", {"expression": "document.title", "userGesture": True})

    def assert_not_flagged(self, site, page):
        """The page went active, then, once the probe has decided (a script
        event within 400 ms of the flip would make it abstain), a script click
        forces a live POST: it must say the activation was not without input."""
        self.gesture_evaluate(page)
        self.assertIs(page.evaluate("navigator.userActivation.hasBeenActive"), True)
        time.sleep(0.8)
        before = len(self.me_posts(site))
        page.evaluate("document.body.dispatchEvent(new MouseEvent('click', {bubbles: true})); true")
        # The click's own POST. A DevTools press before the evaluate is a change
        # too (devtools_presses): on an idle machine both leave in one POST, on
        # a slow one the press's can leave after `before` was read.
        sent = wait_until(lambda: [p for p in self.me_posts(site)[before:] if p["interaction"]["untrusted"]])
        self.assertTrue(sent, "no live POST /me with the script click")
        for post in self.me_posts(site):
            self.assertIs(post["interaction"]["activation_no_input"], False, post["interaction"])
        self.assertEqual(sent[0]["interaction"]["untrusted"], 1)

    def centre(self, page, selector):
        return page.evaluate(
            f"(() => {{ const r = document.querySelector({json.dumps(selector)}).getBoundingClientRect();"
            " return {x: r.left + r.width / 2, y: r.top + r.height / 2}; })()")

    def click(self, page, at):
        for kind in ("mouseMoved", "mousePressed", "mouseReleased"):
            page.send("Input.dispatchMouseEvent",
                      {"type": kind, "x": at["x"], "y": at["y"], "button": "left", "clickCount": 1})

    def test_gesture_evaluate_without_input_is_sent_at_once(self):
        site, page = self.open(live_codes=("automation.activation_no_input",))
        self.assertIs(self.me_posts(site)[0]["interaction"]["activation_no_input"], False)
        t0 = time.monotonic()
        self.gesture_evaluate(page)
        sent = wait_until(lambda: [p for p in self.me_posts(site)[1:]
                                   if p["interaction"]["activation_no_input"]], timeout=3.0)
        self.assertTrue(sent, "no live POST with activation_no_input")
        # Urgent: sent once the probe's 400 ms wait is over, without waiting
        # out the 1.5 s gap between live sends.
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertEqual(sent[0]["interaction"]["untrusted"], 0)

    def test_automation_click_after_the_gesture_evaluate_is_still_flagged(self):
        # Puppeteer's and Playwright's click: an evaluate, the target scrolled
        # into view from script, then a trusted press. The press after the
        # flip outweighs the scroll.
        site, page = self.open(live_codes=("automation.activation_no_input",))
        self.gesture_evaluate(page)
        time.sleep(0.1)
        self.assertGreater(page.evaluate("scrollBy({top: 120, behavior: 'instant'}); pageYOffset"), 0)
        self.click(page, self.centre(page, "#cg-summary"))
        sent = wait_until(lambda: [p for p in self.me_posts(site)[1:]
                                   if p["interaction"]["activation_no_input"]], timeout=3.0)
        self.assertTrue(sent, "no live POST with activation_no_input")

    def test_key_swallowing_keyboard_extension_is_not_flagged(self):
        # The swallowed key activates the page unseen; the scroll the
        # extension makes right after it makes the probe abstain.
        site, page = self.open(setup=lambda p: p.send(
            "Page.addScriptToEvaluateOnNewDocument", {"source": KEY_SWALLOWER, "worldName": "extension"}))
        for _ in range(3):
            for kind in ("keyDown", "keyUp"):
                page.send("Input.dispatchKeyEvent",
                          {"type": kind, "key": "j", "code": "KeyJ", "text": "j" if kind == "keyDown" else "",
                           "windowsVirtualKeyCode": 74})
            time.sleep(0.2)
        self.assertGreater(page.evaluate("pageYOffset"), 0, "the extension did not scroll")
        self.assertEqual(page.evaluate(
            "[navigator.userActivation.hasBeenActive, document.hasFocus(), document.activeElement.tagName]"),
            [True, True, "BODY"])
        self.assert_not_flagged(site, page)

    def test_script_click_right_after_the_activation_is_left_to_the_istrusted_rule(self):
        # An extension's shortcut or link hint that clicks from script: the
        # untrusted click is scored on its own, the activation is not.
        site, page = self.open(live_codes=("automation.webdriver",))
        page.send("Runtime.evaluate", {
            "expression": "document.body.dispatchEvent(new MouseEvent('click', {bubbles: true})); true",
            "userGesture": True})
        sent = self.live_post(site)["interaction"]
        self.assertEqual(sent["untrusted"], 1, sent)
        time.sleep(1.5)
        for post in self.me_posts(site):
            self.assertIs(post["interaction"]["activation_no_input"], False, post["interaction"])

    def test_trusted_click_before_the_gesture_evaluate_is_not_flagged(self):
        site, page = self.open()
        self.click(page, self.centre(page, "#cg-summary"))
        self.assert_not_flagged(site, page)

    def test_trusted_key_before_the_gesture_evaluate_is_not_flagged(self):
        site, page = self.open()
        for kind in ("keyDown", "keyUp"):
            page.send("Input.dispatchKeyEvent",
                      {"type": kind, "key": "PageDown", "code": "PageDown", "windowsVirtualKeyCode": 34})
        self.assert_not_flagged(site, page)

    def test_trusted_tap_before_the_gesture_evaluate_is_not_flagged(self):
        site, page = self.open(setup=phone)
        at = self.centre(page, "#cg-summary")
        page.send("Input.dispatchTouchEvent", {"type": "touchStart", "touchPoints": [at]})
        page.send("Input.dispatchTouchEvent", {"type": "touchEnd", "touchPoints": []})
        self.assert_not_flagged(site, page)

    def test_click_in_a_cross_origin_frame_is_not_flagged(self):
        # The click activates this page too, with no input event in it; the
        # frame taking focus blurs it.
        other = StubSite({})
        other.__enter__()
        self.addCleanup(other.__exit__, None, None, None)
        site, page = self.open(setup=lambda p: p.send("Page.setBypassCSP", {"enabled": True}))
        page.evaluate(
            "new Promise((done) => { const f = document.createElement('iframe');"
            f" f.src = {json.dumps(other.url + 'frame')}; f.onload = () => done(true);"
            " f.style.cssText = 'position:fixed;left:0;top:0;width:300px;height:200px;z-index:2147483647';"
            " document.body.appendChild(f); })")
        self.click(page, {"x": 150, "y": 100})
        self.assertEqual(page.evaluate("document.activeElement.tagName"), "IFRAME")
        self.assert_not_flagged(site, page)

    def test_activation_carried_over_by_a_same_origin_link_is_not_flagged(self):
        site, page = self.open()
        page.evaluate(
            "(() => { const a = document.createElement('a'); a.href = '/?again'; a.textContent = 'again';"
            " a.style.cssText = 'position:fixed;left:0;top:0;width:300px;height:100px;z-index:2147483647;"
            "background:#9cf'; document.body.appendChild(a); return true; })()")
        before = len(self.me_posts(site))
        self.click(page, {"x": 150, "y": 50})
        wait_until(lambda: self.me_posts(site)[before:], timeout=30)
        page.wait_for(FINISHED)
        self.assertEqual(page.evaluate("location.search"), "?again")
        self.assert_not_flagged(site, page)

    # ---- clicks sent through DevTools ---------------------------------------

    def press(self, page, at, **extra):
        for kind in ("mousePressed", "mouseReleased"):
            page.send("Input.dispatchMouseEvent",
                      {"type": kind, "x": at["x"], "y": at["y"], "button": "left", "clickCount": 1, **extra})

    def assert_no_live_post(self, site, wait=3.0):
        time.sleep(wait)
        self.assertEqual(len(self.me_posts(site)), 1, [p["interaction"] for p in self.me_posts(site)])

    def privacy_hidden(self, page):
        return page.evaluate("document.getElementById('cg-privacy').hidden")

    def test_devtools_click_on_the_privacy_button_is_rescored_live(self):
        site, page = self.open(live_codes=("automation.devtools_input",))
        self.assertIs(self.privacy_hidden(page), False)
        at = self.centre(page, "#cg-privacy-ok")
        page.send("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": at["x"], "y": at["y"]})
        self.press(page, at)
        sent = self.live_post(site)["interaction"]
        self.assertEqual((sent["devtools_presses"], sent["pressure_pointer"], sent["untrusted"]),
                         (1, False, 0), sent)
        self.assertIs(self.privacy_hidden(page), True)
        row = wait_until(lambda: page.evaluate(
            "(() => { const r = document.querySelector('#cg-findings [data-code=\"automation.devtools_input\"]');"
            " return r && r.querySelector('.val').textContent; })()"))
        self.assertIn("live", row or "")

    def test_device_pressure_click_is_not_counted(self):
        # Playwright and WebDriver Actions send force 0.5, as a mouse does.
        site, page = self.open()
        at = self.centre(page, "#cg-privacy-ok")
        page.send("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": at["x"], "y": at["y"]})
        self.press(page, at, force=0.5)
        self.assertIs(wait_until(lambda: self.privacy_hidden(page), timeout=3.0), True)
        self.assert_no_live_post(site)

    def test_pen_input_turns_the_count_off(self):
        site, page = self.open()
        self.press(page, {"x": 40, "y": 40}, pointerType="pen", force=0.4, tiltX=12)
        self.press(page, {"x": 60, "y": 40})
        self.assert_no_live_post(site)

    def test_script_pointerdown_counts_as_untrusted_only(self):
        site, page = self.open(live_codes=("automation.webdriver",))
        page.evaluate(
            "document.body.dispatchEvent(new PointerEvent('pointerdown',"
            " {bubbles: true, pointerType: 'mouse', button: 0, buttons: 1}));"
            " document.body.dispatchEvent(new MouseEvent('mousedown', {bubbles: true, button: 0, buttons: 1})); true")
        sent = self.live_post(site)["interaction"]
        self.assertGreaterEqual(sent["untrusted"], 1, sent)
        self.assertEqual(sent["devtools_presses"], 0, sent)

    # ---- keyboard-navigation extensions -------------------------------------

    def open_with_vimium(self, **opts):
        return self.open(setup=lambda p: p.send(
            "Page.addScriptToEvaluateOnNewDocument", {"source": VIMIUM_CLICK, "worldName": "extension"}), **opts)

    def vimium_click(self, page):
        page.evaluate("postMessage('cg-vimium-click', '*'); true")

    def test_vimium_style_hint_click_is_not_counted(self):
        site, page = self.open_with_vimium()
        self.assertIs(self.privacy_hidden(page), False)
        self.vimium_click(page)
        # The page still acts on the click.
        self.assertIs(wait_until(lambda: self.privacy_hidden(page), timeout=3.0), True)
        self.assert_no_live_post(site)
        self.assertEqual(self.me_posts(site)[0]["interaction"]["untrusted"], 0)

    def test_script_click_after_an_extension_click_still_counts(self):
        site, page = self.open_with_vimium(live_codes=("automation.webdriver",))
        self.vimium_click(page)
        self.assertIs(wait_until(lambda: self.privacy_hidden(page), timeout=3.0), True)
        time.sleep(0.3)
        page.evaluate("document.body.click(); true")
        sent = self.live_post(site)["interaction"]
        self.assertEqual((sent["untrusted"], sent["untrusted_types"]), (1, ["click"]), sent)

    def test_extension_click_on_a_swallowed_key_is_not_flagged(self):
        # The key activates the page unseen; the extension's click, though not
        # counted, still makes the activation check abstain.
        site, page = self.open_with_vimium()
        for kind in ("keyDown", "keyUp"):
            page.send("Input.dispatchKeyEvent",
                      {"type": kind, "key": "f", "code": "KeyF", "text": "f" if kind == "keyDown" else "",
                       "windowsVirtualKeyCode": 70})
        self.assertIs(wait_until(lambda: self.privacy_hidden(page), timeout=3.0), True)
        self.assertIs(page.evaluate("navigator.userActivation.hasBeenActive"), True)
        self.assert_no_live_post(site)

    def test_pointer_event_built_by_script_still_counts(self):
        # Built here and from a same-origin frame's constructor (which fails
        # instanceof PointerEvent in this window).
        site, page = self.open(live_codes=("automation.webdriver",))
        page.evaluate(
            "(() => { const f = document.body.appendChild(document.createElement('iframe'));"
            " for (const PE of [PointerEvent, f.contentWindow.PointerEvent])"
            "   document.body.dispatchEvent(new PE('pointerdown', {bubbles: true, pointerType: 'mouse'}));"
            " document.body.dispatchEvent(new MouseEvent('click', {bubbles: true})); return true; })()")
        sent = self.live_post(site)["interaction"]
        self.assertEqual((sent["untrusted"], sent["untrusted_types"]), (3, ["pointerdown", "click"]), sent)

    def open_with_vimium_c(self, **opts):
        return self.open(setup=lambda p: p.send(
            "Page.addScriptToEvaluateOnNewDocument", {"source": VIMIUM_C_CLICK, "worldName": "extension"}), **opts)

    def test_vimium_c_hint_click_is_not_counted(self):
        site, page = self.open_with_vimium_c()
        page.evaluate("postMessage('cg-vimium-c-click', '*'); true")
        self.assertIs(wait_until(lambda: self.privacy_hidden(page), timeout=3.0), True)
        self.assert_no_live_post(site)
        self.assertEqual(self.me_posts(site)[0]["interaction"]["untrusted"], 0)

    def test_script_click_after_a_vimium_c_click_still_counts(self):
        # The pointerdown it took back leaves untrusted_types as well.
        site, page = self.open_with_vimium_c(live_codes=("automation.webdriver",))
        page.evaluate("postMessage('cg-vimium-c-click', '*'); true")
        self.assertIs(wait_until(lambda: self.privacy_hidden(page), timeout=3.0), True)
        time.sleep(0.3)
        page.evaluate("document.body.click(); true")
        sent = self.live_post(site)["interaction"]
        self.assertEqual((sent["untrusted"], sent["untrusted_types"]), (1, ["click"]), sent)

    def test_cypress_click_after_a_vimium_c_click_still_counts(self):
        # The same pointerdown with no sourceCapabilities behind it is a script's.
        site, page = self.open_with_vimium_c(live_codes=("automation.webdriver",))
        page.evaluate("postMessage('cg-vimium-c-click', '*'); true")
        self.assertIs(wait_until(lambda: self.privacy_hidden(page), timeout=3.0), True)
        time.sleep(0.3)
        page.evaluate(CYPRESS_CLICK)
        sent = self.live_post(site)["interaction"]
        self.assertEqual((sent["untrusted"], sent["untrusted_types"]), (3, ["pointerdown", "mousedown", "click"]),
                         sent)

    def test_script_click_on_a_label_still_counts(self):
        # Blink forwards a label's click to its control with a
        # sourceCapabilities object; the script's click on the label counts.
        site, page = self.open(live_codes=("automation.webdriver",))
        self.assertIs(page.evaluate(
            "(() => { const l = document.body.appendChild(document.createElement('label'));"
            " const c = l.appendChild(document.createElement('input')); c.type = 'checkbox';"
            " l.click(); return c.checked; })()"), True)
        sent = self.live_post(site)["interaction"]
        self.assertEqual((sent["untrusted"], sent["untrusted_types"]), (1, ["click"]), sent)

    def test_vimium_c_click_in_gecko_is_not_counted(self):
        # Vimium C's Firefox build copies Firefox's mouse: pointer id 0 as the
        # primary pointer at half pressure, then plain MouseEvents (Firefox
        # 158). The probe knows Gecko by window.mozInnerScreenX, given here.
        site, page = self.open(setup=lambda p: p.send("Page.addScriptToEvaluateOnNewDocument", {
            "source": "Object.defineProperty(window, 'mozInnerScreenX', {value: 0, configurable: true})"}),
            live_codes=("automation.webdriver",))
        page.evaluate(VIMIUM_C_GECKO_CLICK)
        self.assert_no_live_post(site)
        # A script's own pointerdown there: the defaults, or Cypress's id 1.
        page.evaluate(f"(() => {{ {GECKO_DOWN} down({{}}); down({{pointerId: 1, isPrimary: true, pressure: 0.5}});"
                      " return true; })()")
        sent = self.live_post(site)["interaction"]
        self.assertEqual((sent["untrusted"], sent["untrusted_types"]), (2, ["pointerdown"]), sent)

    def test_gecko_shaped_click_in_blink_still_counts(self):
        site, page = self.open(live_codes=("automation.webdriver",))
        page.evaluate(VIMIUM_C_GECKO_CLICK)
        sent = self.live_post(site)["interaction"]
        self.assertEqual((sent["untrusted"], sent["untrusted_types"]), (3, ["pointerdown", "mousedown", "click"]),
                         sent)

    def test_keyboard_extension_hints_are_not_flagged(self):
        # `f` and the hint not typed yet (a person reads it first): the
        # swallowed key activates the page unseen; the hints drawn under
        # <html> make the probe abstain.
        site, page = self.open(setup=lambda p: p.send(
            "Page.addScriptToEvaluateOnNewDocument", {"source": HINT_HOST, "worldName": "extension"}))
        for kind in ("keyDown", "keyUp"):
            page.send("Input.dispatchKeyEvent",
                      {"type": kind, "key": "f", "code": "KeyF", "text": "f" if kind == "keyDown" else "",
                       "windowsVirtualKeyCode": 70})
        self.assertEqual(page.evaluate(
            "[navigator.userActivation.hasBeenActive, document.documentElement.lastElementChild.tagName]"),
            [True, "DIV"])
        self.assert_not_flagged(site, page)

    def test_gesture_evaluate_that_adds_to_the_body_is_still_flagged(self):
        site, page = self.open(live_codes=("automation.activation_no_input",))
        page.send("Runtime.evaluate", {
            "expression": "document.body.appendChild(document.createElement('div')); true", "userGesture": True})
        sent = wait_until(lambda: [p for p in self.me_posts(site)[1:]
                                   if p["interaction"]["activation_no_input"]], timeout=3.0)
        self.assertTrue(sent, "no live POST with activation_no_input")

    def test_element_under_html_before_the_gesture_evaluate_is_still_flagged(self):
        # An extension's host added at load, long before the page went active.
        site, page = self.open(live_codes=("automation.activation_no_input",))
        page.evaluate("document.documentElement.appendChild(document.createElement('div')); true")
        time.sleep(0.2)
        self.gesture_evaluate(page)
        sent = wait_until(lambda: [p for p in self.me_posts(site)[1:]
                                   if p["interaction"]["activation_no_input"]], timeout=3.0)
        self.assertTrue(sent, "no live POST with activation_no_input")

    def test_playwright_screenshot_elements_under_html_are_still_flagged(self):
        # Playwright's screenshot mask and locator.highlight() add an
        # <x-pw-glass> under <html>, its screenshot style a <style>, from an
        # evaluate that carries the gesture: only a hint host's <div> abstains.
        for tag in ("x-pw-glass", "style"):
            with self.subTest(tag=tag):
                site, page = self.open(live_codes=("automation.activation_no_input",))
                page.send("Runtime.evaluate", {
                    "expression": f"document.documentElement.appendChild(document.createElement('{tag}')); true",
                    "userGesture": True})
                sent = wait_until(lambda: [p for p in self.me_posts(site)[1:]
                                           if p["interaction"]["activation_no_input"]], timeout=3.0)
                self.assertTrue(sent, f"no live POST with activation_no_input after <{tag}>")

    # ---- a CDP driver's click marker -----------------------------------------

    def test_nodriver_click_marker_is_sent_at_once(self):
        site, page = self.open(live_codes=("automation.driver_marker",))
        self.assertIs(self.me_posts(site)[0]["interaction"]["driver_marker"], False)
        # Past the send the verdict left pending: a marker that waited for the
        # gap would now take the whole 1.5 s.
        time.sleep(1.5)
        t0 = time.monotonic()
        # No gesture, as in nodriver's unfocused headless tab, where the
        # untrusted-click rule abstains: the marker alone must make the send urgent.
        page.send("Runtime.evaluate", {"expression": NODRIVER_FLASH, "awaitPromise": True})
        sent = wait_until(lambda: [p for p in self.me_posts(site)[1:]
                                   if p["interaction"]["driver_marker"]], timeout=3.0)
        self.assertTrue(sent, "no live POST with driver_marker")
        self.assertIs(sent[0]["interaction"]["activation_no_input"], False)
        # Urgent, as a click may leave the page: not held for the 1.5 s gap.
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_other_elements_added_to_the_body_are_no_marker(self):
        # A red dot under another animation, a near name, the name as text,
        # and the marker's own style nested below <body>'s children.
        site, page = self.open()
        page.evaluate(r"""(() => {
          const add = (parent, style) => {
            const d = document.createElement("div");
            d.style = style;
            parent.insertAdjacentElement("afterBegin", d);
            return d;
          };
          add(document.body, "position:fixed;width:10px;height:10px;border-radius:50%;background:red;animation:pulse 0.5s ease 1;");
          add(document.body, "animation:show-pointer 0.5s ease 1;");
          add(document.body, "").textContent = "show-pointer-ani";
          add(document.querySelector("main"), "animation:show-pointer-ani 0.5s ease 1;");
          return true;
        })()""")
        page.evaluate("document.body.dispatchEvent(new MouseEvent('click', {bubbles: true})); true")
        self.live_post(site)
        time.sleep(0.5)
        for post in self.me_posts(site):
            self.assertIs(post["interaction"]["driver_marker"], False, post["interaction"])

    # Within one page the shown action only rises: the probe
    # holds the stronger of what is on screen and each live answer.
    def test_a_milder_live_answer_is_never_shown(self):
        page = self.hold_case([reply(me_verdict(40, "observe", ["consistency.os_user_agent"])),
                               reply(me_verdict(1, "clean", []))],
                              reply(observation(1, "allow", [])))
        verdicts = page.evaluate("window.__cgTest.verdicts")
        self.assertEqual([v["score"] for v in verdicts], [40])
        self.assertIn("OBSERVE", page.evaluate("document.getElementById('cg-summary').textContent"))

    def test_a_milder_live_me_keeps_a_v21_challenge(self):
        # A live re-POST asks /me only; the page load's v21 challenge still counts.
        page = self.hold_case([reply(me_verdict(40, "observe", ["consistency.os_user_agent"])),
                               reply(me_verdict(1, "clean", []))],
                              reply(observation(65, "challenge", ["automation.webdriver"])))
        verdicts = page.evaluate("window.__cgTest.verdicts")
        self.assertEqual(len(verdicts), 1, verdicts)
        self.assertEqual(verdicts[0]["action"], "CHALLENGE")
        self.assertIn("CHALLENGE", page.evaluate("document.getElementById('cg-summary').textContent"))

    def test_a_new_finding_at_a_lower_score_keeps_the_action(self):
        # The new finding joins the log, under the action and score already shown.
        page = self.hold_case([reply(me_verdict(60, "challenge", ["consistency.os_user_agent"])),
                               reply(me_verdict(45, "observe", ["automation.webdriver"]))],
                              reply(observation(1, "allow", [])))
        verdicts = page.evaluate("window.__cgTest.verdicts")
        self.assertTrue(all(v["action"] == "CHALLENGE" for v in verdicts), verdicts)
        self.assertEqual(verdicts[-1]["score"], 60)
        self.assertLessEqual({"consistency.os_user_agent", "automation.webdriver"}, set(verdicts[-1]["codes"]))
        self.assertIn("CHALLENGE", page.evaluate("document.getElementById('cg-summary').textContent"))


# The frame that painted the privacy notice (the probe anchors on the same
# frame, a callback earlier) with the button's centre, a frame after
# DOMContentLoaded for pages without the notice, every press, and the mouse
# moves before the first press with the gap from the last of them to it.
CONSENT_RECORDER = r"""
(() => {
  const r = window.__consent = { shown: null, downs: [], moves: 0, gap: null };
  let lastMove = -1e9;
  const centre = () => {
    const k = document.getElementById("cg-privacy-ok").getBoundingClientRect();
    return { x: k.left + k.width / 2, y: k.top + k.height / 2 };
  };
  window.__consentShown = new Promise((resolve) => {
    new MutationObserver((_, obs) => {
      const b = document.getElementById("cg-privacy");
      if (!b || b.hidden) return;
      obs.disconnect();
      requestAnimationFrame(() => { r.shown = performance.now(); resolve(centre()); });
    }).observe(document, { subtree: true, attributes: true, attributeFilter: ["hidden"] });
  });
  window.__consentReady = new Promise((resolve) => document.addEventListener("DOMContentLoaded",
    () => requestAnimationFrame(() => { r.shown = performance.now(); resolve(true); })));
  window.addEventListener("pointermove", (e) => {
    if (!r.downs.length && e.pointerType === "mouse") { r.moves++; lastMove = e.timeStamp; }
  }, true);
  window.addEventListener("pointerdown", (e) => {
    if (!r.downs.length) r.gap = e.timeStamp - lastMove;
    r.downs.push(e.timeStamp);
  }, true);
})();
"""


class Late(Exception):
    """A press that missed the timing its test is about: that try tests
    nothing either way."""


def until_on_time(test, case, tries=4):
    """`case()`, again on a fresh page while its press comes late: a loaded
    machine can space the CDP round trips past the notice's 100-150 ms or
    the 5 ms from the move to the press. Only a miss on every try fails; any
    other failure fails at once."""
    misses = []
    for attempt in range(tries):
        if attempt:
            print(f"ConsentClick: the press came late ({misses[-1]}), trying again", file=sys.stderr)
            test.doCleanups()
        try:
            return case()
        except Late as late:
            misses.append(late.args[0])
    test.fail(f"the press came late on all {tries} tries: {misses}")


class ConsentClick(unittest.TestCase):
    """The privacy notice dismissed sooner after it painted than a person can
    react, by a pointer that jumped onto its button: the probe sends
    fast_consent 1, with the first verdict or live."""

    @classmethod
    def setUpClass(cls):
        cls.browser = launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()

    def load(self, setup=None, init="", probe_delay=0):
        site = StubSite({
            "me_post": [reply(me_verdict(1, "clean", [])),
                        reply(me_verdict(11, "clean", ["automation.instant_click"]))],
            "observation": reply(observation(1, "allow", [])),
            "probe_delay": probe_delay,
        })
        site.__enter__()
        self.addCleanup(site.__exit__, None, None, None)
        page = self.browser.page(init_script=RECORDER + CONSENT_RECORDER + init)
        self.addCleanup(page.close)
        if setup:
            setup(page)
        page.goto(site.url)
        return site, page

    def await_page(self, page, promise="__consentShown"):
        """Resolves in the new document's frame; until it commits, the old
        one answers null."""
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            try:
                value = page.evaluate(f"window.{promise} || null")
            except CdpError:
                value = None
            if value:
                return value
            time.sleep(0.005)
        self.fail(f"{promise} never resolved")

    @staticmethod
    def mouse(kind, at, **extra):
        return ("Input.dispatchMouseEvent", {"type": kind, "x": at["x"], "y": at["y"], **extra})

    def press(self, at, force=0):
        return [self.mouse(kind, at, button="left", clickCount=1, force=force)
                for kind in ("mousePressed", "mouseReleased")]

    def jump_click(self, page, at, force=0, before=()):
        """A move onto the button and the press right after it, as
        Puppeteer's and Playwright's click sends them (written without
        waiting on each event, which a busy page would space out)."""
        page.send_all([*before, self.mouse("mouseMoved", at), *self.press(at, force)])

    def reload(self, page):
        """The page again, as F5 loads it. Unlike a fresh page, which gets a
        move at 0,0 as it loads, the new document sees no mouse event until
        the mouse moves."""
        page.evaluate("window.__consentShown = null")
        page.send("Page.reload")
        return self.await_page(page)

    def press_after_paint(self, page):
        rec = page.evaluate("window.__consent")
        self.assertTrue(rec["downs"], rec)
        return rec["downs"][0] - rec["shown"]

    def on_time(self, page, below, moves=None):
        """The press came under `below` ms after the paint and, with
        `moves`, that many mouse moves in and 5 ms or less after the last (a
        negative test's own guard, not the move shape, rejects it); Late if
        it came later."""
        rec = page.evaluate("window.__consent")
        self.assertTrue(rec["downs"], rec)
        if moves is not None:
            self.assertIn(rec["moves"], moves, rec)
        if rec["downs"][0] - rec["shown"] >= below or (moves is not None and rec["gap"] > 5):
            raise Late(rec)

    def sent(self, site, page):
        """fast_consent of every POST /me, once the verdict is in and a live
        re-POST has had time to leave."""
        page.wait_for(FINISHED)
        time.sleep(2.5)
        posts = [json.loads(r[2])["interaction"] for r in site.requests if r[0] == "POST" and r[1] == "/me"]
        self.assertTrue(posts, "no POST /me")
        return [p["fast_consent"] for p in posts]

    def dismissed(self, page):
        return page.evaluate("document.getElementById('cg-privacy').hidden")

    def test_pointer_jumping_onto_the_button_at_once_is_flagged(self):
        # Puppeteer presses with force 0, Playwright with 0.5.
        for force in (0, 0.5):
            with self.subTest(force=force):
                def case(force=force):
                    site, page = self.load()
                    self.jump_click(page, self.await_page(page), force)
                    self.on_time(page, 100, moves=(1, 2))
                    return site, page
                site, page = until_on_time(self, case)
                self.assertIs(self.dismissed(page), True)
                self.assertIn(1, self.sent(site, page))

    def test_press_after_a_reaction_time_is_not_flagged(self):
        site, page = self.load()
        at = self.await_page(page)
        time.sleep(0.4)
        self.jump_click(page, at)
        self.assertGreaterEqual(self.press_after_paint(page), 150)
        self.assertIs(self.dismissed(page), True)
        self.assertEqual(set(self.sent(site, page)), {0})

    def test_resting_pointer_is_not_flagged(self):
        # A cursor already over the button when the press comes: a person
        # who knew where it would appear, not a jump.
        def case():
            site, page = self.load()
            at = self.await_page(page)
            page.send(*self.mouse("mouseMoved", at))
            time.sleep(0.03)
            page.send_all(self.press(at))
            self.on_time(page, 150)
            return site, page
        site, page = until_on_time(self, case)
        self.assertIs(self.dismissed(page), True)
        self.assertEqual(set(self.sent(site, page)), {0})

    def test_press_nudging_a_resting_pointer_is_not_flagged(self):
        # The page saw the cursor come to rest on the button (Chrome replays
        # a resting cursor's position into a page loading under it), and the
        # press nudges it 1 px: a move, but no jump. Reloaded, so no
        # load-time move at 0,0 makes it three.
        def case():
            site, page = self.load()
            self.await_page(page)
            at = self.reload(page)
            page.send(*self.mouse("mouseMoved", at))
            time.sleep(0.03)
            self.jump_click(page, {"x": at["x"] + 1, "y": at["y"]})
            self.on_time(page, 150, moves=(2,))
            return site, page
        site, page = until_on_time(self, case)
        self.assertIs(self.dismissed(page), True)
        self.assertEqual(set(self.sent(site, page)), {0})

    def test_reload_under_a_resting_pointer_is_not_flagged(self):
        # F5 with the cursor left on the button, off its centre: the new page
        # never sees it until the press nudges it, one move from nowhere, as
        # automation's single move is. Automation presses the centre.
        def case():
            site, page = self.load()
            at = self.await_page(page)
            rest = {"x": at["x"] + 12, "y": at["y"] + 5}
            page.send(*self.mouse("mouseMoved", rest))
            self.reload(page)
            self.jump_click(page, {"x": rest["x"] + 1, "y": rest["y"]})
            self.on_time(page, 150, moves=(1,))
            return site, page
        site, page = until_on_time(self, case)
        self.assertIs(self.dismissed(page), True)
        self.assertEqual(set(self.sent(site, page)), {0})

    def test_input_before_the_probe_ran_is_not_flagged(self):
        # A slow link: the page took a key before the probe listened, so the
        # press on the notice is not the page's first input. Event Timing
        # kept the key.
        def case():
            site, page = self.load(probe_delay=1.0)
            self.assertTrue(wait_until(lambda: page.evaluate("document.readyState") == "interactive", 5.0))
            page.send_all([("Input.dispatchKeyEvent", {"type": kind, "key": "Shift", "code": "ShiftLeft",
                                                        "windowsVirtualKeyCode": 16})
                           for kind in ("keyDown", "keyUp")])
            shown = page.evaluate("window.__consent.shown")
            if shown is not None:
                raise Late({"key_after_the_notice": shown})
            self.jump_click(page, self.await_page(page))
            self.on_time(page, 150, moves=(1, 2))
            return site, page
        site, page = until_on_time(self, case)
        first = page.evaluate("performance.getEntriesByType('first-input').map((e) => [e.name, e.startTime])")
        self.assertEqual(first[0][0], "keydown", first)
        self.assertLess(first[0][1], page.evaluate("window.__consent.shown"))
        self.assertIs(self.dismissed(page), True)
        self.assertEqual(set(self.sent(site, page)), {0})

    def test_engine_without_event_timing_is_not_flagged(self):
        # Playwright's WebKit (Safari 26.0) has no Event Timing, so a key
        # before the probe listened cannot be seen: the jump click that
        # flags here otherwise sends 0 (half pressure, as WebKit's mouse).
        no_event_timing = ("Object.defineProperty(PerformanceObserver, 'supportedEntryTypes', "
                           "{get: () => Object.freeze(['mark', 'measure', 'navigation', 'paint', 'resource'])});")
        def case():
            site, page = self.load(init=no_event_timing)
            self.jump_click(page, self.await_page(page), force=0.5)
            self.on_time(page, 100, moves=(1, 2))
            return site, page
        site, page = until_on_time(self, case)
        self.assertNotIn("first-input", page.evaluate("PerformanceObserver.supportedEntryTypes"))
        self.assertIs(self.dismissed(page), True)
        self.assertEqual(set(self.sent(site, page)), {0})

    def test_press_after_other_input_is_not_flagged(self):
        key = [("Input.dispatchKeyEvent", {"type": kind, "key": "Shift", "code": "ShiftLeft",
                                            "windowsVirtualKeyCode": 16})
               for kind in ("keyDown", "keyUp")]

        def case():
            site, page = self.load()
            self.jump_click(page, self.await_page(page), before=key)
            self.on_time(page, 150, moves=(1, 2))
            return site, page
        site, page = until_on_time(self, case)
        self.assertIs(self.dismissed(page), True)
        self.assertEqual(set(self.sent(site, page)), {0})

    def test_tap_is_not_flagged(self):
        def case():
            site, page = self.load(setup=lambda p: p.send(
                "Emulation.setTouchEmulationEnabled", {"enabled": True, "maxTouchPoints": 5}))
            at = self.await_page(page)
            # A mouse move just before, so the tap has the jump's shape and
            # only its pointerType sets it apart.
            page.send_all([self.mouse("mouseMoved", at),
                           ("Input.dispatchTouchEvent", {"type": "touchStart", "touchPoints": [at]}),
                           ("Input.dispatchTouchEvent", {"type": "touchEnd", "touchPoints": []})])
            self.on_time(page, 150, moves=(1, 2))
            return site, page
        site, page = until_on_time(self, case)
        self.assertIs(wait_until(lambda: self.dismissed(page), timeout=3.0), True)
        self.assertEqual(set(self.sent(site, page)), {0})

    def test_acknowledged_notice_is_not_flagged(self):
        # Where the button would be: the same viewport without the ack.
        _, page = self.load()
        at = self.await_page(page)
        with open(os.path.join(STATIC, "..", "src", "public_check.html")) as f:
            ver = re.search(r'id="cg-privacy" data-ver="([^"]+)"', f.read()).group(1)
        ack = f"try {{ localStorage.setItem('cg_privacy_ack', {json.dumps(ver)}); }} catch (e) {{}}"

        def case():
            site, page = self.load(init=ack)
            self.await_page(page, "__consentReady")
            # Force 0.5: a mouse's press, so nothing else could send a live POST.
            self.jump_click(page, at, force=0.5)
            self.on_time(page, 100)
            return site, page
        site, page = until_on_time(self, case)
        self.assertIs(self.dismissed(page), True)
        self.assertEqual(self.sent(site, page), [0])


class UntilOnTime(unittest.TestCase):
    """The retry around ConsentClick's presses, without a browser."""

    def test_a_late_press_is_tried_again_on_a_fresh_page(self):
        tries, closed = [], []

        def case():
            tries.append(len(tries) + 1)
            self.addCleanup(closed.append, tries[-1])
            if len(tries) < 3:
                raise Late({"try": tries[-1]})
            return "on time"
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(until_on_time(self, case), "on time")
        self.assertEqual(closed, [1, 2])
        self.assertEqual(err.getvalue().count("trying again"), 2)

    def test_any_other_failure_is_not_tried_again(self):
        tries = []

        def case():
            tries.append(1)
            self.assertIs(True, False)
        with self.assertRaises(self.failureException):
            until_on_time(self, case)
        self.assertEqual(tries, [1])

    def test_late_on_every_try_fails_with_each_record(self):
        def case():
            raise Late({"shown": 100.0, "downs": [686.4]})
        with contextlib.redirect_stderr(io.StringIO()) as err, \
                self.assertRaises(self.failureException) as failed:
            until_on_time(self, case, tries=3)
        self.assertIn("late on all 3 tries", str(failed.exception))
        self.assertEqual(str(failed.exception).count("686.4"), 3)
        self.assertEqual(err.getvalue().count("trying again"), 2)


if __name__ == "__main__":
    unittest.main()
