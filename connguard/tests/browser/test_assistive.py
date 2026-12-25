"""An assistive technology's click is not a DevTools click, in full Chrome 155.

Screen readers, voice control and switch access press a control through its
accessibility default action. Blink turns that into a trusted pointerdown with
the button down and pressure 0, the same as Input.dispatchMouseEvent without
`force`; only the mouse events after it differ (no sourceCapabilities). An
extension's chrome.automation doDefault() takes that path; it needs the full
browser and an allowlisted extension id. A keyboard-navigation extension's
link-hint click is a content script dispatching plain MouseEvents, pointer
types included (Vimium), or mouse events carrying a device (Vimium C): not
script input either.
Run: python3 -m unittest discover -s tests/browser
"""

import hashlib
import json
import os
import shutil
import tempfile
import time
import unittest

from harness import FINISHED, launch
from stub_site import StubSite, me_verdict, observation, reply

MANIFEST = {
    "manifest_version": 3,
    "name": "connguard-assistive-test",
    "version": "1.0",
    "permissions": ["tabs"],
    "automation": {"desktop": True, "interact": True},
}

# Press the homepage's "Got it" through the accessibility tree, as a screen
# reader's default action does. The tree fills in asynchronously.
AX_JS = r"""
window.pressByName = function (name) {
  return new Promise(function (resolve) {
    chrome.automation.getDesktop(function (root) {
      var tries = 0;
      (function find() {
        var node = root.find({ role: "button", attributes: { name: name } });
        if (node) { node.doDefault(); return resolve(true); }
        if (++tries > 40) return resolve(false);
        setTimeout(find, 250);
      })();
    });
  });
};
"""


def extension_id(path):
    """Chrome's id for an unpacked extension: its path's SHA-256, first 32 hex
    digits spelled a-p."""
    digest = hashlib.sha256(os.path.realpath(path).encode()).hexdigest()[:32]
    return "".join(chr(ord("a") + int(c, 16)) for c in digest)


class AccessibilityClick(unittest.TestCase):
    def setUp(self):
        self.extension = tempfile.mkdtemp(prefix="connguard-ax-")
        self.addCleanup(shutil.rmtree, self.extension, True)
        with open(os.path.join(self.extension, "manifest.json"), "w") as f:
            json.dump(MANIFEST, f)
        with open(os.path.join(self.extension, "ax.html"), "w") as f:
            f.write('<!doctype html><meta charset="utf-8"><script src="ax.js"></script>')
        with open(os.path.join(self.extension, "ax.js"), "w") as f:
            f.write(AX_JS)
        self.ext_id = extension_id(self.extension)
        self.browser = launch(("--headless=new", f"--load-extension={self.extension}",
                               f"--disable-extensions-except={self.extension}",
                               f"--allowlisted-extension-id={self.ext_id}",
                               "--force-renderer-accessibility"), full=True)
        self.addCleanup(self.browser.close)

    def me_posts(self, site):
        return [json.loads(r[2])["interaction"] for r in site.requests if r[0] == "POST" and r[1] == "/me"]

    def test_accessibility_click_is_not_counted(self):
        site = StubSite({
            "me_post": [reply(me_verdict(1, "clean", [])),
                        reply(me_verdict(40, "observe", ["automation.devtools_input"]))],
            "observation": reply(observation(1, "allow", [])),
        })
        site.__enter__()
        self.addCleanup(site.__exit__, None, None, None)
        # Extensions run only in the browser's own profile.
        page = self.browser.page(default_context=True)
        self.addCleanup(page.close)
        page.goto(site.url)
        page.wait_for(FINISHED)
        self.assertIs(page.evaluate("document.getElementById('cg-privacy').hidden"), False)

        ax = self.browser.page(default_context=True)
        self.addCleanup(ax.close)
        ax.goto(f"chrome-extension://{self.ext_id}/ax.html")
        ax.wait_for("typeof window.pressByName === 'function'", timeout=10)
        self.assertEqual(ax.evaluate("typeof chrome.automation"), "object",
                         "chrome.automation unavailable: is the extension id allowlisted?")
        # Only the active tab's page is in the desktop tree.
        self.browser.send("Target.activateTarget", {"targetId": page.target})
        self.assertIs(ax.evaluate("pressByName('Got it')"), True, "no 'Got it' button in the tree")
        page.wait_for("document.getElementById('cg-privacy').hidden", timeout=10)
        time.sleep(3.0)
        posts = self.me_posts(site)
        self.assertEqual(len(posts), 1, posts)
        self.assertEqual((posts[0]["devtools_presses"], posts[0]["untrusted"]), (0, 0), posts[0])

        # Positive control: the same page counts a press sent through DevTools.
        at = page.evaluate("(() => { const r = document.getElementById('cg-summary').getBoundingClientRect();"
                           " return {x: r.left + r.width / 2, y: r.top + r.height / 2}; })()")
        for kind in ("mousePressed", "mouseReleased"):
            page.send("Input.dispatchMouseEvent",
                      {"type": kind, "x": at["x"], "y": at["y"], "button": "left", "clickCount": 1})
        deadline = time.monotonic() + 10
        while len(self.me_posts(site)) < 2 and time.monotonic() < deadline:
            time.sleep(0.2)
        posts = self.me_posts(site)
        self.assertEqual(len(posts), 2, "no live POST /me after the DevTools press")
        self.assertEqual(posts[1]["devtools_presses"], 1, posts[1])


# Vimium's DomUtils.simulateClick from a document_start content script, on
# "Got it" when the page asks; then Vimium C's Blink click (a Chrome-shaped
# PointerEvent pointerdown, mouse events and click carrying an
# InputDeviceCapabilities built in the content script's world).
VIMIUM_MANIFEST = {
    "manifest_version": 3,
    "name": "connguard-vimium-test",
    "version": "1.0",
    "content_scripts": [{"matches": ["http://127.0.0.1/*"], "js": ["hint.js"], "run_at": "document_start"}],
}
VIMIUM_JS = r"""
window.addEventListener("message", (e) => {
  if (e.data !== "cg-vimium-click") return;
  const el = document.getElementById("cg-privacy-ok");
  for (const type of ["pointerover", "mouseover", "pointerdown", "mousedown", "pointerup", "mouseup", "click"]) {
    el.dispatchEvent(new MouseEvent(type, {bubbles: true, cancelable: true, composed: true, view: window, detail: 1}));
  }
});
window.addEventListener("message", async (e) => {
  if (e.data !== "cg-vimium-c-click") return;
  const el = document.body, caps = new InputDeviceCapabilities({firesTouchEvents: false});
  const at = {bubbles: true, cancelable: true, composed: true, view: window, button: 0};
  const mouse = {...at, sourceCapabilities: caps};
  const pointer = {...at, isPrimary: true, pointerId: 1, pointerType: "mouse"};
  for (const ev of [new MouseEvent("mouseover", mouse),
                    new PointerEvent("pointerdown", {...pointer, buttons: 1, pressure: 0.5}),
                    new MouseEvent("mousedown", {...mouse, buttons: 1, detail: 1}),
                    new PointerEvent("pointerup", pointer),
                    new MouseEvent("mouseup", {...mouse, detail: 1}),
                    new PointerEvent("click", {...pointer, ...mouse, isPrimary: false, detail: 1})]) {
    el.dispatchEvent(ev);
    await 0;
  }
});
"""


class KeyboardExtensionClick(unittest.TestCase):
    def setUp(self):
        self.extension = tempfile.mkdtemp(prefix="connguard-hint-")
        self.addCleanup(shutil.rmtree, self.extension, True)
        with open(os.path.join(self.extension, "manifest.json"), "w") as f:
            json.dump(VIMIUM_MANIFEST, f)
        with open(os.path.join(self.extension, "hint.js"), "w") as f:
            f.write(VIMIUM_JS)
        self.browser = launch(("--headless=new", f"--load-extension={self.extension}",
                               f"--disable-extensions-except={self.extension}"), full=True)
        self.addCleanup(self.browser.close)

    def me_posts(self, site):
        return [json.loads(r[2])["interaction"] for r in site.requests if r[0] == "POST" and r[1] == "/me"]

    def test_hint_click_from_a_content_script_is_not_counted(self):
        site = StubSite({
            "me_post": [reply(me_verdict(1, "clean", [])),
                        reply(me_verdict(40, "observe", ["automation.webdriver"]))],
            "observation": reply(observation(1, "allow", [])),
        })
        site.__enter__()
        self.addCleanup(site.__exit__, None, None, None)
        page = self.browser.page(default_context=True)
        self.addCleanup(page.close)
        page.goto(site.url)
        page.wait_for(FINISHED)
        self.assertIs(page.evaluate("document.getElementById('cg-privacy').hidden"), False)
        page.evaluate("postMessage('cg-vimium-click', '*'); true")
        page.wait_for("document.getElementById('cg-privacy').hidden", timeout=10)
        time.sleep(3.0)
        posts = self.me_posts(site)
        self.assertEqual(len(posts), 1, posts)
        self.assertEqual(posts[0]["untrusted"], 0, posts[0])
        page.evaluate("postMessage('cg-vimium-c-click', '*'); true")
        time.sleep(2.5)
        self.assertEqual(len(self.me_posts(site)), 1, self.me_posts(site))

        # Positive control: the same page counts a page script's click.
        page.evaluate("document.body.dispatchEvent(new MouseEvent('click', {bubbles: true})); true")
        deadline = time.monotonic() + 10
        while len(self.me_posts(site)) < 2 and time.monotonic() < deadline:
            time.sleep(0.2)
        posts = self.me_posts(site)
        self.assertEqual(len(posts), 2, "no live POST /me after the script click")
        self.assertEqual((posts[1]["untrusted"], posts[1]["untrusted_types"]), (1, ["click"]), posts[1])


if __name__ == "__main__":
    unittest.main()
