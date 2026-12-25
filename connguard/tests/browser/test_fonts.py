"""The OS-font bit as the probe reports it (bot_score::OsFonts): whether any
font that ships with every install of the OS navigator.userAgent names
renders. Blink lays text out with the host's fonts, so this Linux host under
a Windows UA has none of Segoe UI, Tahoma, Consolas and Lucida Console. A
fontconfig rule that renames DejaVu Serif to "Segoe UI" stands in for a host
that has the font. Runs the headless shell (or CONNGUARD_TEST_CHROME); the
USER-origin extension case needs the full Chrome for Testing, since the
headless shell runs no extensions.
Run: python3 -m unittest discover -s tests/browser
"""

import json
import os
import shutil
import tempfile
import time
import unittest

import cdp
import chrome
from harness import FINISHED, launch
from stub_site import StubSite, me_verdict, observation, reply

WINDOWS_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              f"(KHTML, like Gecko) Chrome/{chrome.MAJOR}.0.0.0 Safari/537.36")
DEJAVU_SERIF = "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf"
NOTHING = {"checked": "", "present": False}

# The shapes of two font extensions' page CSS: OpenDyslexic marks the body and
# overrides every element but a few, Stylus-style user styles hit everything.
FONT_EXTENSIONS = r"""
(() => {
  const css = 'body.opendyslexic *:not(i):not(.fa) { font-family: "OpenDyslexic", Arial, sans-serif !important; }'
    + ' * { font-family: "DejaVu Sans" !important; }';
  const add = () => {
    const style = document.createElement("style");
    style.textContent = css;
    (document.head || document.documentElement).appendChild(style);
  };
  if (document.documentElement) add(); else document.addEventListener("readystatechange", add, { once: true });
  document.addEventListener("DOMContentLoaded", () => document.body.classList.add("opendyslexic"));
})();
"""

# An MV3 extension forcing a family through a USER-origin stylesheet, which
# outranks the probe's inline !important.
USER_CSS_MANIFEST = {
    "manifest_version": 3, "name": "force-font-user", "version": "1.0",
    "permissions": ["scripting", "tabs"], "host_permissions": ["<all_urls>"],
    "background": {"service_worker": "sw.js"},
}
USER_CSS_WORKER = r"""
chrome.tabs.onUpdated.addListener(function (tabId, info, tab) {
  if (info.status === "loading" && tab.url && tab.url.startsWith("http")) {
    chrome.scripting.insertCSS({ target: { tabId: tabId }, origin: "USER",
      css: '* { font-family: "DejaVu Sans", sans-serif !important; }' });
  }
});
"""


def probe_bodies(browser, test, user_agent=WINDOWS_UA, init_script=None, touch=False,
                 default_context=False):
    """(the first POST /me body, the first POST /api/fp/observation body, the page)."""
    site = StubSite({
        "me_post": reply(me_verdict(1, "clean", [])),
        "observation": reply(observation(1, "allow", [])),
    })
    site.__enter__()
    test.addCleanup(site.__exit__, None, None, None)
    page = browser.page(init_script=init_script, user_agent=user_agent,
                        platform="Win32" if user_agent else None, default_context=default_context)
    test.addCleanup(page.close)
    if touch:
        page.send("Emulation.setTouchEmulationEnabled", {"enabled": True, "maxTouchPoints": 5})
    page.goto(site.url)
    page.wait_for(FINISHED)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        posts = [(r[1], json.loads(r[2])) for r in site.requests if r[0] == "POST"]
        me = next((body for path, body in posts if path == "/me"), None)
        obs = next((body for path, body in posts if path == "/api/fp/observation"), None)
        if me and obs:
            return me, obs, page
        time.sleep(0.2)
    test.fail("the probe did not post /me and the observation")


class LinuxHost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.browser = launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()

    def test_no_windows_font_under_a_windows_ua(self):
        me, obs, _ = probe_bodies(self.browser, self)
        self.assertEqual(me["fonts"], {"checked": "windows", "present": False})
        self.assertEqual(obs["fonts"], me["fonts"])

    def test_the_engine_s_own_ua_measures_nothing(self):
        me, obs, _ = probe_bodies(self.browser, self, user_agent=None)
        self.assertEqual(me["fonts"], NOTHING)
        self.assertEqual(obs["fonts"], NOTHING)

    def test_brave_measures_nothing(self):
        brave = "Object.defineProperty(Navigator.prototype, 'brave', { get() { return {}; } });"
        me, _, _ = probe_bodies(self.browser, self, init_script=brave)
        self.assertEqual(me["fonts"], NOTHING)

    def test_a_font_face_named_like_a_marker_is_not_asked(self):
        face = """document.fonts.add(new FontFace("Segoe UI", "local('DejaVu Serif')"));"""
        me, _, _ = probe_bodies(self.browser, self, init_script=face)
        self.assertEqual(me["fonts"], {"checked": "windows", "present": False})

    def test_a_coarse_only_pointer_measures_nothing(self):
        me, _, _ = probe_bodies(self.browser, self, touch=True)
        self.assertEqual(me["media"]["pointer"], "coarse")
        self.assertEqual(me["fonts"], NOTHING)


class HostWithSegoeUi(unittest.TestCase):
    """A host whose fontconfig has a "Segoe UI": DejaVu Serif renamed at scan."""

    @classmethod
    def setUpClass(cls):
        if not os.path.exists(DEJAVU_SERIF):
            raise unittest.SkipTest(f"no {DEJAVU_SERIF} to rename")
        binary, env = chrome.chrome()
        if binary is None:
            raise unittest.SkipTest(env)
        cls.fontconfig = tempfile.mkdtemp(prefix="connguard-fonts-")
        conf = os.path.join(cls.fontconfig, "fonts.conf")
        with open(conf, "w") as f:
            f.write(f"""<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  <dir>/usr/share/fonts</dir>
  <cachedir>{os.path.join(cls.fontconfig, "cache")}</cachedir>
  <match target="scan">
    <test name="family"><string>DejaVu Serif</string></test>
    <edit name="family" mode="assign" binding="same"><string>Segoe UI</string></edit>
  </match>
  <include ignore_missing="yes">/etc/fonts/conf.d</include>
</fontconfig>
""")
        cls.browser = cdp.Browser(binary, env=dict(env, FONTCONFIG_FILE=conf))

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        shutil.rmtree(cls.fontconfig, ignore_errors=True)

    def test_segoe_ui_renders(self):
        me, obs, _ = probe_bodies(self.browser, self)
        self.assertEqual(me["fonts"], {"checked": "windows", "present": True})
        self.assertEqual(obs["fonts"], me["fonts"])

    def test_author_and_extension_css_do_not_hide_it(self):
        me, _, page = probe_bodies(self.browser, self, init_script=FONT_EXTENSIONS)
        self.assertEqual(page.evaluate("getComputedStyle(document.body).fontFamily"), '"DejaVu Sans"')
        self.assertEqual(me["fonts"], {"checked": "windows", "present": True})


class UserOriginCss(unittest.TestCase):
    def test_a_user_origin_font_family_measures_nothing(self):
        extension = tempfile.mkdtemp(prefix="connguard-ext-")
        self.addCleanup(shutil.rmtree, extension, True)
        with open(os.path.join(extension, "manifest.json"), "w") as f:
            json.dump(USER_CSS_MANIFEST, f)
        with open(os.path.join(extension, "sw.js"), "w") as f:
            f.write(USER_CSS_WORKER)
        browser = launch(("--headless=new", f"--load-extension={extension}",
                          f"--disable-extensions-except={extension}"), full=True)
        self.addCleanup(browser.close)
        deadline = time.monotonic() + 10
        while not any(t["type"] == "service_worker" and t["url"].startswith("chrome-extension://")
                      for t in browser.send("Target.getTargets")["targetInfos"]):
            if time.monotonic() > deadline:
                self.fail("the extension's service worker did not start")
            time.sleep(0.2)
        # Extensions run only in the browser's own profile.
        me, obs, page = probe_bodies(browser, self, default_context=True)
        self.assertEqual(page.evaluate("getComputedStyle(document.body).fontFamily"),
                         '"DejaVu Sans", sans-serif')
        self.assertEqual(me["fonts"], NOTHING)
        self.assertEqual(obs["fonts"], NOTHING)


if __name__ == "__main__":
    unittest.main()
