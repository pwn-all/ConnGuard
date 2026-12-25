"""Client hints as the probe reads them in JavaScript (navigator.userAgentData)
and what the server makes of them (web_service::ua_ch_js_issue). Chrome 155,
the headless shell and the full build, on this Linux host: platformVersion is
empty, and brands and fullVersionList name the same brands and majors. A CDP
User-Agent override with Playwright's metadata writes platformVersion "10.0";
puppeteer's setUserAgent metadata sets brands and leaves fullVersionList the
engine's; puppeteer-extra-plugin-stealth 2.11.2 does both. A page script that
redefines Navigator.prototype.userAgentData is a replaced getter instead. The
probe's bodies come from the stub site, the verdicts from the real server on a
loopback port (needs a release build: cargo build --release). The sec-ch-ua
header carries one GREASE brand in the shape Chromium 105 and later write
(web_service::grease_misshapen); stealth's brands put its legacy ";Not A Brand"
there.
Run: python3 -m unittest discover -s tests/browser
"""

import json
import os
import re
import time
import unittest
from urllib.parse import urlsplit

from chrome import CHROME_VERSION, MAJOR
from harness import FINISHED, RECORDER, launch
from stub_site import StubSite, me_verdict, observation, reply
from test_quic import BINARY, HOST, Server

WINDOWS_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              f"(KHTML, like Gecko) Chrome/{MAJOR}.0.0.0 Safari/537.36")


def metadata(platform_version, brands=None, **extra):
    meta = {"mobile": False, "model": "", "architecture": "x86", "platform": "Windows",
            "platformVersion": platform_version, **extra}
    if brands:
        meta["brands"] = [{"brand": b, "version": v} for b, v in brands]
    return meta


# Emulation.setUserAgentOverride as each tool sends it (checked against
# Playwright's crPage.ts, puppeteer's Page.setUserAgent and stealth 2.11.2's
# user-agent-override, with Chrome 155).
PLAYWRIGHT = {"userAgent": WINDOWS_UA, "acceptLanguage": "en-US",
              "userAgentMetadata": metadata("10.0")}
PUPPETEER = {"userAgent": WINDOWS_UA, "userAgentMetadata": metadata(
    "19.0.0", [("Google Chrome", MAJOR), ("Chromium", MAJOR), ("Not(A:Brand", "24")],
    fullVersion=CHROME_VERSION, bitness="64")}
STEALTH = {"userAgent": WINDOWS_UA, "acceptLanguage": "en-US,en", "platform": "Win32",
           "userAgentMetadata": metadata(
               "10.0", [("Google Chrome", MAJOR), ("Chromium", MAJOR), (";Not A Brand", "99")],
               fullVersion=f"{MAJOR}.0.0.0")}

# What a UA-switcher extension or an init script does: navigator.userAgentData
# behind a script getter that answers platformVersion "10.0".
REDEFINE_UA_DATA = r"""
(() => {
  const real = Object.getOwnPropertyDescriptor(Navigator.prototype, "userAgentData").get;
  Object.defineProperty(Navigator.prototype, "userAgentData", {
    configurable: true,
    get() {
      const data = real.call(this);
      return {
        brands: data.brands, mobile: data.mobile, platform: data.platform,
        getHighEntropyValues: (hints) => data.getHighEntropyValues(hints)
          .then((values) => Object.assign({}, values, { platformVersion: "10.0" })),
      };
    },
  });
})();
"""


def platform_version(body):
    return body["uach"].split(":")[2]


# Chromium's GREASE brand: Not, a character, A, a character, Brand.
GREASE = re.compile(r"^Not[ (:\-./);=?_]A[ (:\-./);=?_]Brand$")


def grease_entries(sec_ch_ua):
    """(name, version) of each sec-ch-ua entry naming "Not" and "Brand"."""
    entries = []
    for entry in sec_ch_ua.split(","):
        name, _, version = entry.strip().partition(";v=")
        name = name.strip()
        name = name[1:] if name.startswith('"') else name
        name = name[:-1] if name.endswith('"') else name
        if "Not" in name and "Brand" in name:
            entries.append((name, version.strip().strip('"')))
    return entries


class ProbeBodies:
    """The probe's /me and observation bodies under each override (stub site)."""
    FULL = False

    @classmethod
    def setUpClass(cls):
        cls.browser = launch(full=cls.FULL)

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()

    def bodies(self, override=None, init_script=None):
        return self.posted(override, init_script)[0]

    def posted(self, override=None, init_script=None):
        """The probe's /me body and the request headers it came with."""
        site = StubSite({
            "me_post": reply(me_verdict(1, "clean", [])),
            "observation": reply(observation(1, "allow", [])),
        })
        site.__enter__()
        self.addCleanup(site.__exit__, None, None, None)
        page = self.browser.page(init_script=init_script)
        self.addCleanup(page.close)
        if override:
            page.send("Emulation.setUserAgentOverride", override)
        page.goto(site.url)
        page.wait_for(FINISHED)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            posts = [(r[1], json.loads(r[2])) for r in site.requests if r[0] == "POST"]
            me = next((body for path, body in posts if path == "/me"), None)
            obs = next((body for path, body in posts if path == "/api/fp/observation"), None)
            if me and obs:
                self.assertEqual((obs["uach_brands"], obs["uach_full"]), (me["uach_brands"], me["uach_full"]))
                headers = next(h for m, p, h in site.headers if (m, p) == ("POST", "/me"))
                return me, headers
            time.sleep(0.2)
        self.fail("the probe did not post /me and the observation")

    def test_the_engine_s_own_hints(self):
        me = self.bodies()
        self.assertEqual(platform_version(me), "")
        major = re.search(r"Chrome/(\d+)", me["ua"])[1]
        self.assertIn(["Chromium", major], me["uach_brands"])
        self.assertEqual(me["uach_brands"], me["uach_full"])
        self.assertEqual(me["contexts"]["non_native"], [])

    def test_playwright_metadata_writes_its_own_platform_version(self):
        me = self.bodies(PLAYWRIGHT)
        self.assertEqual(platform_version(me), "10.0")
        self.assertEqual(me["contexts"]["non_native"], [])

    def test_brands_without_a_full_version_list_leave_the_engine_s(self):
        me = self.bodies(PUPPETEER)
        self.assertEqual(platform_version(me), "19.0.0")
        self.assertIn(["Google Chrome", MAJOR], me["uach_brands"])
        self.assertNotIn(["Google Chrome", MAJOR], me["uach_full"])
        self.assertIn("Chromium", [brand for brand, _ in me["uach_full"]])

    def test_stealth_gives_both_tells(self):
        me = self.bodies(STEALTH)
        self.assertEqual(platform_version(me), "10.0")
        self.assertIn([";Not A Brand", "99"], me["uach_brands"])
        self.assertNotEqual(sorted(me["uach_brands"]), sorted(me["uach_full"]))

    def test_a_redefined_getter_is_reported(self):
        me = self.bodies(init_script=REDEFINE_UA_DATA)
        self.assertEqual(platform_version(me), "10.0")
        self.assertEqual(me["contexts"]["non_native"], ["userAgentData"])

    def test_the_engine_s_grease_brand_has_chromium_s_shape(self):
        _, headers = self.posted()
        grease = grease_entries(headers["sec-ch-ua"])
        self.assertEqual(len(grease), 1, headers["sec-ch-ua"])
        name, version = grease[0]
        self.assertRegex(name, GREASE)
        self.assertIn(version, {"8", "99", "24"})

    def test_stealth_s_brands_carry_the_legacy_grease_brand(self):
        _, headers = self.posted(STEALTH)
        self.assertIn('";Not A Brand";v="99"', headers["sec-ch-ua"])
        self.assertEqual(grease_entries(headers["sec-ch-ua"]), [(";Not A Brand", "99")])


class HeadlessShellBodies(ProbeBodies, unittest.TestCase):
    pass


class FullChromeBodies(ProbeBodies, unittest.TestCase):
    FULL = True


@unittest.skipUnless(os.path.exists(BINARY), "cargo build --release first")
class Verdicts(unittest.TestCase):
    """The real server's /me answer to the homepage's probe. The full build's
    headers name Chromium only; the headless shell's name HeadlessChrome under
    any override, which the header check scores in place of these."""

    @classmethod
    def setUpClass(cls):
        cls.server = Server()

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def codes(self, full, override=None, init_script=""):
        flags = (f"--host-resolver-rules=MAP {HOST} 127.0.0.1:{self.server.port}",
                 f"--ignore-certificate-errors-spki-list={self.server.spki}")
        browser = launch(flags, full=full)
        self.addCleanup(browser.close)
        page = browser.page(init_script=RECORDER + init_script)
        self.addCleanup(page.close)
        if override:
            page.send("Emulation.setUserAgentOverride", override)
        page.goto(f"https://{HOST}/")
        page.wait_for(FINISHED)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            rec = json.loads(page.evaluate("JSON.stringify(window.__cgTest)"))
            me = [r["body"] for r in rec["responses"]
                  if r["method"] == "POST" and urlsplit(r["url"]).path == "/me"]
            if me:
                return {s["code"]: s["message"] for s in me[0]["signals"]}
            time.sleep(0.2)
        self.fail("no POST /me answer")

    def test_engine_hints_are_clean(self):
        for full in (False, True):
            with self.subTest(full=full):
                self.assertNotIn("consistency.client_hints_js", self.codes(full))

    def test_playwright_metadata_is_an_override(self):
        codes = self.codes(True, PLAYWRIGHT)
        self.assertTrue(codes["consistency.client_hints_js"].startswith(
            "Client hints (JavaScript) report platformVersion 10.0"), codes)
        self.assertNotIn("consistency.client_hints", codes)
        # The headless shell's sec-ch-ua names HeadlessChrome: one finding.
        codes = self.codes(False, PLAYWRIGHT)
        self.assertIn("consistency.client_hints", codes)
        self.assertNotIn("consistency.client_hints_js", codes)

    def test_stealth_brands_are_a_header_and_a_script_finding(self):
        # The legacy GREASE brand in sec-ch-ua and the platformVersion in
        # JavaScript: two findings, neither hiding the other.
        codes = self.codes(True, STEALTH)
        self.assertTrue(codes["consistency.client_hints"].startswith(
            "Client hints carry a GREASE brand"), codes)
        self.assertIn("consistency.client_hints_js", codes)

    def test_a_redefined_getter_is_scored_as_the_override_only(self):
        codes = self.codes(True, init_script=REDEFINE_UA_DATA)
        self.assertIn("consistency.navigator_override", codes)
        self.assertIn("userAgentData", codes["consistency.navigator_override"])
        self.assertNotIn("consistency.client_hints_js", codes)


if __name__ == "__main__":
    unittest.main()
