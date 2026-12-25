"""What the probe reports about a driver (`js.automation_props`,
`js.devtools_client`, `contexts.shared` and the worker's GPU), in a real
headless Chrome. CHROMEDRIVER_155 is the script ChromeDriver
155.0.8059.84 runs in every new document (Page.addScriptToEvaluateOnNewDocument
in its verbose log, checked under Selenium 4.51): seven `cdc_` globals on
window, nothing on document. Older ChromeDrivers kept their element cache in
`document.$cdc_asdjflasutopfhvcZLmcfl_`. The probe reads both.
Run: python3 -m unittest discover -s tests/browser
"""

import json
import time
import unittest

from chrome import MAJOR
from harness import FINISHED, launch
from stub_site import StubSite, me_verdict, observation, reply

CHROMEDRIVER_155 = "(function () {" + "".join(
    f"window.cdc_adoQpoasnfa76pfcZLmcfl_{n} = window.{n};"
    for n in ("Array", "Object", "Promise", "Proxy", "Symbol", "JSON", "Window")
) + "})();"

OLD_CHROMEDRIVER = "document.$cdc_asdjflasutopfhvcZLmcfl_ = {};"


class DriverProperties(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.browser = launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()

    def js(self, init_script=None):
        body, page = self.body(init_script=init_script)
        return body["js"], page

    def body(self, browser=None, before=(), **page_opts):
        """The first POST /me the probe sends; `before` holds DevTools commands
        sent to the page ahead of it."""
        site = StubSite({
            "me_post": reply(me_verdict(1, "clean", [])),
            "observation": reply(observation(1, "allow", [])),
        })
        site.__enter__()
        self.addCleanup(site.__exit__, None, None, None)
        page = (browser or self.browser).page(**page_opts)
        self.addCleanup(page.close)
        for command in before:
            page.send(*command)
        page.goto(site.url)
        page.wait_for(FINISHED)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            posts = [json.loads(r[2]) for r in site.requests if r[0] == "POST" and r[1] == "/me"]
            if posts:
                return posts[0], page
            time.sleep(0.2)
        self.fail("no POST /me")

    def test_a_clean_engine_reports_none(self):
        self.assertEqual(self.js()[0]["automation_props"], [])

    def test_chromedriver_155_window_globals_are_reported(self):
        js, page = self.js(CHROMEDRIVER_155)
        self.assertEqual(len(page.evaluate(
            "Object.getOwnPropertyNames(window).filter((k) => k.startsWith('cdc_'))")), 7)
        self.assertEqual(js["automation_props"], ["cdc_win_prop"])

    def test_a_byte_patched_prefix_keeps_the_key(self):
        # The usual hex edit of the binary renames cdc_ (same length) and
        # leaves ChromeDriver's 22-character key.
        self.assertEqual(self.js(CHROMEDRIVER_155.replace("cdc_", "dog_"))[0]["automation_props"],
                         ["cdc_win_prop"])

    def test_other_cdc_names_are_not_reported(self):
        # A page or extension global named cdc_… without the key's shape, and
        # an element whose id has the shape: reachable as window[id] but not an
        # own property of window. The element goes in once parsing ends,
        # before the deferred probe runs.
        js, page = self.js(
            "window.cdc_config = {}; window.cdc_adoQpoasnfa76pfcZLmcf_Array = Array;"
            "document.addEventListener('readystatechange', () => {"
            " if (document.readyState !== 'interactive') return;"
            " const d = document.createElement('div'); d.id = 'cdc_adoQpoasnfa76pfcZLmcfl_Array';"
            " document.body.appendChild(d); }, { once: true });")
        self.assertTrue(page.evaluate("window.cdc_adoQpoasnfa76pfcZLmcfl_Array instanceof HTMLDivElement"))
        self.assertEqual(js["automation_props"], [])

    def test_an_old_chromedriver_document_key_is_reported(self):
        self.assertEqual(self.js(OLD_CHROMEDRIVER)[0]["automation_props"], ["cdc_doc_prop"])

    def test_chromedrivers_copies_are_known_under_any_name(self):
        renamed = CHROMEDRIVER_155.replace("cdc_adoQpoasnfa76pfcZLmcfl_", "q")
        self.assertEqual(self.js(renamed)[0]["automation_props"], ["cdc_renamed"])
        # A library's saved originals, each under a name of its own.
        kept = "window.OriginalArray = Array; window.NativePromise = Promise; window.savedSymbol = Symbol;"
        self.assertEqual(self.js(kept)[0]["automation_props"], [])

    def test_a_devtools_client_shows_once_it_enables_runtime(self):
        quiet, page = self.body(runtime=False)
        self.assertIs(quiet["js"]["devtools_client"], False)
        self.assertIs(page.evaluate("'prepareStackTrace' in Error"), False)
        self.assertEqual(quiet["js"]["automation_props"], [])
        self.assertIs(self.body()[0]["js"]["devtools_client"], True)

    def test_a_logger_that_reads_stacks_is_no_devtools_client(self):
        log = "function (e) { window.read = String(e.stack); }"
        for wrapped in (log, f"({log}).bind(null)", f"new Proxy(console.debug, {{ apply: (t, c, a) => ({log})(...a) }})"):
            body, _ = self.body(runtime=False, init_script=f"console.debug = {wrapped};")
            self.assertIs(body["js"]["devtools_client"], False, wrapped)

    def test_a_binding_of_any_name_is_reported(self):
        body, _ = self.body(before=[("Runtime.addBinding", {"name": "zz"})])
        self.assertEqual(body["js"]["automation_props"], ["cdp_binding"])

    def test_an_extensions_proxied_function_is_no_binding(self):
        js, page = self.js("window.ext = new Proxy(function () {}, {}); window.arrow = new Proxy(() => 1, {});")
        self.assertEqual(page.evaluate("ext.name + Function.prototype.toString.call(ext)"),
                         "function () { [native code] }")
        self.assertEqual(js["automation_props"], [])

    def test_the_drivers_history_flag_is_reported(self):
        browser = launch(["--disable-ipc-flooding-protection"])
        self.addCleanup(browser.close)
        self.assertEqual(self.body(browser)[0]["js"]["automation_props"], ["history_unthrottled"])

    def test_a_shared_worker_keeps_the_browsers_own_user_agent(self):
        own = self.body()[0]["contexts"]
        self.assertEqual(own["shared"]["ua"], own["main"]["ua"])
        spoofed = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                   f"Chrome/{MAJOR}.0.0.0 Safari/537.36")
        contexts = self.body(user_agent=spoofed, platform="Win32")[0]["contexts"]
        self.assertEqual(contexts["main"]["ua"], spoofed)
        self.assertEqual(contexts["shared"]["ua"], own["main"]["ua"])

    def test_a_worker_names_the_gpu_the_page_hides(self):
        browser = launch(["--use-angle=swiftshader", "--enable-unsafe-swiftshader"])
        self.addCleanup(browser.close)
        honest = self.body(browser)[0]
        self.assertIn("SwiftShader", honest["webgl"]["renderer"])
        self.assertEqual(honest["contexts"]["worker"]["webgl_renderer"], honest["webgl"]["renderer"])
        hidden = self.body(browser, init_script="""
            const own = WebGLRenderingContext.prototype.getParameter;
            WebGLRenderingContext.prototype.getParameter = function (p) {
              return p === 37446 ? "ANGLE (Intel, Intel(R) UHD Graphics 630)" : own.call(this, p);
            };""")[0]
        self.assertIn("Intel", hidden["webgl"]["renderer"])
        self.assertIn("SwiftShader", hidden["contexts"]["worker"]["webgl_renderer"])


if __name__ == "__main__":
    unittest.main()
