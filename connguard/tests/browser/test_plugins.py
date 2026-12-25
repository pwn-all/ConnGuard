"""The plugin surface as the probe reports it (bot_score's plugin rule).

Chrome 155 set to download PDFs (`plugins.always_open_pdf_externally`, the
pref behind the "Download PDFs" setting and the AlwaysOpenPdfExternally
policy) reports no plugins and no PDF viewer, as the headless shell does, and
nothing else the server takes for a headless tell, so the rule must not count
it alone. New headless keeps the viewer; the shell shows more than its empty
surface. The first two need the full Chrome for Testing.
Run: python3 -m unittest discover -s tests/browser
"""

import unittest

from harness import launch
from test_fonts import probe_bodies

DOWNLOAD_PDFS = {"plugins": {"always_open_pdf_externally": True}}
# The DevTools pipe turns navigator.webdriver on; a person's browser has it off.
UNDRIVEN = ("--disable-blink-features=AutomationControlled",)


class PluginSurface(unittest.TestCase):
    def js(self, *launch_args, **launch_opts):
        browser = launch(*launch_args, **launch_opts)
        self.addCleanup(browser.close)
        me, _, _ = probe_bodies(browser, self)
        return me["js"]

    def test_new_headless_has_the_pdf_viewer(self):
        js = self.js(UNDRIVEN, full=True)
        self.assertEqual((js["plugins"], js["pdf_viewer_enabled"]), (5, True))
        self.assertNotIn("no_plugins", js["headless_hints"])

    def test_download_pdfs_shows_no_other_headless_tell(self):
        js = self.js(UNDRIVEN, full=True, prefs=DOWNLOAD_PDFS)
        self.assertEqual((js["plugins"], js["mime_types"], js["pdf_viewer_enabled"]), (0, 0, False))
        # Nothing bot_score::client_findings counts beside the plugin rule.
        self.assertEqual(js["headless_hints"], ["no_plugins"])
        self.assertFalse(js["webdriver"])
        self.assertEqual(js["automation_props"], [])
        self.assertFalse(js["permission_anomaly"])
        self.assertTrue(js["languages"])
        self.assertGreater(js["hardware_concurrency"], 0)

    def test_the_headless_shell_shows_more_than_an_empty_surface(self):
        # Under a Windows Chrome UA and without webdriver, as a disguised
        # shell runs: no window.chrome, and Notification.permission "denied"
        # while the permission query says "prompt".
        js = self.js(UNDRIVEN)
        self.assertEqual((js["plugins"], js["pdf_viewer_enabled"]), (0, False))
        self.assertFalse(js["webdriver"])
        self.assertIn("missing_chrome_obj", js["headless_hints"])
        self.assertTrue(js["permission_anomaly"])


if __name__ == "__main__":
    unittest.main()
