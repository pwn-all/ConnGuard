"""What the probe reports about native code a page script replaced, in a real
headless Chrome. A clean engine must report nothing; the init scripts below do
what puppeteer-extra-plugin-stealth 2.11.2 does (checked against it with
Chrome 155, full and headless shell): wrap Function.prototype.toString in a
Proxy so replaced functions read as native, build navigator.plugins from
Object.create(PluginArray.prototype), and define window.chrome.app from
function expressions. Run: python3 -m unittest discover -s tests/browser
"""

import json
import time
import unittest

from harness import FINISHED, launch
from stub_site import StubSite, me_verdict, observation, reply

# Function.prototype.toString behind a Proxy that answers for the functions
# it hides, as stealth's utils.patchToString does; any other receiver goes to
# the engine through `ctx.toString`, which throws its own error for null.
WRAP_TO_STRING = r"""
(() => {
  const hidden = new WeakSet();
  const native = (fn) => `function ${fn.name || ""}() { [native code] }`;
  const proxy = new Proxy(Function.prototype.toString, {
    apply(target, ctx) {
      if (hidden.has(ctx)) return native(ctx);
      const sameRealm = Object.getPrototypeOf(Function.prototype.toString).isPrototypeOf(ctx.toString);
      return sameRealm ? target.call(ctx) : ctx.toString();
    },
  });
  Object.defineProperty(Function.prototype, "toString", { value: proxy });
  const get = function () { return 16; };
  hidden.add(get);
  Object.defineProperty(Navigator.prototype, "hardwareConcurrency", { get, configurable: true });
})();
"""

# A plugin list and chrome.app built by script, on a browser without them.
IMITATE_PLUGINS = r"""
(() => {
  const plugin = Object.create(Plugin.prototype, { name: { value: "PDF Viewer" } });
  const list = Object.create(PluginArray.prototype, { 0: { value: plugin }, length: { value: 1 } });
  Object.defineProperty(Navigator.prototype, "plugins", {
    get: new Proxy(Object.getOwnPropertyDescriptor(Navigator.prototype, "plugins").get, {
      apply(target, ctx, args) { Reflect.apply(target, ctx, args); return list; },
    }),
  });
  if (!window.chrome) Object.defineProperty(window, "chrome", { value: {}, writable: true, enumerable: true });
  window.chrome.app = { isInstalled: false, getDetails: function () { return null; } };
})();
"""

# What a script hiding the DevTools-click tell would have to replace.
REPLACE_PRESSURE = r"""
Object.defineProperty(PointerEvent.prototype, "pressure", {
  get: function () { return this.buttons ? 0.5 : 0; }, configurable: true,
});
"""
FLATTEN_SOURCE_CAPABILITIES = r"""
Object.defineProperty(UIEvent.prototype, "sourceCapabilities", { value: null, configurable: true });
"""


class NativeCodeReplaced(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.browser = launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()

    def contexts(self, init_script=None):
        """`contexts` of the first POST /me the probe sends."""
        site = StubSite({
            "me_post": reply(me_verdict(1, "clean", [])),
            "observation": reply(observation(1, "allow", [])),
        })
        site.__enter__()
        self.addCleanup(site.__exit__, None, None, None)
        page = self.browser.page(init_script=init_script)
        self.addCleanup(page.close)
        page.goto(site.url)
        page.wait_for(FINISHED)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            posts = [json.loads(r[2]) for r in site.requests if r[0] == "POST" and r[1] == "/me"]
            if posts:
                return posts[0]["contexts"]
            time.sleep(0.2)
        self.fail("no POST /me")

    def test_a_clean_engine_reports_nothing(self):
        contexts = self.contexts()
        self.assertEqual(contexts["non_native"], [])
        self.assertIsNotNone(contexts["worker"])
        self.assertIn("requires that 'this' be a Function", contexts["main"]["to_string_error"])
        self.assertEqual(contexts["main"]["to_string_error"], contexts["worker"]["to_string_error"])

    def test_a_wrapped_to_string_answers_null_with_its_own_error(self):
        contexts = self.contexts(WRAP_TO_STRING)
        # The replaced getter reads as native but answers a foreign receiver
        # (16 for anything), where the engine's own getter throws.
        self.assertEqual(contexts["non_native"], ["hardwareConcurrency"])
        self.assertIn("Cannot read properties of null", contexts["main"]["to_string_error"])
        self.assertNotEqual(contexts["main"]["to_string_error"], contexts["worker"]["to_string_error"])

    def test_imitated_plugins_and_chrome_app_are_reported(self):
        contexts = self.contexts(IMITATE_PLUGINS)
        self.assertEqual(sorted(contexts["non_native"]), ["chrome.app", "plugins"])
        self.assertEqual(contexts["main"]["to_string_error"], contexts["worker"]["to_string_error"])

    def test_replaced_input_getters_are_named(self):
        self.assertIn("PointerEvent.pressure", self.contexts(REPLACE_PRESSURE)["non_native"])
        self.assertIn("UIEvent.sourceCapabilities", self.contexts(FLATTEN_SOURCE_CAPABILITIES)["non_native"])


if __name__ == "__main__":
    unittest.main()
