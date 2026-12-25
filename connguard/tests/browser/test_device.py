"""What device_ref.rs compares with real phones, as the probe reports it: the
stack depth and the speed pass under a phone User-Agent only, the CPU's NaN
byte from a worker, and the graphics backend behind the renderer string.
Run: python3 -m unittest discover -s tests/browser
"""

import json
import platform
import time
import unittest

from harness import FINISHED, launch
from stub_site import StubSite, me_verdict, observation, reply

IPHONE = ("Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 "
          "(KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1")
WORKLOADS = {"runtime.js_objects@1", "runtime.async@1", "cpu.sort@1",
             "cpu.typed_array@1", "cpu.memory_random@1"}


class Device(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.browser = launch(("--enable-unsafe-swiftshader",))
        cls.addClassCleanup(cls.browser.close)

    def me(self, ua=None, init_script=None):
        with StubSite({
            "me_post": reply(me_verdict(1, "clean", [])),
            "observation": reply(observation(1, "allow", [])),
        }) as site:
            page = self.browser.page(init_script=init_script, user_agent=ua, platform="iPhone")
            self.addCleanup(page.close)
            page.goto(site.url)
            page.wait_for(FINISHED)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                for r in list(site.requests):
                    if r[:2] == ("POST", "/me"):
                        return json.loads(r[2])
                time.sleep(0.1)
        self.fail("the probe did not post /me")

    def test_a_desktop_page_runs_no_workload(self):
        me = self.me()
        self.assertEqual(me["device"], {"stack_depth": 0, "speed": {}})
        if platform.machine() == "x86_64":
            self.assertEqual(me["contexts"]["worker"]["nan_byte"], 255)
        if me["webgl"].get("renderer"):
            self.assertIn("SwiftShader", me["webgl"]["renderer"])
            self.assertEqual(me["webgl"]["shader"], "spirv")  # Vulkan's
        self.assertFalse(me["webgl"].get("patched"))

    def test_a_phone_user_agent_is_measured(self):
        device = self.me(ua=IPHONE)["device"]
        self.assertGreater(device["stack_depth"], 1000)
        self.assertTrue(device["speed"], "no workload finished")
        self.assertLessEqual(set(device["speed"]), WORKLOADS)
        self.assertTrue(all(ms > 0 for ms in device["speed"].values()), device)

    def test_a_getparameter_that_answers_too_early_is_replaced(self):
        # UNMASKED_RENDERER_WEBGL is null until the page asks for the extension.
        spoof = """(() => {
  for (const c of [WebGLRenderingContext, WebGL2RenderingContext]) {
    const real = c.prototype.getParameter;
    c.prototype.getParameter = function (p) {
      return p === 0x9246 ? "Apple GPU" : real.call(this, p);
    };
  }
})();"""
        me = self.me(init_script=spoof)
        if not me["webgl"].get("renderer"):
            self.skipTest("no WebGL on this host")
        self.assertTrue(me["webgl"]["patched"])


if __name__ == "__main__":
    unittest.main()
