"""The operators' web interface (src/admin/) in a real headless Chrome, against
a stub of its API and with the page's own Content-Security-Policy.
Run: python3 -m unittest discover -s tests/browser -p test_admin.py
"""

import copy
import http.server
import json
import os
import re
import threading
import unittest

from harness import launch
from stub_site import CRATE

SOURCE = open(os.path.join(CRATE, "src", "admin.rs")).read()
MARKUP = "Mozilla/5.0 <img src=x onerror=document.title='pwned'>"
SETTINGS = {
    "pow": "step-up", "memory_kib": 16384, "iterations": 1, "min_difficulty": 64, "max_difficulty": 1024,
    "busy_per_minute": 120, "network_per_minute": 10, "clearance_secs": 86400, "epoch": 0,
    "clearance_per_minute": 3000, "allow_paths": [],
    "allow_nets": [], "privacy_url": "", "drop_after_per_minute": 1200, "drop_secs": 600,
    "rules": [{"name": "Search engines", "when": {"client": ["search-engine"]}, "action": "allow"}],
}
EVENT = {
    "id": "0123456789", "at": 1800000000, "last": 1800000005, "count": 3, "kind": "blocked", "rule": MARKUP,
    "detail": "", "ip": "192.0.2.7", "country": "DE", "asn": 64496, "network": "vpn", "method": "GET",
    "host": "shop.example", "path": "/" + MARKUP, "user_agent": MARKUP,
}


class Panel:
    def __init__(self, role):
        self.saved = []
        self.token = "good"
        self.unanswered = threading.Event()  # set: a trial request may be answered
        self.unanswered.set()
        csp = re.sub(r"\\\n\s*", "", re.search(r'"(default-src .*?)"', SOURCE, re.S).group(1))
        panel = self
        self.state = state = {
            "user": "anna", "role": role, "now": 1800000100, "version": "v1", "settings": copy.deepcopy(SETTINGS),
            "defaults": SETTINGS, "countries": ["DE", "GB", "KP"], "error": None, "hits": {},
            "sources": [{"name": "Countries", "at": 1799990000, "needed": True}],
            "hours": [{"at": 1799996400, "counts": {kind: 2 for kind in re.findall(
                r'\(Kind::\w+, "([a-z-]+)"\)', open(os.path.join(CRATE, "src", "events.rs")).read())}}],
        }

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self, status, kind, body):
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Security-Policy", csp)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                path = self.path.split("?")[0]
                files = {"/": ("index.html", "text/html"), "/admin.js": ("admin.js", "text/javascript"),
                         "/admin.css": ("admin.css", "text/css")}
                if path in files:
                    name, kind = files[path]
                    return self.answer(200, kind, open(os.path.join(CRATE, "src", "admin", name), "rb").read())
                if self.headers.get("Authorization") != "Bearer " + panel.token:
                    return self.answer(401, "application/json", b'{"error": "sign in"}')
                body = {"/api/state": state, "/api/events": [EVENT], "/api/history": []}.get(path, {})
                self.answer(200, "application/json", json.dumps(body).encode())

            def do_POST(self):
                sent = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path == "/api/settings":
                    panel.saved.append(sent)
                    body = {**state, "version": "v2", "settings": sent["settings"]}
                else:
                    panel.unanswered.wait(10)
                    body = {"passed": [], "facts": {}}
                self.answer(200, "application/json", json.dumps(body).encode())

            do_PUT = do_POST

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


CLICK = "[...document.querySelectorAll('button')].find((b) => b.textContent === %s).click()"


class AdminPanel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.browser = launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()

    def open(self, role, token="good"):
        panel = Panel(role)
        self.addCleanup(panel.close)
        page = self.browser.page()
        self.addCleanup(page.close)
        page.goto(panel.url)
        page.wait_for("!!document.getElementById('token')", timeout=10)
        page.evaluate(f"document.getElementById('token').value = {json.dumps(token)}")
        self.click(page, "Sign in")
        return panel, page

    @staticmethod
    def click(page, text):
        page.evaluate(CLICK % json.dumps(text))

    def test_a_template_becomes_a_saved_rule(self):
        panel, page = self.open("admin")
        page.wait_for("!!document.querySelector('nav')", timeout=10)
        self.click(page, "Rules")
        page.evaluate("""(() => {
          const add = document.querySelector("select[aria-label='Add a rule']");
          add.value = [...add.options].find((o) => o.textContent === "Block countries").value;
          add.dispatchEvent(new Event("change"));
          const country = document.querySelector("dialog input[aria-label='Add a country']");
          country.value = "North Korea";
          country.dispatchEvent(new Event("change"));
        })()""")
        self.click(page, "Add")
        page.wait_for("!document.querySelector('dialog') && !!document.querySelector('.savebar')", timeout=10)
        self.click(page, "Save and apply")
        page.wait_for("!document.querySelector('.savebar')", timeout=10)
        [saved] = panel.saved
        self.assertEqual(saved["version"], "v1")
        self.assertEqual(saved["settings"]["rules"], [
            SETTINGS["rules"][0],
            {"name": "Block countries", "when": {"country": ["KP"]}, "action": "block",
             "message": "This service is not available in your region."},
        ])

    def test_what_visitors_send_is_shown_as_text_and_a_viewer_edits_nothing(self):
        _, page = self.open("viewer")
        page.wait_for("!!document.querySelector('.chart svg')", timeout=10)
        self.click(page, "Events")
        page.wait_for("!!document.querySelector('tbody tr')", timeout=10)
        self.click(page, "Details")
        text = page.evaluate("document.querySelector('.details').textContent")
        self.assertIn(MARKUP, text)
        self.assertEqual(page.evaluate("document.querySelectorAll('main img').length"), 0)
        self.assertEqual(page.evaluate("document.title"), "ConnGuard")
        self.click(page, "Rules")
        page.wait_for("!!document.querySelector('.rule')", timeout=10)
        self.assertEqual(page.evaluate("document.querySelectorAll('.rule button').length"), 0)

    EDIT = "document.querySelector(\"button[aria-label='Edit odd']\").click()"

    def odd_rule(self):
        panel, page = self.open("admin")
        rule = {"name": "odd", "when": {"country": ["KP"], "asn": [64496], "method": ["GET", "PROPFIND"]},
                "from": "2026-11-01T06:30:59Z", "action": "block"}
        panel.state["settings"]["rules"].append(rule)
        page.wait_for("!!document.querySelector('nav')", timeout=10)
        self.click(page, "Rules")
        page.wait_for("document.querySelectorAll('.rule').length === 2", timeout=10)
        page.evaluate(self.EDIT)
        return panel, page, rule

    def test_an_edit_keeps_what_it_does_not_touch(self):
        panel, page, rule = self.odd_rule()
        page.evaluate("""(() => {
          const asn = document.querySelector("dialog textarea[aria-label^='Network number']");
          asn.value = "AS64496, AS6449O";
          asn.dispatchEvent(new Event("input"));
        })()""")
        self.click(page, "Done")
        page.wait_for("/“AS6449O” is no network number/.test(document.querySelector('dialog').textContent)", timeout=10)
        page.evaluate("""(() => {
          const asn = document.querySelector("dialog textarea[aria-label^='Network number']");
          asn.value = "AS64496, 64497";
          asn.dispatchEvent(new Event("input"));
          const country = document.querySelector("dialog input[aria-label='Add a country']");
          country.value = "DE";
          country.dispatchEvent(new Event("change"));
          [...document.querySelectorAll("dialog .chip")].find((c) => c.textContent === "POST").querySelector("input").click();
        })()""")
        self.click(page, "Done")
        page.wait_for("!document.querySelector('dialog') && !!document.querySelector('.savebar')", timeout=10)
        page.evaluate("""(() => {
          const note = document.querySelector(".savebar input");
          note.value = "ticket 7";
          note.dispatchEvent(new Event("input"));
          const down = document.querySelector("button[aria-label='Move Search engines down']");
          down.focus();
          down.click();
        })()""")
        self.assertEqual(page.evaluate("document.activeElement.getAttribute('aria-label')"), "Move Search engines up")
        self.click(page, "Save and apply")
        page.wait_for("!document.querySelector('.savebar')", timeout=10)
        [saved] = panel.saved
        self.assertEqual(saved["note"], "ticket 7")
        self.assertEqual(saved["settings"]["rules"][0], {
            **rule, "when": {"country": ["KP", "DE"], "asn": [64496, 64497], "method": ["GET", "POST", "PROPFIND"]}})

    def test_an_edit_never_lands_on_another_rule_or_after_it_was_cancelled(self):
        panel, page, rule = self.odd_rule()
        panel.unanswered.clear()
        self.click(page, "Done")
        self.click(page, "Cancel")
        # Chrome tells of a closed dialog with its next frame; until then "Done" is the old one's.
        page.wait_for("!document.querySelector('dialog')", timeout=10)
        panel.unanswered.set()
        # Somebody else puts another rule in its place.
        panel.state["settings"]["rules"][1:] = [{"name": "other", "action": "block"}]
        panel.state["version"] = "v2"
        page.evaluate(self.EDIT)
        page.evaluate("load()")
        page.wait_for("state.version === 'v2'", timeout=10)
        for text in ["Done", "Delete"]:
            self.click(page, text)
            page.wait_for("/Somebody else changed or removed/.test(document.querySelector('dialog').textContent)", timeout=10)
        self.assertEqual(page.evaluate("draft.rules.map((rule) => rule.name)"), ["Search engines", "other"])

    def test_unsaved_changes_outlast_a_token(self):
        panel, page, _ = self.odd_rule()
        self.click(page, "Cancel")
        self.click(page, "Turn off")
        panel.token = "new"
        panel.state["version"] = "v2"
        page.evaluate("open('rules')")
        page.wait_for("!!document.getElementById('token')", timeout=10)
        for token in ["mistyped", "new"]:
            page.evaluate(f"document.getElementById('token').value = '{token}'")
            self.click(page, "Sign in")
            page.wait_for("document.getElementById('token')?.value !== 'mistyped'", timeout=10)
        page.wait_for("!!document.querySelector('.savebar')", timeout=10)
        self.assertEqual(page.evaluate("[draft.rules[0].enabled, base]"), [False, "v1"], "and overwrite nothing")

    def test_a_wrong_token_stays_outside(self):
        _, page = self.open("admin", token="bad")
        page.wait_for("/not valid/.test(document.body.textContent)", timeout=10)
        self.assertFalse(page.evaluate("!!document.querySelector('nav')"))


if __name__ == "__main__":
    unittest.main()
