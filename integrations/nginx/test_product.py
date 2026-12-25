import argparse
import asyncio
from pathlib import Path
import sys
import tempfile
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit

from api_middleware import ProtectedAPI
from guard_gate import AUTHORIZE_DOMAIN, REDEEM_DOMAIN, Gate, Settings, digest_ua, open_compact

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from setup import bundle, check_path


class BundleTests(unittest.TestCase):
    def make(self, frontend, **updates):
        values = dict(frontend=frontend, site="https://site.example.com", verifier="https://verify.example.com",
                      backend="127.0.0.1:8080", cert=None, key=None, app=None, machine_key=False,
                      public_check=None, turnstile_site_key=None, turnstile_secret_file=None,
                      allow_observe=False)
        return bundle(argparse.Namespace(**(values | updates)))

    def test_disabled_by_default_and_frontend_config_is_generated(self):
        nginx = self.make("nginx")
        apache = self.make("apache", public_check="/diagnostics/check")
        api = self.make("api", app="app.main:app", machine_key=True)
        self.assertIn("CONNGUARD_PUBLIC_CHECK_PATH=off\n", nginx["verifier.env"])
        self.assertIn("CONNGUARD_PUBLIC_CHECK_PATH=/diagnostics/check", apache["verifier.env"])
        self.assertIn("auth_request", nginx["site.conf"])
        self.assertNotIn("default_server", nginx["site.conf"])
        self.assertIn("LuaHookAccessChecker", apache["site.conf"])
        for site in (nginx, apache):
            self.assertIn("80", site["site.conf"].split("443", 1)[0])
        self.assertIn("ProtectedAPI", api["connguard_app.py"])
        self.assertIn("api-client.env", api)

    def test_setup_rejects_invalid_paths_and_public_backends(self):
        for path in ("", "public", "//example.org", "/abc?", "/%2f", "/path/", "/a\nB=c", "/a\n"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                check_path(path)
        with self.assertRaises(ValueError):
            self.make("nginx", backend="192.0.2.1:8080")
        with self.assertRaises(ValueError):
            self.make("apache", cert='/tmp/"file')


class DirectAPITests(unittest.TestCase):
    def test_authentication_precedes_application_and_keeps_its_authorization(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = Settings("https://api.example.com", "https://verify.example.com", "api.example.com",
                                bytes(range(32)), (bytes(range(32, 64)),), directory + "/transactions.sqlite")
            gate = Gate(settings)
            calls = []

            async def application(scope, receive, send):
                calls.append(dict(scope["headers"]))
                await gate.respond(send, 200, {"ok": True})

            api = ProtectedAPI(application, gate, b"machine-key-for-test")

            async def request(extra=(), path="/data", method="POST"):
                events = []

                async def send(event):
                    events.append(event)

                async def receive():
                    raise AssertionError("Gate should not consume the body")

                await api({"type": "http", "method": method, "path": path, "query_string": b"",
                           "client": ("192.0.2.10", 1180), "headers": [
                               (b"host", b"api.example.com"), (b"user-agent", b"test"),
                               (b"authorization", b"Bearer app-token"), *extra,
                           ]}, receive, send)
                return events[0]["status"]

            self.assertEqual(asyncio.run(request([(b"x-connguard-verified", b"1")])), 401)
            self.assertEqual(asyncio.run(request(path="/__connguard/auth")), 404)
            self.assertEqual(len(calls), 0)
            forged = [(b"x_real_ip", b"127.0.0.1"), (b"X-Forwarded-Prefix", b"/admin"), (b"x-original-url", b"/admin")]
            self.assertEqual(asyncio.run(request([(b"x-connguard-api-key", b"machine-key-for-test"), *forged])), 200)
            self.assertEqual(calls[0][b"authorization"], b"Bearer app-token")
            self.assertEqual(set(calls[0]), {b"host", b"user-agent", b"authorization"})

    def test_a_browser_passes_the_check_and_keeps_its_clearance(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = Settings("https://api.example.com", "https://verify.example.com", "api.example.com",
                                bytes(range(32)), (bytes(range(32, 64)),), directory + "/transactions.sqlite")

            def redeem(_, signed):
                claims = open_compact((settings.shared_key,), REDEEM_DOMAIN, signed)
                return {"audience": claims["audience"], "nonce": claims["nonce"], "ua_sha256": digest_ua("test"),
                        "expires_at": 1300, "policy_version": "1", "action": "clean"}

            gate = Gate(settings, redeem, lambda: 1000)

            async def application(scope, receive, send):
                if scope["type"] == "http":
                    await gate.respond(send, 200, {"ok": True})
                else:
                    await send({"type": "websocket.accept"})

            api = ProtectedAPI(application, gate)

            def request(path="/data", jar="", query="", kind="http", ua=b"test"):
                events = []

                async def send(event):
                    events.append(event)

                asyncio.run(api({"type": kind, "method": "GET", "path": path, "query_string": query.encode(),
                                 "client": ("192.0.2.10", 1180), "headers": [
                                     (b"host", b"api.example.com"), (b"user-agent", ua),
                                     # The gate refuses a second one, so this has to be dropped.
                                     (b"x-cg-client-ip", b"198.51.100.1"),
                                     (b"accept", b"text/html"), (b"cookie", jar.encode())]}, None, send))
                return events[0]

            def header(event, name):
                return dict(event["headers"])[name].decode()

            started = request("/__connguard/start", query=urlencode({"return": "/data"}))
            self.assertEqual(started["status"], 303)
            signed = parse_qs(urlsplit(header(started, b"location")).query)["request"][0]
            nonce = open_compact((settings.shared_key,), AUTHORIZE_DOMAIN, signed)["nonce"]
            back = request("/__connguard/callback", header(started, b"set-cookie").split(";")[0],
                           urlencode({"state": nonce, "code": "a" * 64}))
            self.assertEqual((back["status"], header(back, b"location")), (303, "/data"))
            clearance = header(back, b"set-cookie").split(";")[0]
            self.assertEqual(request(jar=clearance)["status"], 200)
            self.assertEqual(request(jar=clearance, ua=b"other")["status"], 401)
            self.assertEqual(request()["status"], 401)
            self.assertEqual(request(jar=clearance, kind="websocket")["type"], "websocket.accept")
            self.assertEqual(request(kind="websocket")["type"], "websocket.close")


if __name__ == "__main__":
    unittest.main()
