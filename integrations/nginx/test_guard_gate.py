"""Offline security tests. No live service, credentials or external traffic."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit

from guard_gate import (
    AUTHORIZE_DOMAIN, COOKIE_DOMAIN, REDEEM_DOMAIN, CLEARANCE, TRANSACTION,
    Gate, Rejected, Settings, compact, digest_ua, open_compact, safe_return_path,
)


class GuardGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = 1806570000
        self.ua = "Mozilla/5.0 test-browser"
        self.cfg = Settings("https://site.example.com", "https://verify.example.com", "site.example.com",
                            secrets.token_bytes(32), (secrets.token_bytes(32),), str(Path(self.tmp.name) / "tx.sqlite"))
        self.calls = 0
        self.gate = Gate(self.cfg, self.redeem, lambda: self.now)
        self.changes = {}

    def redeem(self, cfg, request):
        self.calls += 1
        data = open_compact((cfg.shared_key,), REDEEM_DOMAIN, request)
        result = {"audience": data["audience"], "nonce": data["nonce"], "ua_sha256": digest_ua(self.ua),
                  "expires_at": self.now + 300, "policy_version": "2026-08-31.2", "action": "clean",
                  "me_score": 1, "v21_score": 0}
        result.update(self.changes)
        return result

    async def request_async(self, mode="auth", jar="", query="", headers=None, method="GET", peer="127.0.0.1", app=None):
        base = {"host": "site.example.com", "user-agent": self.ua, "x-cg-mode": mode,
                "x-cg-client-ip": "192.0.2.42", "x-original-uri": "/account?a=1", "x-original-method": "GET",
                "accept": "text/html", "cookie": jar}
        base.update(headers or {})
        scope = {"type": "http", "method": method, "path": "/", "query_string": query.encode(),
                 "headers": [(k.encode(), v.encode("latin-1")) for k, v in base.items()], "client": (peer, 2345)}
        sent = []
        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}
        async def send(data):
            sent.append(data)
        await (app or self.gate)(scope, receive, send)
        result = sent[0]
        result["body"] = sent[1]["body"]
        return result

    def request(self, **kw):
        return asyncio.run(self.request_async(**kw))

    @staticmethod
    def header(result, key):
        return next(v.decode() for k, v in result["headers"] if k.decode() == key)

    def start(self):
        result = self.request(mode="start")
        self.assertEqual(result["status"], 303, result)
        location = self.header(result, "location")
        self.assertTrue(location.startswith(self.cfg.verifier_origin + "/guard/check?"))
        signed = parse_qs(urlsplit(location).query)["request"][0]
        data = open_compact((self.cfg.shared_key,), AUTHORIZE_DOMAIN, signed)
        self.assertEqual(set(data), {"audience", "nonce", "ua_sha256", "issued_at", "expires_at"})
        self.assertEqual(data["ua_sha256"], digest_ua(self.ua))
        cookie = self.header(result, "set-cookie")
        self.assertIn("Secure; HttpOnly; SameSite=Lax", cookie)
        self.assertNotIn("Domain=", cookie)
        return data["nonce"], cookie.split(";", 1)[0]

    def callback(self, state, cookie, **kw):
        return self.request(mode="callback", query=urlencode({"state": state, "code": "a" * 64}), jar=cookie, **kw)

    def authorized_cookie(self):
        state, cookie = self.start()
        response = self.callback(state, cookie)
        self.assertEqual(response["status"], 303, response)
        return self.header(response, "set-cookie").split(";", 1)[0]

    def test_full_flow_and_every_request_check(self):
        self.assertEqual(self.request()["status"], 401)
        state, csrf = self.start()
        done = self.callback(state, csrf)
        self.assertEqual(done["status"], 303)
        self.assertEqual(self.header(done, "location"), "/account?a=1")
        clearance = self.header(done, "set-cookie").split(";", 1)[0]
        self.assertEqual(self.request(jar=clearance)["status"], 204)
        self.assertEqual(self.request(jar=clearance, headers={"user-agent": "different browser"})["status"], 401)
        self.now += 301
        self.assertEqual(self.request(jar=clearance)["status"], 401)

    def test_replay_is_rejected(self):
        state, csrf = self.start()
        self.assertEqual(self.callback(state, csrf)["status"], 303)
        self.assertEqual(self.callback(state, csrf)["status"], 403)
        self.assertEqual(self.calls, 1)

    def test_concurrent_callbacks_only_one_redeems(self):
        state, csrf = self.start()
        with ThreadPoolExecutor(max_workers=8) as pool:
            statuses = list(pool.map(lambda _: self.callback(state, csrf)["status"], range(16)))
        self.assertEqual(statuses.count(303), 1, statuses)
        self.assertEqual(statuses.count(403), 15, statuses)
        self.assertEqual(self.calls, 1)

    def test_cross_process_style_sqlite_consumption(self):
        state, csrf = self.start()
        other = Gate(self.cfg, self.redeem, lambda: self.now)
        self.assertEqual(self.callback(state, csrf, app=other)["status"], 303)
        self.assertEqual(self.callback(state, csrf)["status"], 403)

    def test_csrf_wrong_browser_and_unknown_state(self):
        state, csrf = self.start()
        self.assertEqual(self.callback(state, "")["status"], 403)
        self.assertEqual(self.callback(state, TRANSACTION + "=" + "b" * 64)["status"], 403)
        self.assertEqual(self.callback("b" * 64, csrf)["status"], 403)
        self.assertEqual(self.callback(state, csrf, headers={"user-agent": "other"})["status"], 403)
        self.assertEqual(self.calls, 0)
        self.assertEqual(self.callback(state, csrf)["status"], 303)

    def test_expired_transaction(self):
        state, csrf = self.start()
        self.now += 120
        self.assertEqual(self.callback(state, csrf)["status"], 403)
        self.assertEqual(self.calls, 0)

    def test_strict_verifier_response_and_challenge_not_cleared(self):
        for changed in [{"action": "challenge"}, {"action": "block"}, {"action": "review_block"},
                        {"action": "observe"}, {"audience": "other"}, {"nonce": "f" * 64},
                        {"ua_sha256": "0" * 64}, {"expires_at": self.now},
                        {"expires_at": self.now + 10000}, {"expires_at": True}, {"policy_version": ""}]:
            with self.subTest(changed=changed):
                state, csrf = self.start()
                self.changes = changed
                response = self.callback(state, csrf)
                self.assertEqual(response["status"], 403)
                self.assertNotIn(b"set-cookie", [k for k, _ in response["headers"]])

    def test_observe_requires_explicit_policy(self):
        cfg = replace(self.cfg, allow_observe=True)
        self.gate = Gate(cfg, self.redeem, lambda: self.now)
        self.changes = {"action": "observe"}
        jar = self.authorized_cookie()
        self.assertEqual(self.request(jar=jar)["status"], 204)
        strict = Gate(self.cfg, self.redeem, lambda: self.now)
        self.assertEqual(self.request(jar=jar, app=strict)["status"], 401)

    def test_passed_second_step_clears(self):
        for action in ("pow", "turnstile"):
            with self.subTest(action=action):
                self.changes = {"action": action}
                jar = self.authorized_cookie()
                self.assertEqual(self.request(jar=jar)["status"], 204)

    def test_unavailable_verifier_consumes_flow_and_never_clears(self):
        state, csrf = self.start()
        def unavailable(*_):
            raise Rejected("Verifier unavailable")
        self.gate.redeem = unavailable
        self.assertEqual(self.callback(state, csrf)["status"], 403)
        self.gate.redeem = self.redeem
        self.assertEqual(self.callback(state, csrf)["status"], 403)
        self.assertEqual(self.calls, 0)

    def test_damaged_store_fails_closed_but_valid_cookie_remains_valid(self):
        jar = self.authorized_cookie()
        with sqlite3.connect(self.cfg.db_path) as db:
            db.execute("DROP TABLE transactions")
        self.assertEqual(self.request(mode="start")["status"], 503)
        self.assertEqual(self.request(jar=jar)["status"], 204)

    def test_tampered_cookie_wrong_audience_and_policy_epoch(self):
        jar = self.authorized_cookie()
        _, value = jar.split("=", 1)
        self.assertEqual(self.request(jar=CLEARANCE + "=" + value[:-3] + "abc")["status"], 401)
        data = open_compact(self.cfg.cookie_keys, COOKIE_DOMAIN, value)
        data["audience"] = "other"
        wrong = compact(self.cfg.cookie_keys[0], COOKIE_DOMAIN, data)
        self.assertEqual(self.request(jar=CLEARANCE + "=" + wrong)["status"], 401)
        updated = Gate(replace(self.cfg, policy_epoch="guard-v2"), self.redeem, lambda: self.now)
        self.assertEqual(self.request(jar=jar, app=updated)["status"], 401)

    def test_cookie_key_rotation(self):
        jar = self.authorized_cookie()
        new_key = secrets.token_bytes(32)
        rotating = Gate(replace(self.cfg, cookie_keys=(new_key, self.cfg.cookie_keys[0])), self.redeem, lambda: self.now)
        self.assertEqual(self.request(jar=jar, app=rotating)["status"], 204)
        retired = Gate(replace(self.cfg, cookie_keys=(new_key,)), self.redeem, lambda: self.now)
        self.assertEqual(self.request(jar=jar, app=retired)["status"], 401)

    def test_different_hmac_domains_are_not_interchangeable(self):
        token = compact(self.cfg.shared_key, AUTHORIZE_DOMAIN, {"audience": "test"})
        with self.assertRaises(Rejected):
            open_compact((self.cfg.shared_key,), REDEEM_DOMAIN, token)

    def test_python_rust_shared_protocol_vectors(self):
        vector = json.loads((Path(__file__).resolve().parents[2] / "connguard/tests/fixtures/guard_protocol.json").read_text())
        key = bytes.fromhex(vector["key_hex"])
        for label, domain in [("authorize", AUTHORIZE_DOMAIN), ("redeem", REDEEM_DOMAIN)]:
            self.assertEqual(compact(key, domain, vector[label + "_claims"]), vector[label + "_token"])
            self.assertEqual(open_compact((key,), domain, vector[label + "_token"]), vector[label + "_claims"])

    def test_never_redirects_post_or_fetch_or_prefetch(self):
        for headers in [{"x-original-method": "POST"}, {"accept": "application/json"},
                        {"sec-fetch-dest": "empty"}, {"sec-purpose": "prefetch"}]:
            with self.subTest(headers=headers):
                result = self.request(mode="start", headers=headers)
                self.assertEqual(result["status"], 401)
                self.assertNotIn(b"location", [k for k, _ in result["headers"]])
        self.assertEqual(self.request(mode="start", method="POST")["status"], 405)

    def test_return_paths_reject_open_redirect_and_encoded_controls(self):
        for path in ["https://evil.test/", "//evil.test", "/\\evil.test", "/%2fevil.test", "/%252fevil.test",
                     "/%5cevil", "/%0d%0aLocation:evil", "/a/../__connguard/callback", "/./ok",
                     "/__connguard/start", "/%5f_connguard/callback", "/x#frag", "/x\x00"]:
            with self.subTest(path=path), self.assertRaises(Rejected):
                safe_return_path(path)
        self.assertEqual(safe_return_path("/account?page=1&item=a%20b"), "/account?page=1&item=a%20b")

    def test_direct_nonlocal_or_wrong_host_and_duplicate_cookie_denied(self):
        self.assertEqual(self.request(peer="203.0.113.1")["status"], 403)
        self.assertEqual(self.request(headers={"host": "evil.test"})["status"], 403)
        self.assertEqual(self.request(jar=f"{CLEARANCE}=a; {CLEARANCE}=b")["status"], 403)

    def test_callback_query_duplicates_and_extra_fields(self):
        for query in ["state=" + "a" * 64 + "&state=" + "b" * 64 + "&code=" + "c" * 64,
                      "state=a&code=b&action=clean", "state=a&code=b"]:
            self.assertEqual(self.request(mode="callback", query=query)["status"], 403)

    def test_rate_limit_fails_closed_and_a_full_store_makes_room(self):
        self.gate = Gate(replace(self.cfg, starts_per_minute=2), self.redeem, lambda: self.now)
        self.start(); self.start()
        self.assertEqual(self.request(mode="start")["status"], 403)
        self.now += 61
        self.start()
        self.gate = Gate(replace(self.cfg, max_transactions=3), self.redeem, lambda: self.now)
        for _ in range(5):
            self.start()
        with self.gate.store.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM transactions").fetchone()[0], 3)

    def test_one_ipv6_site_cannot_lock_the_others_out(self):
        self.gate = Gate(replace(self.cfg, starts_per_minute=2, max_transactions=150), self.redeem, lambda: self.now)
        for i in range(120):
            result = self.request(mode="start", headers={"x-cg-client-ip": f"2001:db8:1:{i:x}::1"})
            self.assertEqual(result["status"], 303 if i < 100 else 403, i)
        self.start()

    def test_an_ipv6_subscriber_is_counted_as_one(self):
        self.gate = Gate(replace(self.cfg, starts_per_minute=2), self.redeem, lambda: self.now)
        for address, status in [("2001:db8:1:2::1", 303), ("2001:db8:1:2:ffff::9", 303), ("2001:db8:1:2::3", 403),
                                ("2001:db8:1:3::1", 303),
                                ("::ffff:192.0.2.1", 303), ("192.0.2.1", 303), ("192.0.2.1", 403),
                                ("::ffff:192.0.2.2", 303)]:
            result = self.request(mode="start", headers={"x-cg-client-ip": address})
            self.assertEqual(result["status"], status, address)

    def test_responses_are_not_cacheable(self):
        for mode in ("auth", "start", "callback"):
            result = self.request(mode=mode)
            self.assertIn("no-store", self.header(result, "cache-control"))
            self.assertEqual(self.header(result, "referrer-policy"), "no-referrer")

    def test_public_start_resumes_valid_selected_get(self):
        result = self.request(mode="start", query=urlencode({"return": "/products?a=1"}),
                              headers={"x-original-uri": "/__connguard/start?return=%2Fproducts%3Fa%3D1"})
        self.assertEqual(result["status"], 303)
        result = self.request(mode="start", query=urlencode({"return": "//evil.test"}),
                              headers={"x-original-uri": "/__connguard/start"})
        self.assertEqual(result["status"], 403)


if __name__ == "__main__":
    unittest.main()
