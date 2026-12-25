"""Homepage verdict rendering in a real headless Chrome.

The page, its CSP, home-stage.js and botguard-probe.js are the served
files; the probe really runs (WebRTC, OPFS/FROST timing, honeypot tiles,
WebSocket attempt) and the stage really fires at the flag and the device.
Only the two scorers' answers are scripted, with latencies under which the
later one could repaint a red verdict yellow. Run: python3 -m unittest discover
-s tests/browser
"""

import json
import time
import unittest

from harness import FINISHED, RECORDER, HomepageAssertions, launch, rgb, run_homepage
from stub_site import MESSAGES, StubSite, me_verdict, observation, reply, server_signals

# v21 starts after POST /me returns; give it a visible lag.
V21_LAG = 0.4
# The row names of the dossier's device list.
DEVICE_ROWS = "JSON.stringify([...document.querySelectorAll('#cg-rv-device-list dt')].map((dt) => dt.textContent))"


def host_candidates(addresses):
    """An init script whose RTCPeerConnection gathers these plain host candidates."""
    lines = json.dumps([f"candidate:1 1 udp 2122260223 {a} 54321 typ host generation 0" for a in addresses])
    return """
(() => {
  const lines = %s;
  function Fake() { this.onicecandidate = null; }
  Fake.prototype.createDataChannel = function () { return {}; };
  Fake.prototype.createOffer = function () { return Promise.resolve({ type: "offer", sdp: "" }); };
  Fake.prototype.setLocalDescription = function () {
    setTimeout(() => {
      for (const c of lines) this.onicecandidate({ candidate: { candidate: c } });
      this.onicecandidate({ candidate: null });
    }, 0);
    return Promise.resolve();
  };
  Fake.prototype.close = function () {};
  window.RTCPeerConnection = Fake;
})();
""" % lines


def message(code, scorer="me"):
    m = MESSAGES[code]
    return m[scorer] if isinstance(m, dict) else m


class HomepageVerdict(HomepageAssertions, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.browser = launch()

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()

    def render(self, **scenario):
        with StubSite(scenario) as site:
            state = run_homepage(self.browser, site.url)
        self.addCleanup(state["page"].close)
        return state

    def test_stronger_me_verdict_is_not_replaced_by_the_later_v21_answer(self):
        # /me says block (red), v21 says allow_log (yellow) 0.4 s later. The
        # page must settle on block and never show yellow.
        state = self.render(
            me_post=reply(me_verdict(98, "block", ["automation.headless_hint", "network.datacenter",
                                                   "protocol.http3", "consistency.os_user_agent",
                                                   "protocol.content_type", "unclassified.shared"])),
            observation=reply(observation(51, "allow_log", ["protocol.http3", "network.datacenter",
                                                            "protocol.content_type", "unclassified.shared",
                                                            "unclassified.v21_only"]), delay=V21_LAG),
        )
        self.assertEqual(self.verdict(state), ("BLOCK", "bad"))
        severity = self.assert_painted_once(state)
        self.assert_severity_colour(state, severity, "bad")
        texts = [r["text"] for r in state["rows"]]
        # Union of both scorers. A finding both report shows once: by code (HTTP/3,
        # content type), or by text when it has none; uncoded ones are not merged.
        self.assertEqual(sum("HTTP/3" in t for t in texts), 1, texts)
        for code in ("protocol.content_type", "unclassified.shared", "unclassified.v21_only"):
            self.assertEqual(texts.count(message(code)), 1, (code, texts))
        self.assertEqual(state["tiers"]["tier-usual"]["text"], "98%")
        self.assertEqual(state["tiers"]["tier-usual"]["color"], rgb(state["palette"]["bad"]))

    def test_more_severe_v21_verdict_wins_over_a_milder_me(self):
        state = self.render(
            me_post=reply(me_verdict(33, "observe", ["protocol.http3", "network.datacenter"])),
            observation=reply(observation(65, "challenge", ["protocol.http3", "network.datacenter",
                                                            "consistency.locale"]), delay=V21_LAG),
        )
        self.assertEqual(self.verdict(state), ("CHALLENGE", "bad"))
        self.assert_painted_once(state)
        self.assertEqual(self.segment(state, "IP region"), ("IP region DE", "warn"))
        self.assertIn(message("consistency.locale"), [r["text"] for r in state["rows"]])
        # v21's own cut-offs colour the tiers: 65 ≥ 60 is red.
        self.assertEqual(state["tiers"]["tier-usual"]["color"], rgb(state["palette"]["bad"]))

    def test_v21_alone_raises_the_page_to_challenge_never_to_block(self):
        # v21's review_block (two modalities, no decoys or request timing)
        # cannot override the /me decision; it still lifts a milder /me to
        # challenge.
        state = self.render(
            me_post=reply(me_verdict(33, "observe", ["protocol.http3", "network.datacenter"])),
            observation=reply(observation(88, "review_block", ["protocol.http3", "network.datacenter",
                                                               "consistency.locale"]), delay=V21_LAG),
        )
        self.assertEqual(self.verdict(state), ("CHALLENGE", "bad"))
        self.assert_painted_once(state)
        self.assertIn(message("consistency.locale"), [r["text"] for r in state["rows"]])

    def test_vpn_visitor_is_allowed_and_its_anonymity_is_shown_beside_the_verdict(self):
        # Anonymity is reported, not scored as a bot: the verdict stays ALLOW, the
        # summary names what hides the origin, and those findings take no damage.
        state = self.render(
            me_post=reply(me_verdict(1, "clean", ["network.vpn_proxy", "network.datacenter"],
                                     anonymity=45, flags=("VPN", "datacenter"))),
            observation=reply(observation(1, "allow", []), delay=V21_LAG),
        )
        self.assertEqual(self.verdict(state), ("ALLOW", "ok"))
        self.assertEqual(self.segment(state, "anonymity"), ("anonymity 45 · VPN, datacenter", "warn"))
        rows = self.visible_findings(state)
        self.assertEqual(len(rows), 2, rows)
        page = state["page"]
        values = page.evaluate("[...document.querySelectorAll('#cg-findings li .val')].map(e => e.textContent)")
        self.assertTrue(all("anonymity" in v for v in values), values)
        damage = page.evaluate("[...document.querySelectorAll('#cg-findings li .dmg')].map(e => e.textContent)")
        self.assertTrue(all(d in ("0", "+0", "→") for d in damage), damage)

    def test_a_hop_turns_the_stage_into_a_chain_and_takes_its_findings(self):
        # A VPN the verdict names re-lays the stage flag - server - device, and
        # the evidence about the hop hits its server. Latency alone names no
        # hop (a roaming SIM is routed home the same way): the stage stays.
        vpn = me_verdict(1, "clean", ["network.vpn_proxy", "network.datacenter"],
                         anonymity=45, flags=("VPN", "datacenter"))
        page = self.render(me_post=reply(vpn),
                           observation=reply(observation(1, "allow", []), delay=V21_LAG))["page"]
        stage = page.evaluate("JSON.stringify({route: document.getElementById('cg-scene').dataset.route,"
                              " tags: [...document.querySelectorAll('#cg-findings .tag')].map(t => t.textContent),"
                              " legend: !document.getElementById('cg-legend-net').hidden,"
                              " by: document.getElementById('cg-cap-country-by').textContent})")
        self.assertEqual(json.loads(stage), {"route": "VPN", "tags": ["NET", "NET"], "legend": True,
                                             "by": "by IP · via VPN"})
        rtt = me_verdict(1, "clean", ["network.geo_rtt"], anonymity=30, flags=("tunnel latency",))
        page = self.render(me_post=reply(rtt),
                           observation=reply(observation(1, "allow", []), delay=V21_LAG))["page"]
        stage = page.evaluate("JSON.stringify({route: document.getElementById('cg-scene').dataset.route,"
                              " tags: [...document.querySelectorAll('#cg-findings .tag')].map(t => t.textContent),"
                              " legend: !document.getElementById('cg-legend-net').hidden})")
        self.assertEqual(json.loads(stage), {"route": "direct", "tags": ["GEO"], "legend": False})
        # One leak names no hop either: a direct ISP user's resolver may sit
        # abroad. Two do.
        for codes, flags, route in [(["network.dns"], ("DNS leak",), "direct"),
                                    (["network.dns", "network.udp_egress"], ("DNS leak", "UDP leak"), "VPN / PROXY")]:
            leak = me_verdict(1, "clean", codes, anonymity=15, flags=flags)
            page = self.render(me_post=reply(leak),
                               observation=reply(observation(1, "allow", []), delay=V21_LAG))["page"]
            self.assertEqual(page.evaluate("document.getElementById('cg-scene').dataset.route"), route, codes)

    def test_the_stage_draws_the_roaming_the_server_names(self):
        # A UAE SIM roaming in Czechia, home-routed: /me names the visited
        # country, the stage draws its tower. The same findings without it
        # stay direct, and a VPN beside it (seen by v21) wins.
        def stage(roaming, v21=()):
            verdict = me_verdict(1, "clean", ["network.geo_rtt", "consistency.locale", "network.geo_rtt_timezone"],
                                 anonymity=52, flags=("tunnel latency", "locale mismatch"))
            verdict["roaming"] = roaming
            verdict["server"].update(geo_cc="AE", asn=15802, asn_org="Emirates Integrated Telecommunications")
            seen = observation(1, "allow", [])
            seen["risk"]["anonymity_flags"] = list(v21)
            page = self.render(me_post=reply(verdict), observation=reply(seen, delay=V21_LAG), geo_cc="AE")["page"]
            return json.loads(page.evaluate(
                "JSON.stringify({route: document.getElementById('cg-scene').dataset.route,"
                " by: document.getElementById('cg-cap-country-by').textContent,"
                " tags: [...document.querySelectorAll('#cg-findings .tag')].map(t => t.textContent)})"))

        self.assertEqual(stage("CZ"), {"route": "ROAMING", "by": "by IP · roaming in Czechia",
                                       "tags": ["NET", "GEO", "NET"]})
        self.assertEqual(stage(None), {"route": "direct", "by": "by IP", "tags": ["GEO", "GEO", "GEO"]})
        self.assertEqual(stage("CZ", ("VPN",))["route"], "VPN")

    def test_chrome_without_http3_alone_is_allowed_and_explained(self):
        state = self.render(
            me_post=reply(me_verdict(8, "clean", ["coverage.os_fingerprint_missing", "protocol.http3"])),
            observation=reply(observation(8, "allow", ["protocol.http3"]), delay=V21_LAG),
        )
        self.assertEqual(self.verdict(state), ("ALLOW", "ok"))
        self.assertEqual(self.segment(state, "HTTP/"), ("HTTP/2 · no HTTP/3", "warn"))
        rows = self.visible_findings(state)
        self.assertEqual([r["text"] for r in rows], [message("protocol.http3")])
        self.assertNotIn("crit", rows[0]["cls"].split())  # soft signal, amber
        self.assertTrue(state["note"].startswith("Soft signals only"), state["note"])
        self.assertNotIn(message("coverage.os_fingerprint_missing"), json.dumps(state["rows"]))
        severity = self.assert_painted_once(state)
        self.assert_severity_colour(state, severity, "ok")
        # The probe tells the visitor what it is doing before the verdict.
        stages = [e["text"] for e in state["rec"]["timeline"] if not e["complete"]]
        for step in ("network checks", "storage timing", "scoring"):
            self.assertTrue(any(t.endswith(step) for t in stages), (step, stages))

    def test_clean_http3_visit_shows_no_findings(self):
        state = self.render(
            me_post=reply(me_verdict(1, "clean", ["coverage.os_fingerprint_missing"], protocol="h3")),
            observation=reply(observation(0, "allow", []), delay=V21_LAG),
        )
        self.assertEqual(self.verdict(state), ("ALLOW", "ok"))
        self.assertEqual(self.segment(state, "HTTP/"), ("HTTP/3", "ok"))
        self.assertFalse(state["findingsShown"], state["rows"])
        self.assertNotIn("not captured", state["summary"])

    def test_two_captured_ws_handshakes_show_as_a_range(self):
        # One of the three /ws handshakes was not captured: no median, and the
        # two that were are what the scorers judge, so the line shows both.
        verdict = me_verdict(1, "clean", ["coverage.os_fingerprint_missing"], protocol="h3")
        verdict["server"].update({"ws_tcp_rtt_ms": None, "ws_tcp_pair_ms": [214.4, 230.0]})
        state = self.render(
            me_post=reply(verdict),
            observation=reply(observation(0, "allow", []), delay=V21_LAG),
        )
        rtts = state["page"].evaluate("document.getElementById('cg-rtts').textContent")
        self.assertIn("TCP 214–230 ms (2 of 3 connections)", rtts)
        self.assertNotIn("fallback", rtts)

    def test_a_later_answer_keeps_the_verdicts_quic_rtt(self):
        # GET /me and a live re-POST never read the QUIC RTT (h3_server), and
        # without a TCP SYN the probe asks GET /me again 1 s after the verdict.
        # The line keeps the QUIC RTT the verdict judged rather than drop to the
        # per-IP fallback, which may be a CGNAT neighbour's.
        h3 = {"tcp_sig": None, "rtt_ms": 1140.0, "rtt_exact": False, "ws_tcp_rtt_ms": None}
        verdict = me_verdict(1, "clean", ["coverage.os_fingerprint_missing"], protocol="h3")
        verdict["server"].update(h3, quic_rtt_ms=[214.3, 216.0])
        later = server_signals("h3")
        later.update(h3, ws_rtt_valid=False)
        with StubSite({"me_get": reply({"score": 1, "server": later}), "me_post": reply(verdict),
                       "observation": reply(observation(0, "allow", []), delay=V21_LAG)}) as site:
            state = run_homepage(self.browser, site.url)
            self.addCleanup(state["page"].close)
            posted = site.requests.index(next(r for r in site.requests if r[:2] == ("POST", "/me")))
            deadline = time.time() + 10
            while ("GET", "/me") not in site.requests[posted:]:
                self.assertLess(time.time(), deadline, "no GET /me after the verdict")
                time.sleep(0.1)
            time.sleep(0.5)  # its answer rendered
            rtts = state["page"].evaluate("document.getElementById('cg-rtts').textContent")
        self.assertIn("QUIC 214 ms (this connection)", rtts)
        self.assertNotIn("fallback", rtts)

    def test_colour_follows_the_action_not_a_separate_score_cutoff(self):
        # /me 55 is "challenge", although below v21's cut-off of 60.
        state = self.render(
            me_post=reply(me_verdict(55, "challenge", ["network.datacenter", "network.geo_rtt", "network.mtu"])),
            observation=reply(observation(20, "allow", ["network.mtu"]), delay=V21_LAG),
        )
        self.assertEqual(self.verdict(state), ("CHALLENGE", "bad"))
        severity = self.assert_painted_once(state)
        self.assert_severity_colour(state, severity, "bad")
        self.assertEqual(state["tiers"]["tier-usual"]["color"], rgb(state["palette"]["bad"]))
        for row in self.visible_findings(state):
            self.assertNotIn("crit", row["cls"].split(), row)  # network signals are soft
            self.assertEqual(row["target"], "GEO", row)  # and they hit the flag

    def test_failed_observation_falls_back_to_the_me_verdict(self):
        state = self.render(
            me_post=reply(me_verdict(40, "observe", ["network.datacenter", "protocol.http3"])),
            observation=reply({"error": "unavailable"}, status=500, delay=V21_LAG),
        )
        self.assertEqual(self.verdict(state), ("OBSERVE", "warn"))
        self.assert_painted_once(state)

    def test_disabled_telemetry_observation_is_not_a_verdict(self):
        state = self.render(
            me_post=reply(me_verdict(33, "observe", ["network.datacenter"])),
            observation=reply({"telemetry_disabled": True}),
        )
        self.assertEqual(self.verdict(state), ("OBSERVE", "warn"))

    def test_both_scorers_failing_says_so(self):
        state = self.render(
            me_post=reply({"error": "boom"}, status=500),
            observation=reply({"error": "boom"}, status=500),
        )
        self.assertFalse(state["complete"])
        self.assertEqual(state["summary"], "Connection analysis unavailable — reload to retry")
        self.assertFalse(state["findingsShown"])

    def test_tells_lead_and_every_finding_is_listed(self):
        codes = ["network.datacenter", "network.geo_rtt", "network.mtu", "protocol.http3",
                 "automation.webdriver", "automation.headless_hint", "consistency.os_user_agent"]
        state = self.render(
            me_post=reply(me_verdict(100, "block", codes)),
            observation=reply(observation(70, "challenge", ["automation.webdriver"]), delay=V21_LAG),
        )
        rows = self.visible_findings(state)
        self.assertEqual(len(rows), 7)
        self.assertEqual(["crit" in r["cls"].split() for r in rows], [True] * 3 + [False] * 4)
        # Spoof/automation evidence hits the device, where-you-are evidence the flag.
        self.assertEqual([r["target"] for r in rows], ["DEV"] * 3 + ["GEO"] * 3 + ["DEV"])

    def stage_run(self, scenario, until, timezone=None, accept_language=None):
        """Load the page and wait for a stage state, not just the verdict."""
        with StubSite(scenario) as site:
            page = self.browser.page(init_script=RECORDER)
            self.addCleanup(page.close)
            if timezone:
                page.send("Emulation.setTimezoneOverride", {"timezoneId": timezone})
            if accept_language:
                page.send("Emulation.setUserAgentOverride",
                          {"userAgent": page.evaluate("navigator.userAgent"), "acceptLanguage": accept_language})
            page.goto(site.url)
            # The page may not have parsed yet; a missing element is "not yet".
            page.wait_for(f"(() => {{ try {{ return !!({until}); }} catch (e) {{ return false; }} }})()", timeout=60)
            return page

    def test_past_the_reveal_line_the_mask_comes_off(self):
        # Risk 94 > 80: every shot lands, the dossier opens, and a glitch burst
        # shows where the browser points (here: its Moscow timezone) through the
        # flag for a moment. The damage the shots left is never undone.
        page = self.stage_run(
            {"geo_cc": "DE",
             "me_post": reply(me_verdict(94, "block", ["automation.webdriver", "network.datacenter"])),
             "observation": reply(observation(70, "challenge", []), delay=V21_LAG)},
            "!document.getElementById('cg-reveal').hidden",
            timezone="Europe/Moscow")
        snap = """JSON.stringify({
          glitch: document.getElementById('cg-scene').dataset.glitch,
          hits: document.getElementById('cg-scene').dataset.hits,
          country: document.getElementById('cg-cap-country').textContent,
          by: document.getElementById('cg-cap-country-by').textContent,
          meter: document.getElementById('cg-meter-val').textContent,
          act: document.getElementById('cg-meter-act').textContent,
          states: [...document.querySelectorAll('#cg-findings .sig')].map((e) => e.dataset.state),
          shares: [...document.querySelectorAll('#cg-findings .dmg')].map((e) => e.textContent),
        })"""
        state = json.loads(page.evaluate(snap))
        self.assertEqual(state["glitch"], "1")
        self.assertEqual((state["country"], state["by"]), ("Germany", "by IP · probably Russia"))
        self.assertEqual((state["meter"], state["act"]), ("94%", "BLOCK"))
        self.assertEqual(state["states"], ["hit", "hit"])
        # Shares add up to the automation score; the datacenter is anonymity and
        # takes none of it.
        self.assertEqual(state["shares"], ["+94", "+0"])
        # The burst lasts seconds, not for good, and leaves the damage in place.
        page.wait_for("document.getElementById('cg-scene').dataset.glitch === '0'", timeout=5)
        self.assertEqual(json.loads(page.evaluate(snap))["hits"], "2")
        time.sleep(1)  # let the dossier finish decoding
        where = page.evaluate("document.getElementById('cg-rv-where').querySelector('.sr').textContent")
        tz_row = page.evaluate("""[...document.querySelectorAll('#cg-rv-where-list dt')]
          .find((dt) => dt.textContent === 'Timezone').nextElementSibling.textContent""")
        self.assertEqual(where, "Russia")
        self.assertIn("Europe/Moscow → Russia", tz_row)
        self.assertIn("TCP/IP stack", json.loads(page.evaluate(DEVICE_ROWS)))

    def test_the_origin_stays_within_the_round_trips_reach(self):
        # A UAE clock behind an Austrian VPN exit. The 64 ms left past Austria's floor cannot reach the UAE, so the dossier does not
        # name it.
        verdict = me_verdict(94, "block", ["automation.webdriver", "network.datacenter"])
        verdict["server"].update({"geo_cc": "AT", "ws_tcp_rtt_ms": 173.0, "rtt_budget": {
            "exit_cc": "AT", "rtt_ms": 174.0, "rtt_source": "app", "exit_floor_ms": 110,
            "budget_ms": 64.0, "out_of_reach": ["AE", "AU", "JP"]}})
        rows = """JSON.stringify(Object.fromEntries([...document.querySelectorAll('#cg-rv-where-list dt')]
          .map((dt) => [dt.textContent, dt.nextElementSibling.querySelector('.sr').textContent])))"""
        reveal = """JSON.stringify({
          where: document.getElementById('cg-rv-where').querySelector('.sr').textContent,
          conf: document.querySelector('#cg-rv-where .rv-conf').textContent,
          by: document.getElementById('cg-cap-country-by').textContent})"""
        near = {"where": "Austria", "conf": "near the exit; device timezone set to Asia/Dubai",
                "by": "by IP · near the exit"}
        # Nothing else points anywhere, and a browser language within reach
        # (the United States from Vienna by light in fiber, or Czechia) says
        # where a person is from, not where they are: near the exit.
        for accept_language, want in (("en", near), ("en-US,en", near), ("cs-CZ,cs", near)):
            page = self.stage_run(
                {"geo_cc": "AT", "me_post": reply(verdict),
                 "observation": reply(observation(70, "challenge", []), delay=V21_LAG)},
                "!document.getElementById('cg-reveal').hidden",
                timezone="Asia/Dubai", accept_language=accept_language)
            time.sleep(1)  # let the dossier finish decoding
            self.assertEqual(json.loads(page.evaluate(reveal)), want)
            where = json.loads(page.evaluate(rows))
            self.assertEqual(where["Timezone"], "Asia/Dubai → United Arab Emirates · out of round-trip reach")
            # The budget's own round trip, the app's, beside the handshake's.
            self.assertEqual(where["Round trip"],
                             "173 ms to our server · 174 ms app round trip, 64 ms beyond Austria's fastest")

    def test_the_dossier_shows_only_this_connections_own_stack(self):
        # fp_exact false: the label is the per-IP fallback, which may be a
        # CGNAT neighbour's stack and MTU, so the dossier leaves it out.
        verdict = me_verdict(94, "block", ["automation.webdriver", "network.datacenter"])
        verdict["server"].update({"fp_exact": False, "p0f_label": "UNIX_OK"})
        page = self.stage_run(
            {"me_post": reply(verdict), "observation": reply(observation(70, "challenge", []), delay=V21_LAG)},
            "!document.getElementById('cg-reveal').hidden")
        time.sleep(1)  # let the dossier finish decoding
        rows = json.loads(page.evaluate(DEVICE_ROWS))
        self.assertIn("Screen", rows)
        self.assertNotIn("TCP/IP stack", rows)

    def test_a_phones_carrier_nat_address_is_local_not_another_ip(self):
        # A browser without mDNS host names on a mobile interface numbered from
        # RFC 6598 (100.64.0.0/10) or 192.0.0.0/24 (a 464XLAT CLAT's 192.0.0.4).
        # Neither is an egress: the probe lists them as local, so the dossier
        # does not call them another address than the connection's. 100.128.0.1
        # is past the /10.
        verdict = me_verdict(94, "block", ["automation.webdriver", "network.datacenter"])
        rows = """JSON.stringify([...document.querySelectorAll('#cg-rv-where-list dt')]
          .filter((dt) => dt.textContent === 'WebRTC').map((dt) => [dt.nextElementSibling.querySelector('.sr').textContent,
                                                                   dt.nextElementSibling.className]))"""
        for host, local, public, row in (
                (["100.64.5.6", "192.0.0.4"], ["100.64.5.6", "192.0.0.4"], [],
                 ["local 100.64.5.6, 192.0.0.4", ""]),
                (["100.127.255.254"], ["100.127.255.254"], [], ["local 100.127.255.254", ""]),
                (["100.128.0.1"], [], ["100.128.0.1"], ["100.128.0.1 ≠ connection IP", "hot"])):
            with self.subTest(host=host), StubSite(
                    {"me_post": reply(verdict),
                     "observation": reply(observation(70, "challenge", []), delay=V21_LAG)}) as site:
                page = self.browser.page(init_script=RECORDER + host_candidates(host))
                self.addCleanup(page.close)
                page.goto(site.url)
                page.wait_for("(() => { try { return !document.getElementById('cg-reveal').hidden; }"
                              " catch (e) { return false; } })()", timeout=60)
                me = next(json.loads(r[2]) for r in site.requests if r[:2] == ("POST", "/me"))
                self.assertEqual((me["webrtc"]["local_ips"], me["webrtc"]["public_ips"]), (local, public))
                time.sleep(1)  # let the dossier finish decoding
                self.assertEqual(json.loads(page.evaluate(rows)), [row])

    def test_the_dossier_round_trip_follows_the_scorers_rtt_ladder(self):
        # Over h3 rtt_ms is the per-IP fallback (here a CGNAT neighbour's 1140 ms):
        # the two captured /ws handshakes win, then the QUIC connection's own RTT,
        # and without either it says fallback.
        row = """[...document.querySelectorAll('#cg-rv-where-list dt')]
          .find((dt) => dt.textContent === 'Round trip').nextElementSibling.querySelector('.sr').textContent"""
        for ws, want in (({"ws_tcp_pair_ms": [214.4, 230.0]}, "214–230 ms to our server"),
                         ({"ws_tcp_pair_ms": None, "quic_rtt_ms": [214.3, 216.0]},
                          "214 ms to our server (QUIC)"),
                         ({"ws_tcp_pair_ms": None}, "1140 ms to our server (fallback)")):
            verdict = me_verdict(94, "block", ["automation.webdriver", "network.datacenter"], protocol="h3")
            verdict["server"].update({"rtt_ms": 1140.0, "rtt_exact": False, "ws_tcp_rtt_ms": None, **ws})
            page = self.stage_run(
                {"me_post": reply(verdict), "observation": reply(observation(70, "challenge", []), delay=V21_LAG)},
                "!document.getElementById('cg-reveal').hidden")
            self.assertEqual(page.evaluate(row), want)

    def greeting(self, accept_language):
        page = self.browser.page(init_script=RECORDER)
        self.addCleanup(page.close)
        ua = page.evaluate("navigator.userAgent")
        page.send("Emulation.setUserAgentOverride",
                  {"userAgent": ua, "acceptLanguage": accept_language})
        with StubSite({"me_post": reply(me_verdict(1, "clean", [])),
                       "observation": reply(observation(1, "allow", []))}) as site:
            page.goto(site.url)
            page.wait_for(FINISHED)
            return json.loads(page.evaluate("""JSON.stringify((() => {
              const b = document.getElementById("cg-hello"), r = b.getBoundingClientRect(),
                    c = document.getElementById("cg-scene").getBoundingClientRect();
              return {text: b.textContent, lang: b.lang, hidden: b.hidden,
                      inside: r.left >= c.left && r.right <= c.right && r.top >= c.top && r.bottom <= c.bottom,
                      size: [r.width, r.height]};
            })())"""))

    def test_the_device_greets_the_visitor_in_their_language(self):
        # The language is not scored (where a person is from, not where they
        # are); the device says hello in it, beside the device, on screen.
        hello = self.greeting("ru-RU,ru")
        self.assertEqual((hello["text"], hello["lang"], hello["hidden"]), ("Привет!", "ru-RU", False))
        self.assertTrue(hello["inside"], hello)
        self.assertGreater(hello["size"][0], 20, hello)
        # The first listed language with a greeting; English when none has one.
        self.assertEqual(self.greeting("xx-YY,id")["text"], "Halo!")
        self.assertEqual(self.greeting("xx-YY")["text"], "Hello!")

    def test_under_the_reveal_line_the_flag_stays(self):
        page = self.stage_run(
            {"geo_cc": "SK",
             "me_post": reply(me_verdict(55, "challenge", ["network.datacenter"])),
             "observation": reply(observation(20, "allow", []), delay=V21_LAG)},
            "document.getElementById('cg-meter').getAttribute('data-final') === 'bad'",
            timezone="Europe/Moscow")
        time.sleep(1.5)  # the reveal would start 0.9 s after the last shot
        self.assertTrue(page.evaluate("document.getElementById('cg-reveal').hidden"))
        self.assertEqual(page.evaluate("document.getElementById('cg-cap-country').textContent"), "Slovakia")


if __name__ == "__main__":
    unittest.main()
