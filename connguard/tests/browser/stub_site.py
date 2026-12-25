"""The real homepage, stage and probe scripts, fonts and logo from static-web/,
with the decoy markup honeypot.rs generates (decoys.json), served with the
homepage's CSP, while /me and /api/fp/observation answer from a scripted
scenario (status, body, delay). Lets a real browser run the real renderer
against verdicts the server only produces for bots.
"""

import http.server
import json
import os
import re
import struct
import sys
import threading
import time

CRATE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STATIC = os.path.join(CRATE, "static-web")
# Written by the `decoy_fixture_matches_the_generator` test in honeypot.rs.
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "decoys.json")) as _f:
    DECOYS = json.load(_f)
TOKEN = DECOYS["token"]


def tile_bmp(width=2, height=2):
    """A small 24-bit BMP, like the generated noise tiles."""
    stride = (width * 3 + 3) // 4 * 4
    pixels = bytes(stride * height)
    header = struct.pack("<2sIHHI", b"BM", 54 + len(pixels), 0, 0, 54)
    info = struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(pixels), 2835, 2835, 0, 0)
    return header + info + pixels


def production_csp():
    """BOT_HOME_CSP exactly as web_service.rs sends it."""
    src = open(os.path.join(CRATE, "src", "web_service.rs")).read()
    body = re.search(r'const BOT_HOME_CSP: &str = "(.*?)";', src, re.S).group(1)
    return re.sub(r"\\\n", "", body)


def site_risk(score):
    """bot_score::contextual_site_risk."""
    def adjusted(weight):
        return min(100, score + (score * (100 - score) * weight + 5000) // 10000)
    return {"usual": score, "government": adjusted(35), "financial": adjusted(60)}


# Server wording for each code, so the page renders what visitors really see.
MESSAGES = {
    "protocol.http3": "Browser UA did not switch to HTTP/3 on this page (UDP/443 blocked on the network, QUIC turned off in the browser, or a proxy in between)",
    "coverage.os_fingerprint_missing": "OS fingerprint not captured",
    "network.datacenter": "Browser UA on a datacenter/hosting IP (Example Hosting Ltd)",
    "consistency.os_user_agent": "UA claims Windows but TCP/IP stack is non-Windows (spoofed UA)",
    "automation.webdriver": {"me": "navigator.webdriver = true (automation)",
                             "v21": "navigator.webdriver = true"},
    "automation.headless_hint": "Headless hints: no_plugins, missing_chrome_obj",
    "behavior.asset_honeypot": "Fetched 0 tracked page images (server-verified: a scraper, or a browser with images turned off)",
    "behavior.touchless_scroll": "Scrolled a touch screen without touching it (3 scroll gestures with no input before them, 2400 px; scripted or emulated)",
    "automation.synthetic_input": "Script-dispatched input events (isTrusted=false: click)",
    "automation.devtools_input": "Clicks sent through the DevTools protocol (1 mouse press with the button down reported pressure 0; mice and touchpads report 0.5)",
    "automation.instant_click": "Dismissed the privacy notice faster than a person can react (a pointer jumped onto the button and pressed it within 150 ms of the notice appearing; scripted click)",
    "automation.activation_no_input": "User activation without input: the page was marked as used while no key, pointer, touch or focus event reached it (script evaluated with a user gesture, as Puppeteer and Playwright do)",
    "automation.driver_marker": "Click marker of a browser-automation driver on the page (nodriver, zendriver and SeleniumBase's CDP mode draw a red dot, animation show-pointer-ani, on elements they click)",
    "network.geo_rtt": "RTT above allowed geo range (tunnel/detour likely)",
    "network.mtu": "Reduced path MTU (possible tunnel; corroboration required)",
    "network.geo_rtt_timezone": "Extreme geo-RTT plus remote browser timezone strongly corroborate a tunnel/VPN",
    "network.dns": "DNS resolver in a different country than the connection IP (VPN/proxy DNS leak)",
    "network.udp_egress": "UDP egress AS64500 (NL) differs from the HTTP connection AS64501 (DE) (split-tunnel VPN or HTTP-only proxy; server-verified)",
    "consistency.locale": "Timezone region (EastAsia) inconsistent with IP region (Europe)",
    "network.vpn_proxy": "Using VPN/Proxy",
    "protocol.content_type": "Browser observation POST used an invalid JSON Content-Type",
    # The server gives every reason a code; a reasons-only answer reaches the
    # page as code `unclassified`, which the probe dedupes by text.
    "unclassified.shared": "Finding without a stable code, reported by both scorers",
    "unclassified.v21_only": "Finding without a stable code, reported by v21 only",
}
# Categories as bot_score::detection_signal assigns them where not the code prefix.
CATEGORY = {"consistency.locale": "browser", "consistency.os_user_agent": "network"}


# bot_score::group_of: the codes that count for anonymity rather than automation.
ANONYMITY_CODES = {"network.vpn_proxy", "network.mtu", "protocol.http3", "network.datacenter",
                   "network.hop_count", "network.dns", "network.proxy_header", "network.webrtc_split",
                   "network.udp_egress", "network.ipv6_leak", "network.rdns", "network.interception",
                   "network.tcp_relay", "network.no_asn", "network.geo_rtt", "network.app_rtt",
                   "network.relay_leg",
                   "network.geo_rtt_timezone", "consistency.locale"}


def axis(code):
    if code in ANONYMITY_CODES:
        return "anonymity"
    return "none" if code == "none" or code.startswith("coverage.") else "automation"


def signal(code, scorer):
    message = MESSAGES[code]
    if isinstance(message, dict):
        message = message[scorer]
    category = CATEGORY.get(code) or CATEGORY.get(code.split(".")[0]) or code.split(".")[0]
    if code.startswith("unclassified."):
        code, category = "unclassified", "other"
    return {"code": code, "category": category, "axis": axis(code), "message": message}


def server_signals(protocol="h2"):
    return {"ip": "198.51.100.7", "protocol": protocol, "p0f_label": "WINDOWS_OK", "fp_exact": True,
            "tcp_sig": "4:116+12:0:1460:65535,8:mss,nop,ws,nop,nop,sok:df:0", "mss": 1460,
            "mtu": 1500, "rtt_ms": 23.4, "rtt_exact": True, "geo_cc": "DE", "h3_seen": protocol == "h3",
            "expected_h3": True, "ws_rtt_valid": True, "ws_rtt_ms": 24.1, "ws_tcp_rtt_ms": 23.0,
            "ws_rtt_samples": 15, "ws_rtt_connections": 3, "ws_setup_ms": 25.0}


def me_verdict(score, action, codes, protocol="h2", anonymity=0, flags=()):
    """A POST /me answer (bot_score::MeVerdict)."""
    signals = [signal(c, "me") for c in codes] or [
        {"code": "none", "category": "none", "axis": "none", "message": "No risk signals detected"}]
    return {"policy_version": "2026-08-31.2", "score": score, "anonymity": anonymity,
            "anonymity_flags": list(flags), "site_risk": site_risk(score),
            "action": action, "reasons": [s["message"] for s in signals], "signals": signals,
            "server": server_signals(protocol), "protocol": protocol, "expected_h3": True,
            "h3_active": True, "client_seen": True}


def observation(score, action, codes):
    """A POST /api/fp/observation answer carrying a fp_v21::Risk."""
    signals = [signal(c, "v21") for c in codes] or [
        {"code": "none", "category": "none", "axis": "none", "message": "no risk signals"}]
    return {"risk": {"bot_score": score, "site_risk": site_risk(score), "final_action": action,
                     "network_risk": 0, "anonymity": 0, "anonymity_flags": [], "confidence": "medium",
                     "reasons": [s["message"] for s in signals], "signals": signals}}


def reply(body=None, status=200, delay=0.0):
    return {"status": status, "body": body, "delay": delay}


class _QuietServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # Chrome drops idle keep-alive sockets when a test closes its context.
        if not isinstance(sys.exc_info()[1], (ConnectionResetError, BrokenPipeError)):
            super().handle_error(request, client_address)


class StubSite:
    """`scenario` maps "me_get", "me_post" and "observation" to reply(...), or
    to a list of replies served in turn (the last one repeats). "probe_delay"
    holds botguard-probe.js back that many seconds, as a slow link does.
    "pages" maps further paths to HTML served as is."""

    def __init__(self, scenario):
        self.scenario = {"me_get": reply({"score": 1, "server": server_signals()}), **scenario}
        self.requests = []
        # (method, path, {lower-cased name: value}) of every request.
        self.headers = []
        self.served = {}
        site = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _send(self, status, ctype, body, extra=()):
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                for name, value in extra:
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            def _scripted(self, key):
                spec = site.scenario[key]
                if isinstance(spec, list):
                    n = site.served[key] = site.served.get(key, 0) + 1
                    spec = spec[min(n, len(spec)) - 1]
                time.sleep(spec["delay"])
                body = json.dumps(spec["body"]).encode() if spec["body"] is not None else b"{}"
                self._send(spec["status"], "application/json", body)

            def _file(self, rel, ctype):
                with open(os.path.join(STATIC, rel), "rb") as f:
                    self._send(200, ctype, f.read())

            def _record(self, method, path):
                site.headers.append((method, path, {k.lower(): v for k, v in self.headers.items()}))

            def do_GET(self):
                path = self.path.split("?")[0]
                site.requests.append(("GET", path))
                self._record("GET", path)
                if path == "/":
                    html = (open(os.path.join(STATIC, "..", "src", "public_check.html")).read()
                            .replace("{{BASE}}", "")
                            .replace("{{HP_DECOYS}}", DECOYS["markup"])
                            .replace("{{TURN}}", site.scenario.get("turn", ""))
                            .replace("{{GEO_CC}}", site.scenario.get("geo_cc", "DE")))
                    self._send(200, "text/html; charset=utf-8", html.encode(),
                               [("Content-Security-Policy", production_csp())])
                elif path in ("/products/botguard-probe.js", "/products/home-stage.js",
                              "/products/probe-worker.js", "/products/speed-worker.js"):
                    if path == "/products/botguard-probe.js":
                        time.sleep(site.scenario.get("probe_delay", 0))
                    self._file(path.lstrip("/"), "text/javascript")
                elif re.fullmatch(r"/fonts/[a-z0-9-]+\.woff2", path):
                    self._file(path.lstrip("/"), "font/woff2")
                elif path == "/logo.svg":
                    self._file("logo.svg", "image/svg+xml")
                elif (m := re.fullmatch(rf"/h/{TOKEN}/(\d+)\.bmp", path)) and m.group(1) in DECOYS["roles"]:
                    self._send(200, "image/bmp", tile_bmp())
                elif path == "/me":
                    self._scripted("me_get")
                elif path in site.scenario.get("pages", {}):
                    self._send(200, "text/html; charset=utf-8", site.scenario["pages"][path].encode())
                else:
                    self._send(404, "text/plain", b"not found")

            def do_POST(self):
                path = self.path.split("?")[0]
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                site.requests.append(("POST", path, body))
                self._record("POST", path)
                if path == "/me":
                    self._scripted("me_post")
                elif path == "/api/fp/observation":
                    self._scripted("observation")
                else:
                    self._send(404, "text/plain", b"not found")

        self._server = _QuietServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}/"

    def __enter__(self):
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()
