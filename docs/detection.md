# Detection

Signals, weights and blind spots. Points are heuristic weights, not
probabilities; there is no benchmark on labelled traffic. The source of truth is
[`bot_score.rs`](../connguard/src/bot_score.rs). Every finding carries a stable
`code`; clients branch on that, not on the text.

## Verdict

| `score` | `action` | Meaning |
| --- | --- | --- |
| 1–25 | `clean` | no action |
| 26–50 | `observe` | log it |
| 51–75 | `challenge` | ask for a second proof |
| 76–100 | `block` | only with two independent kinds of evidence, else `challenge`; `navigator.webdriver` and a crafted scanner SYN need no second one |

In `/me` the browser's own report counts 70 points at most, so alone it ends at
`challenge`, even with `navigator.webdriver` (40 points) in it. A block also
takes something the server saw. The second scorer has
[no such cap](api.md#the-two-scorers).

`anonymity` (0–100) never changes the action. It sums three groups, and each
group counts as its strongest finding. Only the RTT group can add: a slow path
measured on the visitor's own connections gets 18 more, up to the cap, when the
browser's time zone is in another part of the world too.

| Group | Cap | Findings |
| --- | --- | --- |
| Tunnel | 45 | VPN-shaped SYN, reduced MTU, hosting ASN, few hops, DNS / WebRTC / UDP / IPv6 leaks, proxy headers, relay, TLS inspection, missing QUIC |
| RTT | 40 | round trip outside the country's band, a hidden leg behind the handshake |
| Locale | 20 | time zone in another part of the world than the address |

`site_risk` restates both scores for more sensitive services: a government or
financial site is advised to challenge from anonymity 45 and to require strong
authentication from 70.

## Proxies and VPNs

- **SYN shape** (`network.vpn_proxy`, `network.mtu`). VPN interfaces clamp the
  MSS. Mobile carriers do too, so a clamped MSS alone scores nothing until an
  independent finding confirms it. Two values that no known carrier sends
  (1240 and 1265 over IPv4) confirm themselves, if they were read from this
  very connection or the page's own WebSockets, and the SYN is a Linux or
  Android one. A confirmed VPN scores 45, but under a Linux or Android SYN 30
  unless the address belongs to a hosting network: carriers clamp Android
  phones too, and a private DNS abroad is no VPN.
- **Who answers the handshake** (`network.tcp_relay`). When a page rendered in
  a real browser and its SYN comes from another OS, the connection was opened
  by a relay: a proxy app, a corporate proxy, a privacy relay. The TCP
  timestamp clock of an old kernel shows the same.
- **A hidden leg** (`network.relay_leg`, `network.app_rtt`). A proxy answers
  the TCP handshake from where it stands, and the browser answers WebSocket
  messages from where it is. Three WebSocket connections measure the gap; ping
  frames bound the time the page's own JavaScript takes.
- **Round trip against geography** (`network.geo_rtt`). Faster than the
  country's floor means an exit next to the server. Slower than its ceiling
  means a detour. Above the ceiling scores 30, below the floor 25, or 40 when
  it is under two fifths of the floor. Over HTTP/3, a handshake known only by
  its address scores 15, and only if the page's own path is slow too. Every
  reading gets 5% in the visitor's favour, and a floor 10 to 20 ms more. Bands belong to one server: see
  [calibration](../connguard/deploy/GEO_RTT.md).
- **Leaks** (`network.dns`, `network.webrtc_split`, `network.udp_egress`,
  `network.ipv6_leak`). The DNS resolver, the STUN endpoint and IPv6 show
  where other traffic leaves. A DNS leak needs a token from the visitor's own
  page load and both countries known.
- **Address owner** (`network.datacenter`, `network.no_asn`, `network.rdns`).
  Hosting networks by ASN and name. Reverse DNS is off by default, because it
  tells the address's DNS operator about the visit.

## Roaming

A roaming SIM resembles a VPN: home carrier's address, visited country's clock,
clamped MSS, round trip through home. Rules:

- a clamped MSS with a slow path and a foreign clock stays unconfirmed;
- the time zone is held against what the measured round trip can physically
  reach (`rtt_budget`), and that result is part of the verdict;
- `/me` names the country in `roaming` for a phone or tablet whose clock is in
  another country than its address, with a clamped MSS nothing confirms as a
  VPN, no doubt about the browser, and round trips slower than the address's
  country gives yet long enough to have come from there. The demo page draws
  the route from it.

`roaming` explains the anonymity score and does not lower it: the clock is the
device's own word, and a VPN that leaves through a carrier's or a household's
address can look the same. Roaming near home, without a slow path, is not named.

## Stack mismatches

Each browser family is compared with what its own network library writes. The
rules check properties of the libraries, not a list of JA4 hashes.

- **TLS** (`protocol.tls_fingerprint`): GREASE, ALPS, key shares and their
  order, cipher sets, extension marks of BoringSSL, NSS, Apple and OpenSSL.
- **HTTP/2 and HTTP/3** (`protocol.h2_fingerprint`, `protocol.h3_fingerprint`):
  settings, window update, pseudo-header order.
- **QUIC** (`protocol.quic_fingerprint`, `protocol.quic_initial`): transport
  parameters, extension order, malformed Initials.
- **Across connections**: an HTTP/3 page load has no TLS over TCP of its own,
  so its WebSocket hellos are judged beside it.
- **Requests** (`protocol.fetch_metadata`, `protocol.sni_host`,
  `consistency.client_hints`): `Sec-Fetch-*`, `Origin`, SNI against `Host`,
  client hints against the User-Agent.

The fingerprints of TLS, HTTP/2, HTTP/3 and QUIC make one finding together;
the `Requests` rules score on their own. When the page rendered and says nothing
contradictory about itself, the mismatch becomes
`network.interception` on the anonymity side: corporate TLS inspection, an
antivirus or a DPI bypass, not a bot.

## Spoofed browsers and automation

- **The page against a worker** (`consistency.navigator_override`). Injected
  scripts rarely reach workers. User-Agent, platform, languages and time zone
  must agree in both. iPads in desktop mode are a known exception. An override
  set through DevTools reaches the page's own workers too, but not a shared
  worker, so in Chromium that one names the real browser.
- **Driver traces** (`automation.*`): `navigator.webdriver`, driver globals
  under any name, wrapped native functions, DevTools clicks, clicks faster than
  a person can react, activation without input.
- **An attached DevTools client** (`automation.devtools_client`). A driver that
  listens to the console has the browser format every logged error, and the page
  can see that happen. An open DevTools window does the same, so the finding
  weighs little alone and nothing beside an override set in that window.
- **Driver start flags** (`automation.driver_property`). Puppeteer and
  Playwright switch off Chromium's limit on history updates; a hidden frame
  finds the limit missing. An ordinary Chromium logs one "Throttling
  navigation" warning there.
- **Claims against the engine** (`consistency.*`, `browser.*`): OS fonts, media
  codecs, plugins, client hints read by script, WebGL against WebGPU, a WebGL
  renderer answered by a script or other than the one a worker draws on.
- **Rendering** (`behavior.decoy_trap`, `consistency.input_device`). The page
  holds images that only layout and CSS decide to load. Fetching all of them,
  or none, shows a client that does not render. CSS also reveals the pointer
  type without JavaScript.

Some checks follow ideas of other open detectors (all MIT):
[fpscanner](https://github.com/antoinevastel/fpscanner),
[rebrowser-bot-detector](https://github.com/rebrowser/rebrowser-bot-detector) and
[bot-signal](https://github.com/okasi/bot-signal).

## Device reference

`consistency.device_reference` compares the claimed device with values measured
on real ones by [lds-capture](https://github.com/pwn-all/lds-capture). One pass
of at most half a second is compared with the published tolerances.

| Check | What it compares | Points |
| --- | --- | --- |
| JavaScript engine | the error text of `Function.prototype.toString.call(null)` in a worker against the User-Agent's engine | 20 |
| Processor | the sign bit of `Infinity - Infinity`: set on x86, clear on ARM. An x86 iPhone, or an x86 Android that claims an ARM platform | 20 |
| Processor and GPU | x86 beside an Apple silicon GPU. An Intel browser under Rosetta does this too, so it never marks a spoofed identity | 12 |
| Stack depth | recursion depth of an "iPhone" at more than twice the real 9,271 calls | 20 |
| Speed | five workloads against the fastest real phone; three or more under 60% of its time | logged only |

Two different contradictions add 10. Speed has no points. Only "too fast" is
logged: heat, battery saving and a disabled JIT slow real phones down.

## Known blind spots

- A real browser on a residential connection, driven by careful automation.
- A VPN or proxy near the visitor, in the visitor's country, whose operator
  leaves the MSS alone and whose address is not in a hosting network.
- Visitors without JavaScript are judged by their connection and the images
  they load alone.
- Two clients behind one address that use the same source port within seconds
  can be given each other's SYN. The capture notices conflicting SYNs and then
  declines to judge.
- Safari on macOS over HTTP/3 has no reference and is not judged on its QUIC
  hello.

## Tuning

`connguard/scripts/verdict_telemetry.py` reads the service's own log lines and
counts how often each rule fires, per protocol, and in how many different
network prefixes, without storing addresses:

```sh
journalctl -u connguard -o json --since -7d | python3 -I connguard/scripts/verdict_telemetry.py
```
