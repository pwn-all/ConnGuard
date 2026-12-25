# Comparison

The same browsers against ConnGuard, other detectors and other site gates,
December 2026. The test set is ConnGuard's own: one server in a data centre,
software graphics or none, one to three runs per cell. ConnGuard 0.3.0.

## Site gates

Open-source reverse proxies that check a visitor before the site is reached,
against [WAF mode](waf.md).

| | ConnGuard | [Anubis](https://github.com/TecharoHQ/anubis) 1.29.1 | [Cap Gate](https://github.com/tiagozip/cap) 0.1.1 | [go-away](https://git.gammaspectra.live/git/go-away) 0.7.0 | [BunkerWeb](https://github.com/bunkerity/bunkerweb) 1.6.20 |
| --- | --- | --- | --- | --- | --- |
| License | Apache-2.0 | MIT | Apache-2.0 | MIT | AGPL-3.0 |
| Decides by | connection and browser report, rules | policy rules | policy rules, browser checks ¹ | policy rules | rules, lists, ModSecurity |
| Proof of work | Argon2id, 16 MiB | SHA-256 | HashWX | SHA-256 | SHA-256, or a captcha |
| Difficulty follows | score, load, network | policy rule | policy rule, load | setting | setting |
| New settings | at once by the web interface, within 5 s by the file | restart | restart | signal | reload by its scheduler |
| HTTP/3 to visitors | yes | only by a proxy in front | only by a proxy in front | only by a proxy in front | yes |
| Inspects request contents | no | no | no | no | yes |
| Ships rules for known crawlers | search engines, AI crawlers, others | yes | yes | yes | yes |
| Drops blocked addresses in the kernel | XDP | no | no | no | no |

¹ `CAP_BLOCK_AUTOMATED_BROWSERS`, off by default.

### Who reaches the site

**stopped**: the site was not reached within 20 s. The columns of Anubis, Cap Gate
and go-away challenge every visitor with one rule in place of their stock
policies; a stock policy decides by User-Agent, among others.

| Client | ConnGuard | Anubis, stock | Anubis | Cap Gate | Cap Gate, blocking on ¹ | go-away | BunkerWeb, `javascript` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Ordinary Chrome | reaches | reaches | reaches | reaches | reaches | reaches | reaches |
| curl | **stopped** | reaches | **stopped** | **stopped** | **stopped** | **stopped** | **stopped** |
| curl with Chrome's headers, curl_cffi | **stopped** | **stopped** | **stopped** | **stopped** | **stopped** | **stopped** | **stopped** |
| Playwright Chromium | **stopped** | **stopped** ² | reaches | reaches | **stopped** | reaches | reaches |
| Playwright Firefox, WebKit | **stopped** | reaches | reaches | reaches | **stopped** | **stopped** ³ | reaches |
| Playwright Chromium with the usual masking | **stopped** | reaches | reaches | reaches | **stopped** | reaches | reaches |
| Hidden DevTools driver, ordinary window | reaches | reaches | reaches | reaches | reaches | reaches | reaches |

² By its User-Agent, `HeadlessChrome`.<br>
³ Still computing: not within 45 s in one run, through after 20 and 42 s in
another.

### Cost

Two CPU cores for each gate, its TLS proxy and the site. Highest rate served:

| | No gate | ConnGuard | Anubis | Cap Gate | go-away | BunkerWeb |
| --- | --- | --- | --- | --- | --- | --- |
| Cleared requests per second | 16,000 | 17,100 | 3,300 | 7,100 | 3,100 | 1,300 |
| CPU time of each | 0.07 ms | 0.10 ms | 0.51 ms | 0.21 ms | 0.56 ms | 1.4 ms |
| Their p99 at that rate | 37 ms | 34 ms | 196 ms | 61 ms | 208 ms | 2.5 s |
| Check pages per second | – | 23,800 | 5,200 | 1,200 | 8,000 | 1,200 ⁴ |
| New TLS connections with a check page per second | 3,000 ⁵ | 4,000 | 2,700 | 1,200 | 2,900 | 700 ⁴ |
| Memory ⁶ | 19 MB | 176–196 MB | 60–110 MB | 126–308 MB | 51–87 MB | 209–267 MB |
| First visit in Chrome ⁷ | 0.9–1.1 s | 4.6–6.7 s | 1.1–1.4 s | 2.7–3.1 s | 6.3–10.1 s | 1.4–2.3 s |

### Under a flood

200 addresses, each with 19 requests per second without a clearance: 3,800 per second,
below ConnGuard's limit per address. New visitors come while it runs. Two CPU cores.

| | ConnGuard | Anubis | Cap Gate | go-away | BunkerWeb |
| --- | --- | --- | --- | --- | --- |
| Requests of the flood answered, of 129,000 | all | all | 37,000 | all | 41,000 |
| Cleared visitor, p95 | 36 ms | 268 ms | 2.0 s | 522 ms | 1.5 s |
| Three new visitors in Chrome reach the site after | 5.8–7.9 s | 2.5–2.7 s | 6.0–7.9 s | 5.8–6.0 s | 3.9–7.9 s |
| CPU time in all | 18 s | 49 s | 39 s | 34 s | 60 s |
| Memory, peak ⁶ | 243 MB | 179 MB | 478 MB | 86 MB | 511 MB |

⁴ A redirect to the check page.<br>
⁵ With the site's page.<br>
⁶ With the nginx in front of Anubis, Cap Gate and go-away. ConnGuard: 128 MB of it are
the buffer of the packet capture. BunkerWeb: the whole all-in-one container.<br>
⁷ Three visits, for go-away six; start of the browser included. ConnGuard's is the
browser report, not a proof of work: ordinary Chrome was admitted without one.

- Setup: virtual server with 8 cores that also ran other work, two of them for the gate;
  a site of 1 KB behind it. The load of the first table came from two other servers over
  HTTP/1.1 with TLS, 256 connections, 5 to 6 s for each rate; the flood from the same
  host. Single runs: differences below about 20 % mean nothing.
- The visitor of the first table was a fourth server 85 ms away, with a new connection
  for each request. None of its requests failed at any gate; Cap Gate's took up to
  2.5 s.
- Limits per address and per clearance were off for the first table, as all load came
  from two addresses: ConnGuard's `drop_after_per_minute` and `clearance_per_minute`, Cap
  Gate's pass rate, BunkerWeb's request, connection and bad-behaviour limits. BunkerWeb's
  ModSecurity, blacklists, DNSBL, BunkerNet and CrowdSec were off throughout.
- ConnGuard alone, on more cores and several nodes: [Scaling](scaling.md#measured).

## Tools

| Tool | License | Runs | Input | Output |
| --- | --- | --- | --- | --- |
| ConnGuard | Apache-2.0 | own server, terminates TCP, TLS, QUIC | connection, path, browser, rendering | two scores, action, reason codes |
| [fpscanner](https://github.com/antoinevastel/fpscanner) 1.0.8 | MIT | script in the page | browser | bot or not, checks that fired |
| [BotD](https://github.com/fingerprintjs/BotD) 2.0.0 | MIT | script in the page | browser | bot or not, kind |
| [bot-signal](https://github.com/okasi/bot-signal) 2.0.48 | MIT | script in the page | browser | score 0–1, limit 0.5 |
| [CreepJS](https://github.com/abrahamjuliot/creepjs) | MIT | script in the page | browser | percentages |
| Pixelscan, whoer.net, iphey, BrowserScan, proxydetect.live | hosted | their server | browser, address, connection | result page |

## Open-source libraries

**yes**: rated worse than ordinary Chrome. **weak**: noticed, mild verdict.
**no**: same answer as for ordinary Chrome. Numbers are the tool's own score;
for ConnGuard the higher one of its two scorers.

| Browser | ConnGuard | fpscanner | BotD | bot-signal |
| --- | --- | --- | --- | --- |
| Ordinary Chrome, software graphics | passes (25) | false alarm | passes | false alarm (0.80) |
| Playwright, headless | **yes** (100) | **yes** | **yes** | **yes** (1.00) |
| Headless with the usual masking | **yes** (95) | **yes** | **yes** | **yes** (1.00) |
| Hidden DevTools driver, ordinary window | weak (45) | **yes** | no | no (0.80) |
| Posing as Windows | **yes** (95) | **yes** | n/a | **yes** (0.96) |
| Posing as an iPhone | **yes** (100) | **yes** | n/a | **yes** (1.00) |
| Posing as an Android phone | **yes** (70) | **yes** | n/a | no (0.72) |
| Replaced WebGL renderer | weak (45) | **yes** | n/a | mismatch named (0.68) |
| Clock of another region | weak | no | n/a | not tested |
| Proxy or tunnel | see below | n/a | n/a | not tested |

- The software renderer adds 25 points to ConnGuard's score and triggers
  fpscanner's false alarm.
- bot-signal's false alarm: software renderer, missing `shader-f16`, no media
  devices.
- CreepJS: Playwright 100% headless, masked headless 33%, others 0%; replaced
  WebGL renderer 20% stealth.

## Hosted detectors

| Browser | ConnGuard | Pixelscan | whoer.net | iphey | BrowserScan | proxydetect.live |
| --- | --- | --- | --- | --- | --- | --- |
| Ordinary Chrome ¹ | passes, "VPN / PROXY" | passes, "proxy, masking" | passes, "Anonymizer: Yes" | passes | passes, "Proxy: Yes" | "proxy", 1 of 3 |
| Playwright, headless | **yes** | **yes** | not finished | **yes** | **yes** | – |
| Headless with the usual masking | **yes** | **yes** | **yes** | **yes** | no | – |
| Hidden DevTools driver | weak | **yes** | no | **yes** | no | – |
| Posing as Windows | **yes** | 1 of 2 ² | **yes** | **yes** | no | – |
| Posing as an iPhone | **yes** | 1 of 2 pages ² | **yes** | no | no | – |
| Posing as an Android phone | **yes** | **yes** ² | no | no | no | – |
| Replaced WebGL renderer | weak | 1 of 2 ² | no | no | no | – |
| Clock of another region | weak | 1 run | weak | not finished | weak | weak |
| HTTP proxy, 120 ms away | **yes**, "relay" | no | **yes** | not finished | no | **yes** |
| Tunnel, MTU 1420, 45 ms away | **yes**, "VPN" | no | **yes** | not finished | no | weak, 1 of 3 |

¹ The address belongs to a data centre.<br>
² Named the DevTools driver, not the disguise.

For the proxy and the tunnel, **yes** means that the tool names them. In
ConnGuard they raise `anonymity` (60 and 45, ordinary Chrome 25), never the
action. The tunnel is named because the address belongs to a hosting network.

Fingerprint (commercial) and deviceandbrowserinfo.com are left out: their terms
restrict benchmarking.

## Not detected or only observed by ConnGuard

| Case | Result |
| --- | --- |
| Hidden DevTools driver, ordinary window | observed |
| Replaced WebGL renderer | observed |
| Foreign time zone alone | no action |
| Proxy on an address outside hosting networks | only by path, SYN or leaks; no list of proxy addresses |

See also [blind spots](detection.md#known-blind-spots).

## Method

| Browser | Setup |
| --- | --- |
| Ordinary Chrome | Chromium in a normal window on a virtual display, no debugger attached before the verdict |
| Playwright | its headless shell with defaults |
| Usual masking | the same with a normal User-Agent, without `--enable-automation` and `AutomationControlled` |
| Hidden driver | ordinary window, DevTools client with the `Runtime` and `Page` domains enabled |
| Posing as another device | the same window; User-Agent, platform, client hints (not for the iPhone), for phones screen and touch overridden through DevTools |
| Replaced WebGL renderer | page script that answers `getParameter` with an NVIDIA card |
| Clock of another region | time zone `Asia/Dubai` through DevTools |
| HTTP proxy | CONNECT proxy, 120 ms added delay |
| Tunnel | network namespace, MTU 1420, 45 ms added delay |

Clock, proxy, tunnel and their reference Chrome ran without WebGL. Waiting time:
14 to 55 s for hosted pages, 6 to 8 s for libraries. ConnGuard used DB-IP Lite.
Names and trademarks belong to their owners.
