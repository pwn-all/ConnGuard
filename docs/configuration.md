# Configuration

ConnGuard reads environment variables at start. The
[installer](../connguard/deploy/README.md) writes the ones it needs into
`/etc/systemd/system/connguard.service.d/host.conf` and rewrites that file on
every run. Put your own into a second one, for example with
`systemctl edit --drop-in=local connguard`. Every user of the host can read a
unit's `Environment=`: put secrets (`FP_HMAC_SECRET`, `FP_DEBUG_TOKEN`, Turnstile's
key) into a file of mode `0600` and name it with `EnvironmentFile=`.

## Network

| Variable | Default | Meaning |
| --- | --- | --- |
| `IFACE` | `eth0` | interface the passive capture listens on |
| `HTTPS_BIND_ADDR` | `[::]:443` | HTTP/1.1, HTTP/2 (TCP) and HTTP/3 (UDP); `0.0.0.0:443` in [WAF mode](waf.md#install) |
| `HTTP_BIND_ADDR` | `[::]:80` | redirect to HTTPS; `0.0.0.0:80` in WAF mode |
| `BEACON_PORT` | `8443` | extra listener that gives a fresh TCP handshake. The page always calls 8443: forward it to another port set here |
| `TURN_BIND_ADDR` | `[::]:3478` | STUN/TURN endpoint of the WebRTC check |
| `TURN_V6_ADDR` | routed address | IPv6 address offered for that check, or `off` |
| `DNS_BIND_ADDR`, `DNS_PROBE_ZONE` | unset | turn on the DNS-leak responder; the zone needs an NS record to this host |
| `DNS_ANSWER_IP` | `0.0.0.0` | A record the responder answers with |
| `SNI_PASSTHROUGH_HOST`, `SNI_PASSTHROUGH_SOCKET` | unset | hand TLS connections for one other host name, undecrypted, to a service on a Unix socket (absolute path), with a PROXY v1 header. Its HTTP ACME challenges are served from `static-web/.well-known/acme-challenge/`. Set both or neither |
| `CONNGUARD_DRAIN_SECS` | `0` | how long a stopping service goes on behind a [balancer](scaling.md#health-and-stopping), up to 60 |
| `TRUSTED_FRONT_PROXY` | `0` | `1` when a trusted proxy adds `X-Forwarded-For` to every request. The transport fingerprints are then the proxy's; flood blocks and the limits of open requests per address are off |

## Detection

| Variable | Default | Meaning |
| --- | --- | --- |
| `SERVER_LOCATION` | `mumbai` | whose round-trip bands apply: `off`, `custom`, `frankfurt`, `mumbai`, `kuala-lumpur`. **Set `off` on a new host** and use `custom` after [calibration](../connguard/deploy/GEO_RTT.md) |
| `ICMP_PROBE`, `ICMP_PROBE_ONLY` | off | four echo requests to a visitor's public IPv4 address once its page has opened the RTT check, rate-limited and at most once in 90 seconds for the same address; logged without points. The second limits them to some prefixes |
| `RDNS_LOOKUPS`, `RDNS_RESOLVER` | off | reverse DNS through a [local resolver](../connguard/deploy/rdns/README.md) |

## Fingerprint endpoint (v21)

| Variable | Default | Meaning |
| --- | --- | --- |
| `FP_HMAC_SECRET` | `fp_secret.key` | hex key for the comparison hashes and clearances; generated on first start. The same on [several nodes](scaling.md#nodes) |
| `FP_SALT_VERSION` | built in | change it to make old hashes incomparable |
| `FP_RAW_RETENTION_SECS` | `900` | how long observations are kept in memory |
| `FP_TELEMETRY_DISABLED` | `0` | `1` turns the endpoint off |
| `FP_DISABLE_JS` | `0` | `1` only makes the endpoints answer `js_collection_enabled: false`, for a client that asks first. The server still scores a report it gets |
| `FP_DEBUG_TOKEN` | unset | enables `/api/fp/debug` for requests with `Authorization: Bearer <token>` |

WAF mode and the nginx gate need both scorers: with `FP_TELEMETRY_DISABLED` no
visitor passes.

## WAF mode

| Variable | Default | Meaning |
| --- | --- | --- |
| `WAF_UPSTREAM` | unset | address of the site behind ConnGuard, `http://host:port`, or [several](scaling.md#several-site-servers) with commas; turns [WAF mode](waf.md) on. Excludes `CONNGUARD_GUARD_*` |
| `XDP_DROP` | `off` | `generic` or `native`: drop packets of flooding addresses with eBPF |
| `CONNGUARD_ADMIN_ADDR` | `off` | loopback address and port of the [web interface](waf.md#web-interface); the installer sets `127.0.0.1:944` |
| `CONNGUARD_EVENT_LOG` | unset | file for [events](waf.md#events-and-metrics) and changes of the settings, as JSON lines, in `/var/log/connguard/` for example, the directory for logs the service may write to. It holds full addresses |

Everything else about the check is in [`guard.json`](waf.md#live-settings) and
changes without a restart.

In both modes of the check, WAF and separate verifier:

| Variable | Default | Meaning |
| --- | --- | --- |
| `CONNGUARD_TURNSTILE_SITE_KEY`, `CONNGUARD_TURNSTILE_SECRET_KEY` | unset | [Cloudflare Turnstile](waf.md#turnstile) as the second step instead of the proof of work. Set both or neither |

## Separate verifier

| Variable | Default | Meaning |
| --- | --- | --- |
| `CONNGUARD_GUARD_ORIGIN`, `CONNGUARD_GUARD_CLIENTS` | unset | the verifier's origin and the sites it serves; see [integrations](../integrations/README.md) |
| `CONNGUARD_GUARD_ALLOW_OBSERVE` | `0` | `1` also admits `observe` |

`install-verifier.sh` keeps these in `/etc/connguard-verifier.env`.

## Diagnostics

| Variable | Default | Meaning |
| --- | --- | --- |
| `CONNGUARD_PUBLIC_CHECK_PATH` | `/`; `off` in WAF mode | where the diagnostic page is served, `/fingerprint-visualization-demo` for example, or `off`. With `off` a [separate verifier](#separate-verifier) answers reports with an acknowledgement, not a verdict |
| `REQUEST_LOG_PATH` | unset | writes requests to ConnGuard's own pages and endpoints as JSON lines, without `/guard/` and, in WAF mode, without forwarded and refused requests: full address, URL, headers and body (up to the size limit), rotated at 100 MB, in `/var/log/connguard/` for example. Of `Cookie`, `Authorization` and `Proxy-Authorization` only the length is written. It holds personal data: say so in your privacy notice before you turn it on |
| `GPTBOT_MESSAGE` | unset | text that GPTBot gets instead of a page |
| `QUIC_DEBUG` | unset | prints the fields of each parsed QUIC Initial and whether it decrypted |

## Files

Paths are relative to the working directory, `/var/lib/connguard` after an
install. It belongs to the user `connguard`, with links to the program's own files in
`/opt/connguard/connguard`, which belong to root.

| File | Meaning |
| --- | --- |
| `ssl/fullchain.pem`, `ssl/privkey.pem` | certificate chain and key; systemd hands the service a copy of Let's Encrypt's (`LoadCredential=`) |
| `geoip/GeoLite2-Country.mmdb`, `geoip/GeoLite2-ASN.mmdb` | country and network owner of an address; DB-IP Lite is kept under these names too |
| `geoip/GeoLite2-City.mmdb` | only for a regional RTT profile |
| `geoip/rtt-profile.json` | your measured bands, with `SERVER_LOCATION=custom` |
| `fp_secret.key` | HMAC key of the comparison hashes and of the clearance cookie, mode 0600 |
| `guard.json` | [live settings](waf.md#live-settings) and rules of the check |
| `guard.history/` | the last 100 versions of them |
| `admin-users.json` | users of the [web interface](waf.md#web-interface), mode 0600 |
| `tor-exits.txt` | addresses of Tor exits, while a [rule](waf.md#network-types) names them |

A missing database only silences the checks that need it. For [rules](waf.md#rules) every
visitor then has the country `ZZ`, or the network number `0`.

## Before you serve your own visitors

WAF mode serves none of these unless `CONNGUARD_PUBLIC_CHECK_PATH` is set. As a detector of its own, change what names the
public demo:

- `SITE_ORIGIN` and `COMPANY_ORIGIN` in `src/web_service.rs`, and what
  `/api/agent/services` and `/api/agent/contact-options` answer there;
- the sitemap and API description in `static-web/`.

A privacy notice and terms are yours to write: link them in the footer of
`src/public_check.html`, and on the check page with [`privacy_url`](waf.md#live-settings).
The banner in that file says what ConnGuard keeps by default: change it with
`REQUEST_LOG_PATH` or a longer `FP_RAW_RETENTION_SECS`. These files in `src/` are part of
the program: build it, without `--prebuilt`.
