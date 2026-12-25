# Architecture

ConnGuard is one Linux process (`connguard/`, binary `axum-static-https`) that
owns the sockets a visitor connects to.

## From packet to verdict

```mermaid
sequenceDiagram
    participant B as Browser
    participant C as Capture
    participant L as Listeners
    participant S as Scorer
    B->>C: TCP SYN / QUIC Initial
    B->>L: TLS handshake
    L->>S: ClientHello as accepted, JA4
    C->>S: SYN label, MTU, hops, handshake RTT, JA4 of QUIC
    B->>L: GET / (page with a one-load token)
    B->>L: decoy images, 3 WebSocket RTT connections, STUN, DNS name
    B->>L: POST /me (browser report)
    L->>S: server observations + report
    S-->>B: score, anonymity, action, reasons
```

1. **Capture** (`p0f_fp.rs`, `quic_fp.rs`) reads copies of inbound packets
   through libpcap: the SYN's options, window, MSS and TTL, IPv6 extension
   headers and fragments, the handshake round trip and QUIC Initial packets.
   Initials are decrypted with the keys the RFC derives from the packet itself.
2. **Listeners** (`web_service.rs`, `h3_server.rs`) serve HTTP/1.1, HTTP/2 and
   HTTP/3. `hello_tap.rs` and `quic_hello.rs` keep the ClientHello the server
   accepted, so a spoofed packet on the wire cannot plant or hide one. The
   TLS-over-TCP hello comes only from here.
3. **Per-load tokens** (`honeypot.rs`) tie the page, its images, its WebSocket
   connections and its report to one load from one address.
4. **Active checks** run while the page is open: three WebSocket connections
   time the path (`ws_rtt.rs`), a STUN/TURN endpoint sees where UDP leaves
   (`turn.rs`), and a DNS responder sees which resolver asks (`dns_probe.rs`).
5. **The probe** (`static-web/products/botguard-probe.js`) reports what the
   page and a worker see. The server computes every point; the browser never
   sends a score.
6. **Scoring** happens in `bot_score.rs` (`/me`) and `fp_v21.rs`
   (`/api/fp/observation`). Both read the same observations.

## Modules

| Module | Role |
| --- | --- |
| `p0f_fp`, `quic_fp` | passive capture: SYN, QUIC Initial, handshake and TLS reply timing |
| `tls_fp`, `stack_fp` | JA4, library marks, HTTP/2 and HTTP/3 prefaces, and what each browser family sends |
| `hello_tap`, `quic_hello`, `h3_tap` | ClientHello and prefaces of the accepted connection |
| `geo_rtt`, `rtt_budget`, `rtt_profile` | round-trip bands per country and the speed-of-light floor |
| `ws_rtt`, `icmp_probe` | active round-trip measurements |
| `asn`, `rdns`, `dns_probe`, `turn` | who the address belongs to and where the client's other traffic leaves |
| `honeypot`, `behavior` | decoy images, page tokens, request timing |
| `locale`, `device_ref` | time zone vs country, claimed device vs reference devices |
| `bot_score`, `fp_v21` | the two scorers |
| `guard` | first-visit check: check page, decision, one-time codes for a [separate verifier](../integrations/README.md) |
| `waf`, `upstream` | reverse proxy, clearance cookie and site servers of the [WAF mode](waf.md) |
| `rules`, `crawler`, `tor` | [rules](waf.md#rules), who search engines are, Tor exits |
| `events`, `admin` | stopped requests and counters, [web interface](waf.md#web-interface) |
| `gate`, `pow/` | live settings, Argon2id proof of work (server and WebAssembly) |
| `turnstile` | Cloudflare Turnstile in place of the proof of work, if its keys are set |
| `drops`, `ebpf/` | flood policy, XDP program that drops blocked addresses |

No state is shared between processes: [several nodes](scaling.md#several-nodes) have
a key in common and a balancer that keeps an address on one of them.

## Rules the scorers follow

- **Two axes.** Automation decides the action. Anonymity is reported beside it.
- **One cause, one count.** A VPN shows up in the SYN, the MTU, the ASN and
  the DNS resolver at once. These form a group, and the group counts as its
  strongest finding, up to a cap.
- **Two modalities to block.** A block needs two of them with at least 10
  points each, else it becomes a challenge. `/me` has four: *network*,
  *behaviour*, *decoys* and *browser report*. v21 has two: *browser report* and
  *network*. A crafted scanner SYN and `navigator.webdriver` need no second one,
  nor do [a driver's traces](waf.md#check) for a refusal at the check page.
- **Fail open.** A missing capture, database or answer scores nothing. The
  verdict says how much evidence it had (`evidence_confidence`). One exception:
  a page that never reports adds 8 points to automation evidence already there,
  if that is not a TCP or TLS stack mismatch and the page was no prefetch.
- **A client claim never removes evidence.** The browser's report can add
  points. Only server-verified rendering can turn a stack mismatch into a
  relay finding.
- **Shadow first.** New rules are logged without points until traffic shows
  their error rate.

## In front of a site

```mermaid
flowchart LR
    V(["Visitor"]) --> X["XDP drop<br/>blocked addresses"] --> L["Listeners"] --> U{"Rules"}
    U -->|"allow, or clearance"| S["Site<br/>HTTP/1.1"]
    U -->|"block, redirect, limit"| E["Answer and event"]
    U -->|"no clearance"| C["Check page"] --> D{"Both scorers"}
    D -->|"allow"| K["Clearance cookie"]
    D -->|"observe, challenge"| P["Argon2id proof of work<br/>or Turnstile"] --> K
    D -->|"block"| R["Refused"]
```

See [WAF mode](waf.md).

## State and privacy

All observations live in bounded in-memory maps with short lifetimes: seconds
for most, 15 minutes by default for v21's (`FP_RAW_RETENTION_SECS`), up to 30
minutes for the state of a page load, its UDP egress and reverse names. In WAF
mode an address is kept for an hour after a passed check, for the length of a
block (`drop_secs`), for 24 hours in the [events](waf.md#events-and-metrics), and as long
if its visitor says they are a search engine. A rule on an address keeps it in
`guard.json`, its history and the journal. The
files ConnGuard writes are listed in [Configuration](configuration.md#files); those
with addresses of visitors, the request log and the event log, are off by default.

It logs each verdict to standard error, which systemd keeps in the journal:
scores, finding codes, transport measurements and v21's keyed device hash. Log
lines name the network prefix, with two exceptions:

- a Chrome or Safari User-Agent whose TLS hello has no GREASE is logged with
  its full address (`tls_spoof`). Usually that is a script, but a browser behind
  TLS inspection shows it too;
- the request log ([`REQUEST_LOG_PATH`](configuration.md#diagnostics), off by
  default) holds full addresses, URLs, headers and bodies.
