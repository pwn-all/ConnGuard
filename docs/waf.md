# WAF mode

With `WAF_UPSTREAM` set, ConnGuard is the public server of a site. It terminates
TLS, HTTP/1.1, HTTP/2 and HTTP/3, checks each visitor once and forwards cleared
requests to the site over HTTP/1.1.

It decides **who** may talk to the site: by the check, and by [rules](#rules) on
country, network, operating system, crawler, path and time. Settings, rules and
events have a [web interface](#web-interface). It does not inspect request contents
(SQL injection, XSS); run a rule engine such as Coraza or ModSecurity behind it
for that.

## Install

```sh
cd connguard
sudo DOMAIN=shop.example.com WAF_UPSTREAM=http://127.0.0.1:8000 \
  SERVER_LOCATION=off CERT_EMAIL=you@example.com deploy/install.sh
```

- The site listens on loopback or a private address only. If it stays reachable
  from outside, the check can be bypassed.
- TCP 80, 443 and 8443 and UDP 53, 443 and 3478 are free on this host. Move a web
  server that holds 80 or 443 to the upstream address first.
- DNS points directly at this host. A CDN in front would be fingerprinted instead
  of the visitor.
- An A record and no AAAA: in this mode HTTP and HTTPS listen on IPv4 only. IPv6
  clients are limited per /64, and one host can own thousands of them.
- Requests are forwarded with the `Host` they came with; the site refuses names it
  does not serve. A certificate for more host names:

```sh
sudo certbot certonly --standalone --expand -d shop.example.com -d www.shop.example.com \
  --pre-hook "systemctl stop connguard" --post-hook "systemctl start connguard"
```

`WAF_UPSTREAM= deploy/install.sh` (empty) turns the mode off again.

The service runs as the user `connguard` in a systemd sandbox. It writes to
`/var/lib/connguard` and `/var/log/connguard` only.

## Requests

In this order:

| Request | Answer |
| --- | --- |
| without clearance, from an address over `drop_after_per_minute` | `429`, or dropped by [XDP](#xdp-drop) |
| from `allow_nets` | forwarded |
| to which a [rule](#rules) applies | what the rule says |
| to `allow_paths` | forwarded; a `challenge` rule does not hold it |
| with a valid clearance cookie | forwarded |
| page navigation without clearance | `403` with the check page, which reloads the address after passing |
| any other request without clearance | `401 {"error":"verification_required"}` |

ConnGuard's own endpoints are under `/__connguard/`; every other path belongs to
the site. The endpoints the check reports to answer with an acknowledgement only:
a verdict would tell a bot what to change. Request and response bodies are streamed, WebSockets are tunnelled.

The site receives `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Host`,
`X-Forwarded-Proto` and:

| Header | Value |
| --- | --- |
| `X-ConnGuard-Verified` | `1` with a clearance, else `0` |
| `X-ConnGuard-Country` | country code of the address, `ZZ` if unknown |
| `X-ConnGuard-Network` | [network types](#network-types), for example `hosting, vpn`; can be empty. `unknown` also if the visitor changed the network after the check |

From the visitor's request, `X-Forwarded-*`, `X-Original-*`, `X-ConnGuard-*`,
`Forwarded`, `X-Rewrite-URL`, `X-Host`, `X-HTTP-Host-Override`, `Proxy` and the
usual names for a client's address (`X-Real-IP`, `X-Client-IP`, `Client-IP`,
`True-Client-IP`, `CF-Connecting-IP`, `X-Remote-Addr`, …) are removed, also when
spelled with `_`. Upgrades other than `websocket` are ignored.

ConnGuard adds no `Strict-Transport-Security` in this mode: the site sends its
own.

## Check

| Verdict | `pow: "step-up"` | `pow: "off"` | `pow: "always"` |
| --- | --- | --- | --- |
| both scorers allow, evidence complete | admitted | admitted | proof of work |
| `observe`, `challenge`, or a report with incomplete evidence ¹ | proof of work | refused | proof of work |
| `block`, `review_block`, or a driver's traces ² | refused | refused | refused |

With [Turnstile](#turnstile) keys the second step is Cloudflare's widget instead of
the proof of work.

¹ Also when the check ends from another address than it began. Without a report
from each scorer nobody is admitted.

² `navigator.webdriver`; ChromeDriver's globals on `window`; Playwright's
bindings; the start flag of Playwright and Puppeteer together with an attached
DevTools client. A driver that leaves none of them and stays below `block` can
solve the proof of work.

A passed check sets `__Host-cg_clearance` (`Secure; HttpOnly; SameSite=None`), an
HMAC over host name, User-Agent, time, epoch, the measured network types, the
network they were measured on and a random number, by which `clearance_per_minute`
counts. The key is `fp_secret.key`, so clearances survive a
restart. Clearances of releases without rules are not valid any more: after the
update every visitor takes one new check.

## Rules

`rules` in [`guard.json`](#live-settings), or the **Rules** tab of the
[web interface](#web-interface). From top to bottom, the first rule that applies
decides. Without one, the visitor takes the check.

```jsonc
"rules": [
  {"name": "Search engines", "when": {"client": ["search-engine"]}, "action": "allow"},
  {"name": "Sanctions", "when": {"country": ["KP", "IR"]}, "action": "block",
   "message": "This service is not available in your region."},
  {"name": "No VPN at the checkout", "when": {"network": ["vpn", "proxy", "tor"], "path": ["/checkout/"]},
   "action": "block"},
  {"name": "Android app", "when": {"os": ["android"], "country": ["DE", "AT"]},
   "from": "2027-01-10T08:00:00+01:00", "until": "2027-02-01T00:00:00+01:00",
   "action": "redirect", "to": "https://m.example.com{path}"},
  {"name": "Login", "when": {"path": ["/login"], "method": ["POST"]}, "action": "limit", "per_minute": 10}
]
```

The first of these is the default, also for a `guard.json` without `rules`. A list
of your own replaces it. Rules above it apply to search engines too: a country block
in first place takes the site out of their results. Rules below it do not: put a block
that hides a path above it, as Google shows anybody how its crawler sees a page.

| Action | Effect |
| --- | --- |
| `allow` | to the site without a check. Needs a `country`, `asn`, `ip`, `network`, `host`, `path` or `client: search-engine`: everything else is the client's word |
| `block` | `403` with a page that shows `message` and a reference; other requests get `{"error":"blocked","reference":…}` |
| `redirect` | page navigations get a `302` to `to`, an `https://` address or a path. `{path}` stands for the requested path with its query. Other requests, `POST` navigations among them, and those already at the target go on to the next rules. So does a page that an earlier redirect would fetch back |
| `challenge` | the second step, also for a visitor the check finds nothing against and with `pow: "off"`. Only a page can ask for it: name the page with the form too, not just the address its script calls, which gets a `401` until then |
| `limit` | `429` above `per_minute` requests to the site from one address (IPv6: a /64) in a minute. The next rules decide about the rest. Requests that get the check, a block or a redirect do not count |

| Condition | Values |
| --- | --- |
| `country` | ISO 3166-1 alpha-2 code by the GeoIP database; `ZZ`: not in it, and every visitor while the database is missing |
| `asn` | network numbers; `0`: no record, and every visitor while the database is missing |
| `ip` | addresses and prefixes |
| `network` | [network types](#network-types) |
| `os` | `windows`, `macos`, `ios`, `android`, `linux`, `chromeos`, `other` |
| `client` | `browser`, `search-engine`, `fake-search-engine`, `ai-crawler`, `crawler`, `tool` |
| `host` | `shop.example`, or `*.shop.example` for the names below it |
| `path` | exact, or everything below one ending in `/`; at most 400 characters |
| `method` | `GET`, `POST`, … |
| `user_agent` | parts of the User-Agent, in either case |

| Field | Meaning |
| --- | --- |
| `when` | all of its conditions have to hold, each with one of its values. Without `when` the rule applies to every request |
| `unless` | one that holds exempts from the rule |
| `from`, `until` | date and time with offset (RFC 3339) |
| `dry_run` | `true`: only listed under [events](#events-and-metrics), the next rules decide |
| `enabled` | `false`: off |
| `note` | for the operators |

- `os` and most of `client` go by the User-Agent. The check refuses a browser
  that contradicts its User-Agent, but a client can name another system to get past
  a rule. An iPad that asks for desktop pages counts as `macos`.
- `search-engine` is confirmed by DNS, reverse and forward: Google, Bing, Yandex,
  Apple, Baidu, Seznam, Petal. A visitor who claims to be one without the names is a
  `fake-search-engine`. While DNS does not answer they get a `503`, except
  those it has confirmed lately. Only addresses of
  visitors that make this claim are looked up: the reverse name at the first name
  server of `/etc/resolv.conf`, the address of that name by the system's resolver.
- `block`, `redirect`, `challenge` and `limit` match a path in every spelling a
  server could read as it (`%2e%2e`, `//`, capitals). If it has a `..`, which browsers
  resolve before they ask, it matches as soon as it names the rule's segments in their
  order. `allow` and `allow_paths` match the plain spelling only. For `unless` it is the
  other way round: nobody is let in by an unusual spelling.
- An exact path does not cover `/login.php/x` or `/login.json`, which some servers answer
  with the page of `/login.php` or `/login`: end the rule's path with `/`, or name both.
- Rules do not apply to `/__connguard/` and to addresses in `allow_nets`.
- `method` is the method of the request. A site that also takes one from
  `X-HTTP-Method-Override` or a `_method` field needs a rule on the path alone.

### Network types

| Type | Meaning | Known |
| --- | --- | --- |
| `hosting` | the address belongs to a data centre; not for a confirmed `search-engine` | at once |
| `tor` | the address is a Tor exit, by the [Tor project's directory](https://metrics.torproject.org/onionoo.html) | at once |
| `vpn` | VPN traits in the connection, a VPN provider's reverse name, or a data centre address with an anonymity of 45 or more | after the check |
| `proxy` | proxy headers, UDP leaving elsewhere, a relay on the path, or one check made from two networks | after the check |
| `relay` | something on the path answers TCP in the client's place: a proxy, also an accelerator of a carrier or satellite link | after the check |
| `unknown` | the check passed without measuring all of this | after the check |

- A rule on a type known after the check first lets the visitor take it. The
  measurement is kept in the clearance. A rule blocks or redirects by it for ten
  minutes; then the next page takes the check again. It counts for the network it was
  made on: from another one, the next page takes the check again too. Requests of
  scripts get a `401` until then.
- To block a VPN strictly, add `unknown`. It also stops ordinary visitors whose
  measurements did not all arrive.
- The Tor list is fetched while a rule names `tor`, every six hours, and kept in
  `tor-exits.txt`.
- [Detection](detection.md) lists what the types are made of and what they miss. A
  residential proxy without any of these traits is not found.

## Web interface

The installer turns it on at `127.0.0.1:944` (`ADMIN_ADDR=off` turns it off). It
listens on loopback only and has no TLS of its own: open it through SSH, with an
ordinary account. Below 1024, no other user of the host can take the port.

```sh
# on the host: a user, whose token is shown once
sudo -u connguard env -C /var/lib/connguard \
  /opt/connguard/connguard/target/release/axum-static-https --admin-user anna

# on your computer, then open http://localhost:9443
ssh -L 9443:127.0.0.1:944 anna@shop.example.com
```

| Command | Effect |
| --- | --- |
| `--admin-user NAME` | new user who may change everything, or a new token for an existing one, whose role and end stay |
| `--admin-user NAME viewer` | sees everything, changes nothing; `admin` gives the right back |
| `--admin-user NAME metrics` | reads `/metrics` only |
| `--admin-user NAME ROLE DAYS` | the token ends after that many days; to lift that, remove the user first |
| `--admin-user-remove NAME` | the token ends at once |

| Tab | Contents |
| --- | --- |
| Overview | the last 24 hours, rules by hits, age of the databases |
| Events | stopped requests, search by reference, block an address or network for an hour, export |
| Rules | editor with templates, order, dry run, a trial of the rules on a made-up request |
| Settings | the [live settings](#live-settings) |
| History | who changed what and why; the last 100 versions in `guard.history/`, to load again |

- Changes apply at once and are written to `guard.json`. If the file was changed
  meanwhile, or is refused for an error, nothing is saved until the interface has shown
  that. Programs that write the file should replace it by renaming a finished one.
- A new rule with a path, host or address goes on top, any other right below those that
  let search engines in.
- `admin-users.json` holds the SHA-256 of each token.
- The journal names who signed in, changed the settings or exported events, and each
  refused token.

### Events and metrics

Blocked, redirected, refused, challenged and limited requests and dry runs are kept in memory
for 24 hours, 10,000 at most: address, country, network, method, host, path without
query, User-Agent, rule or finding. Repeats of one address, rule and minute are one
entry, for IPv6 those of a /64. A restart clears them. Above 10,000 entries in a minute,
further ones are only counted.

| Interface | Contents |
| --- | --- |
| `GET /metrics` | Prometheus counters by outcome and by rule (`dry-run` and `challenged` count besides the request's outcome), age of the databases, `connguard_settings_refused`, `connguard_settings_unrecorded` (the last change is not in the history), `connguard_events_lost_total` |
| `GET /api/events?format=jsonl` | the events, one JSON object per line; `q` searches, `kind` filters |
| `CONNGUARD_EVENT_LOG` | a file that gets each event after its minute, and each change of the settings, by the interface or in the file, as a JSON line; 20 files of 100 MB at most, whatever their age: delete older ones yourself if you promise a period |

Both paths are on the address of the web interface and need the header
`Authorization: Bearer <token>`: a viewer's, or for `/metrics` one of the role
`metrics`.

Events hold full addresses. Say so in your privacy notice.

## Live settings

`guard.json` in the working directory (`/var/lib/connguard`) is read
again within 5 seconds after a change. No restart is needed. A file with an
error is refused as a whole and logged: the previous settings stay in force, after
a restart too. New values of `drop_after_per_minute`, `drop_secs` or `allow_nets`
end all blocks. Every key is optional. Releases without `rules` refuse a file that
has them: take the key out before you go back to one.

```json
{
  "pow": "step-up",
  "min_difficulty": 64,
  "max_difficulty": 1024,
  "allow_paths": ["/robots.txt", "/.well-known/", "/webhooks/", "/privacy"],
  "allow_nets": ["192.0.2.0/24"],
  "privacy_url": "/privacy"
}
```

| Key | Default | Meaning |
| --- | --- | --- |
| `pow` | `step-up` | who takes the second step: `step-up`, `always`, `off` |
| `memory_kib` | `16384` | Argon2id memory per hash, 8–65536 |
| `iterations` | `1` | Argon2id passes, 1–10 |
| `min_difficulty`, `max_difficulty` | `64`, `1024` | expected hashes per solution at score 0 and at score 100 |
| `busy_per_minute` | `120` | proofs solved per minute in all, above which the difficulty rises |
| `network_per_minute` | `10` | proofs asked of one /24 or /48 per minute, above which its difficulty rises |
| `clearance_secs` | `86400` | lifetime of a clearance, 60–2592000 |
| `epoch` | `0` | a higher value revokes every clearance |
| `clearance_per_minute` | `3000` | requests to the site per minute with one clearance, from any number of addresses; more get a `429`. `0` turns it off, and one given out before 0.3 is not counted |
| `rules` | search engines | [rules](#rules) |
| `allow_paths` | `/robots.txt`, `/.well-known/` | no check: exact path, or everything below one ending in `/`, whatever the method, query and body. The two defaults are open to `GET` and `HEAD` without a query only, as some sites route by it. Paths with `//`, `\`, `;`, `.` or `..` segments, `%25`, `%2e`, `%2f`, `%5c` or `%00` are checked. Rules come first, as if the check had found nothing |
| `allow_nets` | none | no check, no rules, never blocked: addresses or prefixes |
| `privacy_url` | none | link to the site's privacy notice on the check page; add its path to `allow_paths` |
| `drop_after_per_minute` | `1200` | [requests without clearance](#floods) per minute, above which an address is blocked; `0` turns it off |
| `drop_secs` | `600` | length of a block |

`pow`, `memory_kib`, `iterations`, `min_difficulty`, `max_difficulty`,
`busy_per_minute` and `network_per_minute` also apply to the
[nginx gate](../integrations/nginx/README.md).

## Proof of work

The browser searches a 32-bit nonce for which the first 64 bits of
`Argon2id(password = nonce, salt, memory, iterations, 1 lane)` are at most
`⌊(2^64 − 1) / difficulty⌋`. Nonce and hash are big-endian. The salt is random
per page and valid once. Up to four workers run the hash as WebAssembly
(`connguard/pow`, no dependencies on other hosts).

```
difficulty = min × (max / min)^(score / 100) × max(1, total / busy_per_minute, network / network_per_minute)
```

limited to `max_difficulty`. `score` is the higher one of the two scorers, at
least 60 with incomplete evidence. `total` counts solved proofs, `network` those
asked of the visitor's /24 or /48; both halve every minute.

Mean time to a solution, 16 MiB, 1 pass, 4 workers, 8-core x86 server CPU:

| Engine | Hashes per second | Difficulty 64 | 256 | 1024 |
| --- | --- | --- | --- | --- |
| Chromium | 219 | 0.3 s | 1.2 s | 4.7 s |
| Firefox | 204 | 0.3 s | 1.3 s | 5.0 s |
| WebKit | 285 | 0.2 s | 0.9 s | 3.6 s |

1% of the solutions take 4.6 times the mean. Phones are slower. A page is valid
for 5 minutes; then the computation ends.

The server checks a solution with one hash, on half of the cores, rounded up, at a
time. The page repeats a request answered with `busy`.

A proof of work raises the price of many visits. It is no evidence of a person.

## Turnstile

[Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/) can replace
the proof of work. It is off unless both keys are set:

```sh
sudo install -m 600 /dev/null /etc/connguard-turnstile.env
sudoedit /etc/connguard-turnstile.env    # the two variables below
sudo systemctl edit --drop-in=local connguard
```

```ini
# /etc/connguard-turnstile.env
CONNGUARD_TURNSTILE_SITE_KEY=...
CONNGUARD_TURNSTILE_SECRET_KEY=...

# the drop-in
[Service]
EnvironmentFile=/etc/connguard-turnstile.env
```

- `pow` still says who takes the second step, `off` included. `block` and a
  driver's traces are refused before it.
- The widget has to allow the site's host names; for the
  [separate verifier](../integrations/README.md) that is the verifier's.
- ConnGuard asks Cloudflare about each token, over TCP 443. It has to be issued
  on this host name for this page. A page takes one token.
- Without an answer from Cloudflare nobody passes the second step. With
  `"pow": "always"` that is every new visitor.
- The visitor's browser connects to Cloudflare, which learns their address and
  the address of the page. Say so in your privacy notice. Pages without a second
  step load nothing from Cloudflare.

## Floods

| Flood | What happens |
| --- | --- |
| requests from one or a few addresses | `429`, with XDP dropped in the kernel |
| requests from many addresses, each below the limit | each gets a check page or a `401`, about 0.1 ms of CPU time; the site gets none |
| requests with a passed check | `clearance_per_minute`, `limit` [rules](#rules) |
| new TLS connections from many addresses | [2,000 to 2,750](scaling.md#measured) per second and core; above that visitors wait |
| SYN flood | the kernel's SYN cookies, not ConnGuard |
| more traffic than the host's link carries, UDP floods | not covered: the packets have used the link before the host sees them. Needs the provider's filter or a scrubbing service that passes packets on |

| What | Counts |
| --- | --- |
| request without clearance: check page, `401`, `/__connguard/`, `allow_paths` | 1 |
| wrong solution of a proof of work, refused Turnstile token | 60 |
| request above `clearance_per_minute` | 1 |
| request with clearance ¹, from `allow_nets`, or let in by an `allow` rule on `ip`, `asn` or `search-engine` | 0 |

¹ These have a limit of their own, `clearance_per_minute`: one passed check does not
buy a flood. It does not hold for `allow_nets` and those `allow` rules.

- One first visit makes about 20 requests.
- An address (IPv6: a /64) above `drop_after_per_minute` is blocked for
  `drop_secs`. The limit is ten times higher for an hour after a visitor passed the
  check from it. Private addresses are never blocked, and none is with
  `TRUSTED_FRONT_PROXY=1`.
- Without XDP, cleared visitors behind a blocked address are still served.
- A page elsewhere can make a visitor's browser send requests here and use up the
  limit of their address, or of their clearance if the browser sends cookies of other
  sites. Where a visitor passed the check within the hour, or used a
  clearance on the network it was given on, the answer is therefore a `429`, never an
  XDP block.
- An address also has a [limit of open requests](../connguard/deploy/README.md)
  at ConnGuard's own endpoints, with the same two exceptions. One more gets a
  `429`.
- Open checks are limited to 20,000 in all and 256 per address. At a limit an eighth
  of the address's, or a tenth of all, make room: expired and spent ones first, then
  those whose page asked for nothing, then those without a report. A flood of bare page
  loads pushes out its own pages before those of a browser at work; one that also
  fetches the pages' images does not, and new visitors may have to load the page again.
- TCP connections are limited [by memory](scaling.md#larger-host).

### XDP drop

`XDP_DROP` attaches an eBPF program ([`drop.bpf.c`](../connguard/ebpf/drop.bpf.c))
to `IFACE`. It discards packets of blocked addresses before the kernel's TCP/IP
stack. The installer sets `generic` in WAF mode.

| `XDP_DROP` | Meaning |
| --- | --- |
| `off` | blocked addresses get a `429` |
| `generic` | works on every Ethernet interface |
| `native` | runs in the network driver, faster, needs driver support |

- Only packets to ConnGuard's own ports are dropped, by destination port, routed
  ones included. SSH and everything else pass.
- An address is blocked only for HTTP requests, after a completed handshake. A
  forged source address cannot block anyone.
- Packets with a VLAN tag or more than four IPv6 extension headers pass and get
  the `429`.
- Blocks end by themselves, also if the service stops. The journal shows how
  many packets each one dropped. Of more than 65,536 blocks at a time, the least
  used fall back to `429`, and their count is lost.
- Needs Linux 5.8, an Ethernet interface and the capabilities the installer gives
  the service (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`). Without them the service
  runs on with `429`.

## Public diagnostic page

`CONNGUARD_PUBLIC_CHECK_PATH=/fingerprint-visualization-demo` serves ConnGuard's
diagnostic page at that path of the site, to everybody and without a clearance.
Off by default. The page shows visitors, bots among them, what was found about
them: use it for demonstrations, not on a site under attack.

## Limits

- Monitoring, webhooks and API clients do not pass the check. Let them in with
  `allow` rules, `allow_nets` or `allow_paths` and authenticate them at the site.
- A new block does not end WebSockets that are open.
- Rules have no recurring times (every night, weekdays).
- Limits and events belong to one host; [several nodes](scaling.md#several-nodes) do not
  share them.
- CORS preflights carry no cookie. APIs called from other origins need
  `allow_paths`.
- A clearance can be reused with the same User-Agent until it expires. It does
  not replace a login, CSRF tokens or rate limits.
- Visitors need JavaScript, cookies and, for the proof of work, WebAssembly.
- The check runs on the site's origin. It writes a temporary file, `cg_frost.bin`,
  to the origin private file system and the keys `cg-cleared` and `cg-again` to
  `sessionStorage`.
- Request trailers are not forwarded to the site.
- An upload that sends nothing for 60 seconds ends.
- One process holds the open checks. A restart ends them, not the clearances.
- Certificate renewal with certbot's standalone mode stops the service for some
  seconds.
- Above 1,024 HTTP/3 connections browsers fall back to HTTP/2.
