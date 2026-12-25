# API

The full schema is served by a running instance at `/openapi.json` and
`/docs/api`; `/ws` and `/guard/*` are described only here. This page explains what
the endpoints are for.

## Endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /` | demo page with the probe, decoys and a one-load token |
| `GET /me` | verdict on what the server alone observed |
| `POST /me` | the same, merged with the browser's report |
| `POST /api/fp/observation` | the second scorer (v21): normalized fingerprint, risk breakdown, short-term comparison hashes |
| `GET /api/fp/server-observed` | the server's half of an observation |
| `GET /api/status` | service status and links |
| `GET /ws` | WebSocket round-trip measurement, needs a page token |
| `/guard/check`, `/guard/complete`, `/guard/redeem` | first-visit authorization, off unless configured |

On a separate verifier with `CONNGUARD_PUBLIC_CHECK_PATH=off`, `/me`,
`/api/fp/observation` and `/api/fp/server-observed` answer with an acknowledgement and
no verdict: only the check reads them, on the server.

In [WAF mode](waf.md) these paths belong to the site. ConnGuard has `/me`,
`/api/fp/observation`, `/ws` and `/guard/complete` below `/__connguard/`, the first two
with an acknowledgement only. With `CONNGUARD_PUBLIC_CHECK_PATH` set, the public page
gets its verdicts below `/__connguard/demo/`.

The browser sends raw observations. The server computes every point, and
ignores any score or action a client sends.

## Reading a verdict

```jsonc
{
  "policy_version": "…",
  "score": 40,                       // automation axis
  "action": "observe",
  "anonymity": 45,                   // VPN / proxy axis, never blocks by itself
  "anonymity_flags": ["VPN", "datacenter"],
  "roaming": null,                   // or the country a phone probably roams in
  "site_risk": { "usual": 40, "government": 51, "financial": 54 },
  "signals": [
    { "code": "network.vpn_proxy", "category": "network", "message": "…" }
  ],
  "evidence_confidence": "high",     // how much was observed, not how sure the verdict is
  "insufficient_evidence": false,
  "server": { "…": "every server-side observation" }
}
```

Branch on `signals[].code`. The messages are for people and may change.

## The two scorers

| Scorer | Allow | Observe | Challenge | Upper action |
| --- | --- | --- | --- | --- |
| `/me` | 1–25 `clean` | 26–50 `observe` | 51–75 `challenge` | 76–100 `block` |
| v21 | 0–29 `allow` | 30–59 `allow_log` | 60–79 `challenge` | 80–100 `review_block` |

The upper action needs two kinds of evidence with 10 points each, else it is
`challenge`. `/me` tells network, behaviour, decoys and browser report apart,
v21 only browser report and network. `navigator.webdriver` and a crafted scanner
SYN need no second kind.

Both read the same observations and share most rules. The demo page
shows the stricter of the two and caps v21's `review_block` at `challenge`.

- Missing JavaScript does not mean a bot, and an accepted partial report does
  not mean that a complete check ran.
- A page token ties observations to one page load. It is not a login token.
- A verdict on the screen is not an access decision. For that, use WAF mode or
  the nginx gate.

## Protecting an application on first visit

[WAF mode](waf.md) does this without further parts. The
[nginx gate](../integrations/nginx/README.md) does it on a separate origin:

1. nginx asks the gate about every request to a protected location with
   `auth_request`.
2. The gate starts a transaction bound to the browser and redirects it to the
   verifier with a signed request.
3. `GET /guard/check` serves a page that runs the probe.
4. `POST /guard/complete` decides. Before both scorers have a report it answers
   `409 {"error":"incomplete"}`, after a blocking verdict or from another address
   than the page's `403`. With an incomplete report, missing images or a verdict
   short of `clean` and `allow` it answers
   `{"pow":{"salt","memory_kib","iterations","difficulty"},"expires_in":<seconds>}`
   and expects the same request again with `"pow": <nonce>`; with
   [Turnstile](waf.md#turnstile) keys `{"turnstile":<site key>,"expires_in":<seconds>}`
   and `"turnstile": <token>`. A score sent by the client authorizes nothing.
5. `POST /guard/redeem` exchanges a one-time code, server to server.
6. The gate sets a host-only `Secure; HttpOnly; SameSite=Lax` cookie and checks
   it on the following requests.

The guard is off until `CONNGUARD_GUARD_ORIGIN` and `CONNGUARD_GUARD_CLIENTS`
are set; half a configuration stops the start. `clean` together with `allow`
gets in, `observe` and `challenge` after a [second step](waf.md#check),
`block`, `review_block` and [a driver's traces](waf.md#check) never.

The verifier keeps its transactions in one process. Several gate workers can
share one SQLite file, but several hosts need a shared atomic store.

## Do not hide the verifier

A CDN or a TLS-terminating proxy in front of ConnGuard replaces the visitor's
SYN, ClientHello and HTTP preface with its own, and forwarded headers cannot
bring them back. Point the verifier's DNS name directly at the host.
