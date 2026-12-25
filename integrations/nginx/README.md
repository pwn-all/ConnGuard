# nginx gate

Protects a site behind nginx with a ConnGuard verifier on a separate host name.
Use it when the site sits behind a CDN or another proxy. When ConnGuard can
receive the site's connections itself, [WAF mode](../../docs/waf.md) needs none
of the parts below.
[`setup.py`](../README.md) generates and installs what this page does by hand.

```mermaid
sequenceDiagram
    participant B as Browser
    participant N as Site nginx
    participant G as Python gate
    participant V as ConnGuard verifier
    participant A as Application
    B->>N: GET protected page, no clearance
    N->>G: auth_request
    G-->>N: 401
    N->>G: Start safe navigation
    G-->>B: Transaction cookie + signed redirect
    B->>V: GET /guard/check
    V-->>B: Check page
    B->>V: Probes, /me, /api/fp/observation
    B->>V: POST /guard/complete (second step if asked)
    V-->>B: Registered callback + one-time code
    B->>N: GET callback with code and state
    N->>G: Callback + transaction cookie
    G->>V: Signed POST /guard/redeem
    V-->>G: Decision, audience, UA, expiry
    G-->>B: HttpOnly clearance + original path
    B->>N: GET protected page + clearance
    N->>G: auth_request
    G-->>N: 204
    N->>A: Forward
```

DNS of the verifier points directly at its host. The gate never calls `/me`
itself: that would measure the gate's connection. A score sent by the browser is
ignored.

## Files

| File | Purpose |
|---|---|
| `guard_gate.py` | ASGI gate (standard library): HMAC clearance, code exchange, SQLite transactions |
| `nginx.conf.example` | full configuration with `auth_request`, callback routes, overwritten trust headers |
| `connguard-gate.service` | loopback Uvicorn with two workers and systemd restrictions |
| `generate_config.py` | writes two random keys into private environment files |
| `test_guard_gate.py` | authorization, replay, race, CSRF, expiry, redirect, rotation, outage tests |
| `smoke_nginx.py` | nginx, ASGI and origin routing with a **stub detector** |

## Install

1. Install the verifier with the [installer](../../connguard/deploy/README.md)
   and keep the clocks of all hosts synchronized.

2. Generate the keys on a trusted host. The command fails if the directory
   exists; files are mode `0600`:

   ```bash
   python3 integrations/nginx/generate_config.py \
     --site https://site.example.com \
     --verifier https://verify.example.com \
     --output ./private-guard-config
   ```

3. Verifier host: add `verifier.env` as an `EnvironmentFile` of
   `connguard.service`.

   ```ini
   CONNGUARD_GUARD_ORIGIN=https://verify.example.com
   CONNGUARD_GUARD_CLIENTS='[{"audience":"site.example.com","secret_hex":"<64 random lowercase hex characters>","callback":"https://site.example.com/__connguard/callback"}]'
   CONNGUARD_GUARD_ALLOW_OBSERVE=0
   ```

   The callback is matched exactly. An audience has 1–128 characters of letters,
   digits, `.`, `_`, `-`. Up to 32 audiences, each with its own key.

4. Site host: Python 3.11 or later and nginx with
   `--with-http_auth_request_module`. Create the user `connguard-gate`, install
   the code at `/opt/connguard`, `gate.env` as `/etc/connguard-gate.env`
   (root, `0600`) and the systemd unit.

   ```bash
   python3 -m venv /opt/connguard-gate-venv
   /opt/connguard-gate-venv/bin/pip install --require-hashes --only-binary :all: -r integrations/nginx/requirements.txt
   ```

5. Adapt all of `nginx.conf.example`: host name, certificates, origin port,
   location policies. Run `nginx -t` before the reload.

6. Bind the application to loopback or a private network that only nginx
   reaches. It may trust `X-ConnGuard-Verified` from nginx only, which overwrites
   the header. The example sets `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Host`,
   `-Port` and `-Proto` and empties the other names applications read an address or a
   path from: add those yours reads.
7. A location of your own is behind the gate, as `auth_request` stands at the server.
   Its own `proxy_set_header` or `add_header` replaces all of the server's: repeat them
   there.

## Policy

| Verdict | Result |
|---|---|
| `clean` and `allow`, evidence complete | clearance |
| `observe`, `challenge`, or a report with incomplete evidence | [proof of work](../../docs/waf.md#proof-of-work) or [Turnstile](../../docs/waf.md#turnstile), then clearance |
| `block`, `review_block`, [a driver's traces](../../docs/waf.md#check), a scorer without a report, another address than the check began from | refused |

- In the verifier's [`guard.json`](../../docs/waf.md#live-settings), `"pow": "off"`
  refuses the second row and `"pow": "always"` asks the first one for the second
  step too.
- `CONNGUARD_GUARD_ALLOW_OBSERVE=1` with `CG_ALLOW_OBSERVE=1` admits
  `observe`/`allow_log` without a second step. The stricter setting wins.
- Update the gate before you turn Turnstile on: an older one refuses the
  verdict `turnstile`.
- Complete evidence: both scorers' reports, medium or high coverage, an exact SYN
  or JA4, healthy capture, delivered images and CSS.

Only top-level HTML `GET` navigation is redirected. API requests, fetches,
prefetches and unsafe methods get a JSON `401` with a verification URL and are
never replayed:

```javascript
async function protectedRequest(url, options) {
  const response = await fetch(url, { ...options, credentials: "same-origin" });
  if (response.status === 401) {
    const error = await response.clone().json().catch(() => null);
    if (error?.error === "verification_required") {
      const back = location.pathname + location.search;
      location.assign("/__connguard/start?return=" + encodeURIComponent(back));
      throw new Error("Browser verification required; submit again after returning");
    }
  }
  return response;
}
```

The return path is validated: absolute and protocol-relative URLs, backslashes,
fragments, dot segments, control characters and guard paths are rejected, encoded
ones too.

## Failures

- Backend and storage errors refuse new admissions. Signed clearances stay valid
  until they expire.
- A failed code exchange ends the transaction; the visitor starts a new check.
- The gate and nginx log no scores, nonces, codes or keys; nginx logs paths only
  and no callbacks. Check the logs of a CDN or APM in front. The verifier logs
  [scores with the network prefix](../../docs/architecture.md#state-and-privacy).

## Lifetimes and rotation

| What | Lifetime |
|---|---|
| authorization request and check, second step included | 120 s, once |
| callback code | 30 s, once |
| clearance | 300 s at most, reusable |

- The clearance is host-only, `Secure; HttpOnly; SameSite=Lax`, bound to audience,
  policy epoch and User-Agent, not to the address. It can be reused with the same
  User-Agent if stolen.
- Cookie key rotation: keep the old key in `CG_PREVIOUS_COOKIE_KEY_HEX` for one
  cookie lifetime.
- A higher `CG_POLICY_EPOCH` revokes all clearances, for example after a change of
  the detector's policy.
- A new verifier key invalidates outstanding requests and codes.

## Limits

- The gate does not replace a login, CSRF tokens, idempotency or rate limits.
- A WebSocket is authorized when it opens; an expired cookie does not close it.
- Gate workers share one local SQLite file. Several hosts need a shared atomic
  store.
- The verifier keeps its state in one process: 20,000 open checks, 256 per
  address; at a limit spent and unused ones are dropped first. Over 20,000
  authorization requests within their lifetime get `429 capacity`. Page, scorers,
  completion and redemption have to reach the same process.
- Behind a CDN, nginx and the gate see its address and limit all visitors of an
  edge as one. Restore the visitor's with `set_real_ip_from` (the CDN's ranges
  only) and `real_ip_header`.
- nginx rate limits do not protect the verifier's own origin; see its
  [limits](../../connguard/deploy/README.md).

## Checks

```bash
python3 -m unittest discover -s integrations/nginx -p 'test_*.py' -v
python3 integrations/nginx/smoke_nginx.py --require-nginx
```

Before enforcement, test the whole path with the browsers of your visitors:
Safari, Firefox, Chromium, mobile, corporate proxies, image blockers, slow
devices, disabled JavaScript and cookies, HTTP/3 unavailable.

## Protocol

Signed envelope: `base64url(JSON).base64url(HMAC-SHA256(key, domain || payload_b64))`,
without padding. HMAC domains are `connguard-authorize-v1\n` and
`connguard-redeem-v1\n`. The cookie has a separate key and
`connguard-clearance-v1\n`. Test vectors:
`connguard/tests/fixtures/guard_protocol.json`.

| Message | Claims |
|---|---|
| authorize | `audience`, 64-hex `nonce`, 64-hex `ua_sha256`, Unix `issued_at`, `expires_at` (120 s at most) |
| redeem | `audience`, `nonce`, 64-hex `code`, `issued_at`, `expires_at` (30 s at most) |
| granted `action` | `clean`, `pow`, `turnstile`, or `observe` with both settings above |

Clock skew: 5 seconds. Unknown claims and duplicate fields are rejected. The
redemption request is `{"request":"<signed envelope>"}` over HTTPS, without
redirects.
