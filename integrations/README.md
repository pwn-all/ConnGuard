# Separate verifier

ConnGuard checks visitors on a host name of its own. A gate in front of the
application admits those who passed. When ConnGuard can receive the site's
connections itself, [WAF mode](../docs/waf.md) needs none of this.

| Frontend | Protects | Gate |
| --- | --- | --- |
| `nginx` | a local application | `auth_request`, [protocol and policy](nginx/README.md) |
| `apache` | a local application | `mod_lua`, Apache 2.4 |
| `api` | an ASGI application | middleware in the same process |

## Hosts

- **Verifier**: a public IPv4 address, not behind a CDN or proxy. Inbound TCP 80,
  443, 8443 and UDP 443, 3478.
- **Site**: its own host name and certificate. The application listens on
  loopback; an address that bypasses the gate bypasses the check.
- Clocks of both hosts are synchronized.

## Configure

```sh
python3 integrations/setup.py --frontend nginx \
  --site https://site.example.com --verifier https://verify.example.com \
  --backend 127.0.0.1:8000 --output ./guard-bundle
```

The directory holds new private keys, is mode `0700` and ignored by git. An existing
one is not overwritten. Delete it on every machine once both hosts are installed.

| Option | Default | Meaning |
| --- | --- | --- |
| `--frontend` | required | `nginx`, `apache` or `api` |
| `--backend` | `127.0.0.1:8000` | the application, IPv4 loopback only |
| `--cert`, `--key` | `/etc/letsencrypt/live/<site>/` | certificate chain and key of the site |
| `--app` | | `module:object` of the application, with `api` |
| `--machine-key` | off | a key for clients without a browser, with `api` |
| `--public-check [PATH]` | off | serves the diagnostic page on the verifier, at `/public_check` unless given |
| `--turnstile-site-key`, `--turnstile-secret-file` | off | [Cloudflare Turnstile](../docs/waf.md#turnstile) as the second step; the widget belongs to the verifier's host name |
| `--allow-observe` | off | admits `observe` without a second step |
| `--install-site` | off | runs `install-site.sh` afterwards |

## Install

Verifier, with `host.env` and `verifier.env` of the bundle and a checkout of this
repository:

```sh
sudo CERT_EMAIL=you@example.com integrations/install-verifier.sh ./guard-bundle
```

It runs the [installer](../connguard/deploy/README.md), without the DNS-leak probe
and round-trip bands on a new host. The settings are kept in
`/etc/connguard-verifier.env`; restart `connguard` after a change. A verifier
serves up to 32 sites: for another one, add the client of its bundle to
`CONNGUARD_GUARD_CLIENTS` there. The installer does not write over that file:
once you have changed it, update with `connguard/deploy/install.sh` instead.

Site, nginx or Apache on Debian 12, Ubuntu 24.04 or later:

```sh
sudo integrations/install-site.sh ./guard-bundle
```

It adds one virtual host and `connguard-gate.service`, and removes both again if
the configuration or a final request fails. It does not touch a virtual host
that already serves the name, on port 80 or 443: disable that one first. The
final requests go to every address of the host, IPv6 too.

Port 80 redirects to HTTPS, except for ACME challenges in `/var/www/html`
(`certbot --webroot -w /var/www/html`). Request bodies are limited by nginx's own
`client_max_body_size`, 1 MB unless you set it.

The application gets no request header with an underscore in its name: many read
`X_Real_IP` as `X-Real-IP`. Apache also removes every `X-Forwarded-*`, `X-Original-*`
and `X-ConnGuard-*` of the client; nginx only the names listed in the virtual host.

To update the gate, run the steps of [Remove](#remove) and install again with the
same bundle; without it, copy `nginx/guard_gate.py` to `/opt/connguard-integration/`
and restart `connguard-gate`.

API, from the application's directory and Python environment, as the application's own
user (root is refused):

```sh
./guard-bundle/run-api.sh --install-deps
```

`--install-deps` sets `uvicorn`, `click` and `h11` to the versions of
`requirements.txt` in that environment. If the application needs other ones, install
uvicorn yourself and leave it out.

As a service, with a port below 1024 and a certificate only root can read:

```ini
[Service]
User=myapp
WorkingDirectory=/srv/myapp
Environment=CONNGUARD_PYTHON=/srv/myapp/venv/bin/python
ExecStart=/srv/myapp/guard-bundle/run-api.sh
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
LoadCredential=tls.crt:/etc/letsencrypt/live/api.example.com/fullchain.pem
LoadCredential=tls.key:/etc/letsencrypt/live/api.example.com/privkey.pem
NoNewPrivileges=yes
Restart=on-failure
```

It serves HTTPS with Uvicorn on `CONNGUARD_API_BIND` (`0.0.0.0`) and
`CONNGUARD_API_PORT` (`443`). Behind another proxy all visitors would share that
proxy's address and its limits. Clients with the machine key send it as
`X-ConnGuard-API-Key`; the application still checks its own `Authorization`.
Further arguments go to Uvicorn.

Every request without clearance gets a JSON `401`, page navigation and CORS
preflights too. An interactive client opens `/__connguard/start?return=/path`; a
page of another origin cannot call the API.

## Check

```sh
python3 integrations/check-install.py ./guard-bundle
```

It tests both certificates, the refusal of a request without clearance and the
start of a check. Then open the site in a browser: the check page has to return
to the address you opened. With `api`, open `/__connguard/start?return=/path`.
Try the browsers of your visitors before you enforce.

## Remove

1. Disable `connguard-site.conf` in nginx or Apache, enable the previous virtual
   host and reload.
2. `systemctl disable --now connguard-gate`.
3. Delete `/etc/systemd/system/connguard-gate.service`, `/etc/connguard-gate.env`
   and `/opt/connguard-integration`. `install-site.sh` starts only without them.

## Tests

```sh
python3 -m unittest discover -s integrations/nginx -p 'test_*.py'
python3 integrations/nginx/smoke_nginx.py --require-nginx
python3 integrations/apache/smoke_apache.py    # apache2, lua-socket
```
