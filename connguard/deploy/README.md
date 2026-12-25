# Deploying ConnGuard

`install.sh` installs ConnGuard on a Debian or Ubuntu host, or updates an
existing install. `install.sh --help` lists its settings; the service's own are
in [Configuration](../../docs/configuration.md).

```sh
cd connguard

# a new host
sudo DOMAIN=verify.example.com SERVER_LOCATION=off CERT_EMAIL=you@example.com deploy/install.sh

# a new host in front of a site (docs/waf.md)
sudo DOMAIN=shop.example.com WAF_UPSTREAM=http://127.0.0.1:8000 \
  SERVER_LOCATION=off CERT_EMAIL=you@example.com deploy/install.sh

# an update: rebuild, install, restart, check; keeps the settings
# (an install without DOMAIN= in host.conf needs it once)
sudo deploy/install.sh

# what is running, and what is still to do outside the host; changes nothing
sudo deploy/install.sh --check
```

For a verifier that checks visitors for other hosts, see
[integrations](../../integrations/README.md).

The host needs a public IPv4 address of its own. ConnGuard fingerprints the
connections it receives, so no CDN, TLS proxy or load balancer that ends connections
may stand in front of it. [Several nodes](../../docs/scaling.md#several-nodes) need one
that passes packets on.

It installs the packages and Rust via rustup, builds with
`--locked`, saves the previous install to `/root/deploy-backups/`, installs
into `/opt/connguard/connguard`, creates the user `connguard`, writes
`connguard.service` (from `systemd/`) and its drop-in `host.conf` (`DOMAIN`, capture
interface, `SERVER_LOCATION`, the DNS-leak probe's addresses, `WAF_UPSTREAM`,
`XDP_DROP`, `CONNGUARD_ADMIN_ADDR`), starts the service and checks it.

With `--prebuilt` it takes the binary of a
[release](https://github.com/pwn-all/ConnGuard/releases) in place of Rust and the build.
That the release workflow made the archive shows

```sh
gh attestation verify connguard-linux-x86_64.tar.gz -R pwn-all/ConnGuard \
  --signer-workflow pwn-all/ConnGuard/.github/workflows/release.yml
```

## Container

[`container/`](container) has a `Dockerfile` and a `compose.yaml`, for Linux hosts with Docker
Compose 2.24 or later:

```sh
cd connguard/deploy/container
cat > .env <<'EOF'
WAF_UPSTREAM=http://127.0.0.1:8000
IFACE=eth0
SSL_DIR=/etc/ssl/shop
GEOIP_DIR=/opt/geoip
EOF
docker compose up -d --build
```

- It uses the host's network. Behind Docker's port mapping it would fingerprint
  Docker's proxy.
- `SSL_DIR` holds `fullchain.pem` and `privkey.pem` as files of root, no links as in
  certbot's `live/`. `GEOIP_DIR` holds the two databases under their GeoLite2 names. You
  renew both and restart the container.
- A user of the [web interface](../../docs/waf.md#web-interface):
  `docker compose exec connguard connguard --admin-user anna`.
- The key, `guard.json` and its history are in the volume `state`. For
  [several nodes](../../docs/scaling.md#nodes) write `FP_HMAC_SECRET=` into
  `secret.env` beside `compose.yaml`.
- The container's files are read only, and it has two [capabilities](#rights). To
  drop blocked addresses [in the kernel](../../docs/waf.md#xdp-drop) it needs three
  more: add `COMPOSE_FILE=compose.yaml:xdp.yaml` to `.env`.

## Rights

| | |
|---|---|
| User | `connguard`, no login |
| Capabilities | `CAP_NET_BIND_SERVICE`, `CAP_NET_RAW`; with `XDP_DROP` also `CAP_NET_ADMIN`, `CAP_BPF`, `CAP_PERFMON` |
| Writes to | `/var/lib/connguard`, `/var/log/connguard` |
| Program, pages, databases | root's, read only |
| TLS key | read by systemd and handed over (`LoadCredential=`) |
| Sandbox | `systemd-analyze security connguard` |

A site on a Unix socket (`SNI_PASSTHROUGH_SOCKET`) has to let the user `connguard`
reach it. `CONNGUARD_EVENT_LOG` and `REQUEST_LOG_PATH` have to be in one of the two
directories above.

An install that ran as root is moved by the update: its `fp_secret.key`,
`guard.json`, `guard.history/` and `admin-users.json` are copied to
`/var/lib/connguard`. To go back, restore the unit, the drop-in and the program from
`/root/deploy-backups/`; the old copies in `$PREFIX` are still there. Delete them once
you no longer need that.

After that update, `/robots.txt` and `/.well-known/` in the default `allow_paths` let
through only `GET` and `HEAD` without a query. Add the exact path to
[`guard.json`](../../docs/waf.md#live-settings) if programs ask for more there, such
as `/.well-known/webfinger`.

## What git does not hold

| What | Where on the host | How the script gets it |
|---|---|---|
| ASN and Country databases | `$PREFIX/geoip/*.mmdb` | `FROM_HOST`, else DB-IP Lite, or GeoLite2 with your own MaxMind account; see below |
| HMAC key | `/var/lib/connguard/fp_secret.key` | `FROM_HOST` (comparison hashes carry over), else written at first start |
| TLS certificate | `/etc/letsencrypt` | `FROM_HOST`, else certbot (standalone, TCP 80) once `DOMAIN` resolves to the host; until then a 30-day self-signed one |

### GeoIP databases

Without credentials the installer takes [DB-IP Lite](https://db-ip.com/db/lite.php),
which needs no account, and saves it under the GeoLite2 names. DB-IP publishes
new files each month: `connguard-geoip.timer` looks for them daily, has ConnGuard
read a file through before it replaces the old one, and restarts the service. A
failed download keeps the old files. The
license (CC BY 4.0) asks for the link to DB-IP that the pages carry, so keep it
if you change them.

With databases from elsewhere the timer is off. To move from GeoLite2 to DB-IP
Lite, delete `$PREFIX/geoip/GeoLite2-ASN.mmdb` and `GeoLite2-Country.mmdb` and
run the installer again without MaxMind credentials.

### MaxMind credentials

To use GeoLite2 instead, obtain an account ID and a license
key from your own [MaxMind account](https://www.maxmind.com/en/accounts/current/license-key).
Supply both to replace DB-IP Lite, to download a missing database or with
`--update-geoip`; each archive is checked against its SHA-256. Nothing refreshes
GeoLite2 on its own.

For an interactive Bash session, read the key without putting its value in shell
history or command arguments, then preserve these two variables through `sudo`:

```bash
set +xv
read -rp 'MaxMind account ID: ' MAXMIND_ACCOUNT_ID
read -rsp 'MaxMind license key: ' MAXMIND_LICENSE_KEY
printf '\n'
export MAXMIND_ACCOUNT_ID MAXMIND_LICENSE_KEY
sudo --preserve-env=MAXMIND_ACCOUNT_ID,MAXMIND_LICENSE_KEY \
  DOMAIN=verify.example.com SERVER_LOCATION=off CERT_EMAIL=you@example.com deploy/install.sh
unset MAXMIND_ACCOUNT_ID MAXMIND_LICENSE_KEY
```

For unattended deployment, inject these variables from your secret manager;
do not commit them or place them in the service unit. The installer disables
shell tracing and sends Basic authentication to curl through stdin rather than
process arguments. One variable without the other is refused before the host is
changed.

## Outside the host

DNS, in the parent zone of `DOMAIN` (here `verify.example.com`):

```
verify.example.com.      A    <public IPv4>
ns-probe.example.com.    A    <public IPv4>            glue of the DNS-leak probe
dns.verify.example.com.  NS   ns-probe.example.com.    delegation to the probe
```

No AAAA for the site: the host's IPv6 is for the WebRTC leak check. The beacon,
and outside WAF mode the web server, listen on it too.

Inbound ports, on the host firewall and the provider's panel firewall.
`install.sh --open-firewall` allows them and SSH in ufw. If ufw was off, it also
turns it on and drops inbound traffic no rule allows; if it was on, the default
policy stays as it is. Rules you saved earlier stay in force either way, so
review them. Without ufw it changes nothing.

| Port | What |
|---|---|
| tcp 80 | HTTP → HTTPS redirect; Let's Encrypt renewals (certbot standalone stops connguard meanwhile) |
| tcp 443 | HTTPS (HTTP/1.1, HTTP/2) |
| udp 443 | HTTP/3 (QUIC) |
| tcp 8443 | beacon: fresh TCP handshakes for the OS fingerprint (`BEACON_PORT`) |
| udp 3478 | WebRTC/TURN probe, IPv4 and IPv6 |
| udp 53 | DNS-leak probe, authoritative for `dns.<DOMAIN>`, bound to the public address; not with `DNS_PROBE_ENABLED=0` |

Set `SERVER_LOCATION=off` for a new endpoint while collecting measurements.
Use `SERVER_LOCATION=custom` with a profile measured against your verifier.
The built-in profiles describe [three particular hosts](../../docs/rtt-bands.md)
in Frankfurt, Mumbai and Kuala Lumpur. A different provider, route or availability zone in the
same city can need different bands. See the [Geo-RTT calibration guide](GEO_RTT.md).

Limits per process:

| What | Limit |
|---|---|
| TCP connections | 4,096 per address |
| QUIC connections | 256 per address, 1,024 in all; handshake 10 s, idle 45 s |
| Requests to ConnGuard's own endpoints | 64 per address; 1,024 in all, HTTP/3 counted apart; 30 s each |
| Requests forwarded to the site | 1,024 per address, and as many WebSockets; an upload may pause for 60 s |
| Request headers | 30 s over HTTP/1.1; over HTTP/3 10 s and 256 unread per address |
| WebSocket RTT probes | 64 per address, 256 in all; 45 s each |

TCP connections are also limited in all, [by memory](../../docs/scaling.md#larger-host).

Each address gets a quarter of its limit while many are open in all: half of the
number in all, 16,384 TCP connections, 8,192 requests or WebSockets to the site, 2,048
unread headers.
An address is one IPv4 address or an IPv6 /64. Private addresses, and all of them
with `TRUSTED_FRONT_PROXY=1`, have no limit of their own.

Reverse-DNS lookups of visitors are off and not installed by `install.sh`. To turn them
on, follow [rdns/README.md](rdns/README.md). In WAF mode, visitors who say they are a
search engine are looked up without them, by [rules](../../docs/waf.md#rules) that ask
for it: the reverse name at the first name server of `/etc/resolv.conf`, its address
through the system's resolver.

## Moving to a new host

1. Give the new host root SSH access to the old one (its key in the old
   host's `/root/.ssh/authorized_keys`, or log in with `ssh -A`): `FROM_HOST`
   copies `DOMAIN`'s certificate, the two GeoIP databases and `fp_secret.key` over it.
2. Clone the repository on the new host.
3. In `connguard/`, with the old host's address and the new one's `SERVER_LOCATION`:
   `sudo DOMAIN=verify.example.com FROM_HOST=root@192.0.2.10 SERVER_LOCATION=off deploy/install.sh`.
   With the copied certificate the site already works there; try it from
   outside with `curl --resolve verify.example.com:443:198.51.100.20 https://verify.example.com/`,
   the new host's address in the middle.
4. Point the A records of `DOMAIN` and `ns-probe` at the new address; the NS
   delegation does not change. Both hosts serve until the old TTL runs out.
5. `sudo deploy/install.sh --check` on the new host until the DNS lines are ok,
   then stop the old one: `systemctl disable --now connguard`. Take the new host's
   key out of the old host's `authorized_keys` and delete the old host's copies of the
   certificate and `fp_secret.key`.

Not copied: `rtt-profile.json` (remeasure the bands after a move), `guard.json`,
`guard.history/`, `admin-users.json`,
and the settings in `host.conf`, `WAF_UPSTREAM` among them.
