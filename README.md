# ConnGuard

Self-hosted bot, proxy and VPN detection that reads the connection itself.

[![CI](../../actions/workflows/guard-ci.yml/badge.svg)](../../actions/workflows/guard-ci.yml)
![Rust 1.98+](https://img.shields.io/badge/rust-1.98%2B-orange)
![Linux](https://img.shields.io/badge/platform-linux-informational)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)

ConnGuard terminates TCP, TLS and QUIC, fingerprints what arrives and compares
it with what the browser reports. The result is a `score` (automation, spoofed
browser), an `anonymity` value (VPN, proxy, relay), an action and stable reason
codes.

- **Detector**: `/me` and `/api/fp/observation` return a verdict for the calling
  connection.
- **WAF mode**: a reverse proxy that checks a visitor on the first request,
  with an Argon2id proof of work or Cloudflare Turnstile as second step, rules by
  country, VPN, proxy, Tor, system, crawler, path and time, a web interface and an
  eBPF/XDP drop for floods.
- **Separate verifier**: the same check on its own host name, with a gate for
  nginx, Apache or an ASGI application. For sites behind a CDN or another proxy.

## Install

Debian or Ubuntu with a public IPv4 address, not behind a CDN or a load balancer
that ends connections:

```sh
# x86-64, Debian 12 or Ubuntu 24.04 and later
curl -fL https://github.com/pwn-all/ConnGuard/releases/latest/download/connguard-linux-x86_64.tar.gz | tar xz
cd ConnGuard/connguard

# in front of a site that listens on 127.0.0.1:8000
sudo DOMAIN=shop.example.com WAF_UPSTREAM=http://127.0.0.1:8000 \
  SERVER_LOCATION=off CERT_EMAIL=you@example.com deploy/install.sh --prebuilt

# or the detector alone
sudo DOMAIN=verify.example.com \
  SERVER_LOCATION=off CERT_EMAIL=you@example.com deploy/install.sh --prebuilt
```

To build it on the host instead, `git clone https://github.com/pwn-all/ConnGuard.git` and
leave out `--prebuilt`.

The installer obtains a certificate, downloads the DB-IP
Lite databases, starts the service and checks it. See
[Deployment](connguard/deploy/README.md).

### Add your latency measurements

ConnGuard compares a visitor's round trip with what is normal between their country
and **your** server. Only you can measure that, so the comparison starts switched off
(`SERVER_LOCATION=off`). To add your results:

1. Collect round trips to your server from each country. Install the detector alone and
   open `/me` from several lines there: `server.rtt_ms` counts where `server.rtt_exact` is
   `true`, `server.geo_cc` is the country. `ping -c 20 <your host>` gives a first estimate.
2. Write them to `rtt-profile.json`, `max_ms` a little above the slowest normal line.
   Countries you leave out are not compared.

   ```json
   {
     "version": 1,
     "scope": "country",
     "bands": {
       "DE": { "min_ms": 0, "max_ms": 85 },
       "GB": { "min_ms": 0, "max_ms": 105 }
     }
   }
   ```
3. Install it from `ConnGuard/connguard`, as above. Invalid profiles are refused.

   ```sh
   sudo install -m 644 rtt-profile.json /opt/connguard/connguard/geoip/
   sudo SERVER_LOCATION=custom deploy/install.sh --prebuilt
   # "bands measured to custom profile" and "loaded geoip/GeoLite2-Country.mmdb"
   sudo journalctl -u connguard | grep -E "geo-RTT|GeoIP" | tail -2
   ```

Servers in Frankfurt, Mumbai and Kuala Lumpur can use the
[measured tables](docs/rtt-bands.md) that come with it: `SERVER_LOCATION=frankfurt`,
`mumbai` or `kuala-lumpur`. Choosing the limits well, and bands by region:
[RTT calibration](connguard/deploy/GEO_RTT.md). Measurements of another city are
[welcome](CONTRIBUTING.md#adding-a-measured-location).

### Try it locally

```sh
sudo apt-get install build-essential cmake clang pkg-config libpcap-dev
cd connguard && cargo build --locked --release
mkdir -p ssl && openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=localhost" \
  -keyout ssl/privkey.pem -out ssl/fullchain.pem
sudo env IFACE=lo SERVER_LOCATION=off HTTPS_BIND_ADDR=127.0.0.1:443 \
  HTTP_BIND_ADDR=127.0.0.1:80 TURN_BIND_ADDR=127.0.0.1:3478 target/release/axum-static-https
```

Open `https://localhost/`. Root is needed for the packet capture. Port 8443
([`BEACON_PORT`](docs/configuration.md)) answers on all addresses.

## Documentation

| Document | Contents |
| --- | --- |
| [WAF mode](docs/waf.md) | first-visit check, rules, web interface, proof of work, live settings, XDP |
| [Scaling](docs/scaling.md) | several site servers, several nodes, health and stopping |
| [Detection](docs/detection.md) | signals, weights, blind spots |
| [Architecture](docs/architecture.md) | listeners, capture, scoring, modules |
| [API](docs/api.md) | endpoints, verdict format, the two scorers |
| [Configuration](docs/configuration.md) | environment variables and files |
| [Comparison](docs/comparison.md) | the same browsers against other site gates and detectors |
| [Deployment](connguard/deploy/README.md) | installer, DNS, ports, moving hosts |
| [Separate verifier](integrations/README.md) | generated setup for nginx, Apache and ASGI |
| [nginx gate](integrations/nginx/README.md) | policy, protocol, manual setup |
| [RTT calibration](connguard/deploy/GEO_RTT.md), [band sources](docs/rtt-bands.md) | round-trip bands per country |
| [Security controls](docs/security.md) | OWASP, MITRE and ISO 27001 mapping, checks |
| [Contributing](CONTRIBUTING.md), [Security](SECURITY.md) | build, tests, reports |

## License

[Apache License 2.0](LICENSE). Bundled third-party data and fonts are listed in
[NOTICE](NOTICE). GeoIP databases are not included.
