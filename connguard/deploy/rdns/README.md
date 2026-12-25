# Reverse DNS (optional)

ConnGuard can ask for the reverse name of a visitor's address and use it beside
the ASN: names of hosting machines and VPN exits differ from those of access
networks. It is **off by default**, and `install.sh` does not set it up,
because a lookup tells the DNS servers of the visitor's address block that your
server asked about that address.

## 1. Tell your visitors

Change your privacy notice first. It should say what is asked (the
reverse-DNS name of the address), who sees the question (the DNS servers that
publish names for that block, run by the visitor's provider or a service working
for it), and how long the answer is kept (up to 30 minutes in the process and in
the local resolver). On the public page, raise
`data-ver` of the banner in `src/public_check.html` and build without `--prebuilt`:
returning visitors then see it again.

## 2. Local resolver

ConnGuard only accepts a resolver on loopback, so that addresses never pass
through somebody else's. Copy the settings **before** you install unbound, so
that it never runs with its defaults:

```sh
cd connguard/deploy/rdns
sudo install -D -m 644 etc/unbound/unbound.conf.d/connguard-rdns.conf \
  /etc/unbound/unbound.conf.d/connguard-rdns.conf
sudo install -D -m 644 etc/default/unbound /etc/default/unbound
sudo apt-get install unbound

sudo install -m 644 etc/systemd/system/unbound-rdns-flush.* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now unbound-rdns-flush.timer
```

Check that the host's own resolver has not changed (`resolvectl status`), that
unbound listens on `127.0.0.1:5335` only (`ss -lunp`), and that it answers:

```sh
dig -p 5335 @127.0.0.1 -x 8.8.8.8 +short
```

## 3. ConnGuard

```sh
sudo install -D -m 644 etc/systemd/system/connguard.service.d/rdns.conf \
  /etc/systemd/system/connguard.service.d/rdns.conf
sudo systemctl daemon-reload
sudo systemctl restart connguard
```

The journal then says `rDNS: PTR lookups on, resolver 127.0.0.1:5335`.
