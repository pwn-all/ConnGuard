#!/usr/bin/env bash
# Full deploy of connguard on a Debian/Ubuntu host, or an update of one that
# runs it: packages, Rust, build, install into $PREFIX, GeoIP databases, TLS,
# systemd, start, checks, then what still has to be done outside the host
# (DNS records, the ns-probe delegation, open ports). Re-running it updates the
# code and keeps the certificate, the GeoIP databases and /var/lib/connguard.
#
#   sudo DOMAIN=verify.example.com SERVER_LOCATION=off CERT_EMAIL=you@example.com deploy/install.sh
#   sudo DOMAIN=... FROM_HOST=root@<old server> SERVER_LOCATION=... deploy/install.sh   # migration
#   sudo deploy/install.sh --check  # checks and the DNS/port notice only, changes nothing
#
# Options:
#   --check           check the running install, change nothing
#   --update-geoip    download fresh GeoIP databases (else only missing ones)
#   --prebuilt        install target/release/axum-static-https as it is in the
#                     checkout (built elsewhere: same arch, a glibc no newer
#                     than this host's); no Rust, no build
#   --open-firewall   allow ssh and connguard's ports in ufw, and turn ufw on with
#                     every other inbound port dropped (else only listed)
#
# Settings (environment; defaults in brackets):
#   SERVER_LOCATION   off | custom | frankfurt | mumbai | kuala-lumpur.
#                     Use off until the verifier has its own calibration.
#                     Custom loads $PREFIX/geoip/rtt-profile.json.
#   DOMAIN            the host name ConnGuard answers on        [the running install's]
#   WAF_UPSTREAM      put ConnGuard in front of the site at this address, e.g.
#                     http://127.0.0.1:8000 (docs/waf.md); empty turns it off
#                                                               [the running install's, else none]
#   XDP_DROP          off | generic | native: drop flooding addresses with eBPF,
#                     with WAF_UPSTREAM only                    [generic with WAF_UPSTREAM]
#   ADMIN_ADDR        loopback address of the web interface, or off; with
#                     WAF_UPSTREAM only            [127.0.0.1:944 with WAF_UPSTREAM]
#   PUBLIC_IP         IPv4 the site and the ns-probe answer on  [the default route's source]
#   LOCAL_IP          IPv4 to bind the DNS probe to, when the host sits behind
#                     1:1 NAT and PUBLIC_IP is not on an interface [the default route's source]
#   IFACE             passive capture interface                 [the default route's]
#   DNS_PROBE_ENABLED 0 installs without the DNS-leak probe     [the running install's, else 1]
#   DNS_PROBE_ZONE    zone the DNS-leak probe answers           [dns.$DOMAIN]
#   NS_PROBE_HOST     its name server                           [ns-probe.<DOMAIN less its first label>]
#   GUARD_ENV_FILE    verifier.env of a bundle (integrations/README.md), kept as
#                     /etc/connguard-verifier.env, never written over another
#                     one; not with WAF_UPSTREAM
#                                                               [the kept one, if any]
#   CERT_EMAIL        Let's Encrypt account e-mail              [none]
#   FROM_HOST         user@host of a running install to copy what git lacks from:
#                     the two GeoIP databases, fp_secret.key and $DOMAIN's certificate
#                     (ssh access needed)
#   MAXMIND_ACCOUNT_ID, MAXMIND_LICENSE_KEY   your GeoLite2 download credentials [none]
#                     without them the databases are DB-IP Lite, which needs no
#                     account and is kept current by connguard-geoip.timer
#   PREFIX            install directory   [the running install's, else /opt/connguard/connguard]
#   BACKUPS           where the previous install is saved       [/root/deploy-backups]
set -euo pipefail
# Credentials must never appear in shell traces, including `bash -x install.sh`.
# Keep tracing off for this script; download authentication is sent on stdin.
set +xv
umask 022

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CRATE=$(dirname "$HERE")
[ -z "${GUARD_ENV_FILE:-}" ] || GUARD_ENV_FILE=$(realpath -- "$GUARD_ENV_FILE")
# cargo and rustup read settings from the current directory, which may be
# anybody's; the service user may not see it.
cd /
UNIT=/etc/systemd/system/connguard.service
DROPIN_DIR=/etc/systemd/system/connguard.service.d
DROPIN=$DROPIN_DIR/host.conf
VERIFIER_ENV=/etc/connguard-verifier.env
MIN_RUST=1.98
BIN=axum-static-https
SERVICE_USER=connguard
STATE=/var/lib/connguard
COMM=${BIN:0:15} # the process name ss shows (comm is cut to 15 bytes)

MODE=install OPEN_FIREWALL=0 UPDATE_GEOIP=0 PREBUILT=0
for arg in "$@"; do
  case $arg in
    --check) MODE=check ;;
    --update-geoip) UPDATE_GEOIP=1 ;;
    --prebuilt) PREBUILT=1 ;;
    --open-firewall) OPEN_FIREWALL=1 ;;
    -h | --help) sed -n '2,/^set -euo/p' "$HERE/install.sh" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg (see --help)" >&2; exit 2 ;;
  esac
done

if [ -t 1 ]; then B=$'\e[1m' R=$'\e[31m' Y=$'\e[33m' G=$'\e[32m' N=$'\e[0m'; else B='' R='' Y='' G='' N=''; fi
step() { printf '\n%s==> %s%s\n' "$B" "$*" "$N"; }
ok() { printf '  %sok%s    %s\n' "$G" "$N" "$*"; }
warn() { printf '  %swarn%s  %s\n' "$Y" "$N" "$*"; WARNINGS=$((WARNINGS + 1)); }
fail() { printf '  %sFAIL%s  %s\n' "$R" "$N" "$*"; FAILURES=$((FAILURES + 1)); }
die() { printf '%serror:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }
WARNINGS=0 FAILURES=0

# Settings a running install already has: its drop-in's, unless given. As for
# systemd, a file's go before the unit's own.
unit_env() {
  {
    systemctl show connguard -p Environment --value | tr ' ' '\n'
    systemctl show connguard -p EnvironmentFiles --value | sed -n 's/ (ignore_errors=.*//p' |
      while IFS= read -r pattern; do for file in $pattern; do cat "$file" || true; echo; done; done
  } 2>/dev/null | sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" | tail -1 | sed -E "s/^(['\"])(.*)\\1\$/\\2/"
}
route_field() { ip "-$1" route get "$2" 2>/dev/null | awk -v k="$3" '{for (i = 1; i < NF; i++) if ($i == k) { print $(i + 1); exit }}' || true; }
probe_bind=$(unit_env DNS_BIND_ADDR)

DOMAIN=${DOMAIN:-$(unit_env DOMAIN)}
[ -n "$DOMAIN" ] || die "set DOMAIN to the host name ConnGuard answers on"
PREFIX=${PREFIX:-$(sed -n "s|^ExecStart=\(/.*\)/target/release/$BIN$|\1|p" "$UNIT" 2>/dev/null || true)}
PREFIX=${PREFIX:-/opt/connguard/connguard}
[[ "$PREFIX" =~ ^/[a-zA-Z0-9._/-]+$ && ! "$PREFIX" =~ ^/(home|root|tmp|run/user)(/|$) ]] ||
  die "PREFIX must be a plain path outside /home, /root and /tmp: the service sees none of them"
BACKUPS=${BACKUPS:-/root/deploy-backups}
PARENT=${DOMAIN#*.}
LOCAL_IP=${LOCAL_IP:-${probe_bind%:53}}
LOCAL_IP=${LOCAL_IP:-$(route_field 4 1.1.1.1 src)}
PUBLIC_IP=${PUBLIC_IP:-$(unit_env DNS_ANSWER_IP)}
PUBLIC_IP=${PUBLIC_IP:-$LOCAL_IP}
PUBLIC_IP6=$(route_field 6 2606:4700:4700::1111 src)
case $PUBLIC_IP6 in fe80:* | fd* | fc* | ::1 | "") PUBLIC_IP6= ;; esac
IFACE=${IFACE:-$(unit_env IFACE)}
IFACE=${IFACE:-$(route_field 4 1.1.1.1 dev)}
if [ -f "$DROPIN" ] && [ -z "$probe_bind" ]; then DNS_PROBE_ENABLED=${DNS_PROBE_ENABLED:-0}; fi
DNS_PROBE_ENABLED=${DNS_PROBE_ENABLED:-1}
DNS_PROBE_ZONE=${DNS_PROBE_ZONE:-$(unit_env DNS_PROBE_ZONE)}
DNS_PROBE_ZONE=${DNS_PROBE_ZONE:-dns.$DOMAIN}
NS_PROBE_HOST=${NS_PROBE_HOST:-ns-probe.$PARENT}
SERVER_LOCATION=${SERVER_LOCATION:-$(unit_env SERVER_LOCATION)}
WAF_UPSTREAM=${WAF_UPSTREAM-$(unit_env WAF_UPSTREAM)}
# "off" beside no WAF_UPSTREAM was nobody's choice.
if [ -n "$(unit_env WAF_UPSTREAM)" ]; then
  XDP_DROP=${XDP_DROP:-$(unit_env XDP_DROP)}
  ADMIN_ADDR=${ADMIN_ADDR:-$(unit_env CONNGUARD_ADMIN_ADDR)}
fi
if [ -z "$WAF_UPSTREAM" ]; then XDP_DROP=off ADMIN_ADDR=off; else
  XDP_DROP=${XDP_DROP:-generic}
  # --check tells of the installed service, which may be from before it.
  if [ "$MODE" = check ]; then ADMIN_ADDR=${ADMIN_ADDR:-off}; else ADMIN_ADDR=${ADMIN_ADDR:-127.0.0.1:944}; fi
fi
REV=$(git -C "$CRATE" rev-parse --short HEAD 2>/dev/null || echo nogit)
# Credentials belong to the operator and are only needed for a download.
MAXMIND_ACCOUNT_ID=${MAXMIND_ACCOUNT_ID:-}
MAXMIND_LICENSE_KEY=${MAXMIND_LICENSE_KEY:-}

[ -n "$PUBLIC_IP" ] || die "no IPv4 default route: set PUBLIC_IP"
[ -n "$IFACE" ] || die "no default route interface: set IFACE"

location_ok() {
  case ${SERVER_LOCATION,,} in
    "" | mumbai | kuala-lumpur | kuala_lumpur | kualalumpur | kl | frankfurt | fra | custom | off) return 0 ;;
    *) return 1 ;;
  esac
}
site_re='http://[^/?#,[:space:]]+/?'
[[ -z "$WAF_UPSTREAM" || "$WAF_UPSTREAM" =~ ^$site_re(,$site_re)*$ ]] || die "WAF_UPSTREAM must look like http://127.0.0.1:8000, several with commas and no spaces"
[[ "$XDP_DROP" =~ ^(off|generic|native)$ ]] || die "XDP_DROP must be off, generic or native"
[[ "$ADMIN_ADDR" =~ ^(off|127\.[0-9.]+:[0-9]+|\[::1\]:[0-9]+)$ ]] || die "ADMIN_ADDR must be off or a loopback address like 127.0.0.1:944"
[[ "$DNS_PROBE_ENABLED" =~ ^[01]$ ]] || die "DNS_PROBE_ENABLED must be 0 or 1"
location_ok || die "SERVER_LOCATION=$SERVER_LOCATION must be off, custom, frankfurt, mumbai or kuala-lumpur (see deploy/README.md)"

dig_short() { dig +short +time=3 +tries=2 "$@" 2>/dev/null | grep -v '^;' || true; }

# ---------------------------------------------------------------- install --

# The CONNGUARD_ settings of a bundle, read as systemd reads them: as text, not
# as commands. Exported, so that no secret shows in a process's arguments.
export_env() {
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    [[ $line =~ ^(CONNGUARD_[A-Z_]+)=(.*)$ ]] || continue
    local value=${BASH_REMATCH[2]}
    [[ $value =~ ^\'(.*)\'$ ]] && value=${BASH_REMATCH[1]}
    export "${line%%=*}=$value"
  done <"$1"
}

need_root() { [ "$(id -u)" -eq 0 ] || die "run as root (sudo)"; }

install_packages() {
  step "Packages"
  command -v apt-get >/dev/null || die "apt-get not found: this script targets Debian/Ubuntu"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  # libpcap: the passive SYN/TLS capture; cmake + clang: aws-lc-rs; certbot:
  # TLS; dig: the DNS checks; openssl: a temporary certificate.
  apt-get install -y -qq --no-install-recommends build-essential pkg-config cmake clang libpcap-dev \
    ca-certificates curl git rsync openssl iproute2 bind9-dnsutils certbot >/dev/null
  ok "build and runtime packages"
}

rust_version() { rustc --version 2>/dev/null | awk '{print $2}' || true; }
version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }

install_rust() {
  step "Rust (>= $MIN_RUST)"
  # shellcheck disable=SC1091
  [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
  local v
  v=$(rust_version)
  if [ -n "$v" ] && version_ge "$v" "$MIN_RUST"; then ok "rustc $v"; return; fi
  command -v rustup >/dev/null || apt-get install -y -qq --no-install-recommends rustup >/dev/null 2>&1 || true
  if command -v rustup >/dev/null; then
    rustup toolchain install stable --profile minimal >/dev/null && rustup default stable >/dev/null
  else
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal >/dev/null
  fi
  # shellcheck disable=SC1091
  [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
  v=$(rust_version)
  version_ge "$v" "$MIN_RUST" || die "rustc $v is older than $MIN_RUST"
  ok "rustc $v (rustup)"
}

build() {
  step "Build $REV"
  cargo build --release --locked --manifest-path "$CRATE/Cargo.toml"
  ok "$CRATE/target/release/$BIN"
}

backup_previous() {
  [ -x "$PREFIX/target/release/$BIN" ] || return 0
  local dir
  dir="$BACKUPS/connguard-$REV-$(date -u +%Y%m%dT%H%M%SZ)"
  install -d -m 700 "$BACKUPS" "$dir"
  cp -a "$PREFIX/target/release/$BIN" "$dir/"
  for d in src static-web Cargo.toml Cargo.lock; do [ -e "$PREFIX/$d" ] && cp -a "$PREFIX/$d" "$dir/"; done
  [ -d "$DROPIN_DIR" ] && cp -a "$DROPIN_DIR" "$dir/connguard.service.d"
  [ -f "$UNIT" ] && cp -a "$UNIT" "$dir/"
  ok "previous install saved to $dir"
}

install_files() {
  step "Install into $PREFIX"
  install -d "$PREFIX" "$PREFIX/target" "$PREFIX/target/release" "$PREFIX/ssl" "$PREFIX/geoip"
  if [ "$(cd "$PREFIX" && pwd -P)" != "$(cd "$CRATE" && pwd -P)" ]; then
    install -m 755 "$CRATE/target/release/$BIN" "$PREFIX/target/release/$BIN.new"
    mv -f "$PREFIX/target/release/$BIN.new" "$PREFIX/target/release/$BIN"
    # The sources ride along so `diff -rq src $PREFIX/src` shows what is live.
    # Root's and without links, whoever the checkout belongs to.
    rsync -r --times --perms --chown=root:root --chmod=D755,F644 --delete "$CRATE/static-web" "$CRATE/src" "$PREFIX/"
    install -m 644 "$CRATE/Cargo.toml" "$CRATE/Cargo.lock" "$PREFIX/"
  fi
  ok "binary, static-web, src"
}

# The service's user, and its directory for what it writes. An install from
# before 2027 kept that in $PREFIX; those copies stay for a rollback.
service_user() {
  getent passwd "$SERVICE_USER" >/dev/null ||
    useradd --system --user-group --no-create-home --home-dir "$STATE" --shell /usr/sbin/nologin "$SERVICE_USER"
  install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 700 "$STATE"
  as_service test -x "$PREFIX/target/release/$BIN" ||
    die "the user $SERVICE_USER cannot run what is in $PREFIX: check the permissions of the directories above it"
  local file
  for file in fp_secret.key guard.json guard.history admin-users.json; do
    if [ ! -e "$PREFIX/$file" ] || [ -e "$STATE/$file" ]; then continue; fi
    tar -C "$PREFIX" -cf - "$file" | as_service tar -C "$STATE" -xf - || die "cannot copy $PREFIX/$file to $STATE"
    ok "$file copied to $STATE"
  done
  ok "user $SERVICE_USER, its files in $STATE"
}
# Writes in $STATE go through this: root would follow a link left there.
as_service() { runuser -u "$SERVICE_USER" -- "$@"; }

has_cert() { [ -s "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ] && [ -s "/etc/letsencrypt/live/$DOMAIN/privkey.pem" ]; }

# What git does not carry, from a running install: ssh FROM_HOST.
copy_from_host() {
  [ -n "${FROM_HOST:-}" ] || return 0
  step "Copy from $FROM_HOST"
  local remote
  remote=$(ssh -o BatchMode=yes "$FROM_HOST" "systemctl show connguard -p WorkingDirectory --value" 2>/dev/null || true)
  remote=${remote:-$PREFIX}
  if [ ! -s "$PREFIX/geoip/GeoLite2-ASN.mmdb" ] || [ ! -s "$PREFIX/geoip/GeoLite2-Country.mmdb" ]; then
    # Only what is named here is unpacked, whatever the old host sends.
    local files=(geoip/GeoLite2-ASN.mmdb geoip/GeoLite2-Country.mmdb)
    ssh -o BatchMode=yes "$FROM_HOST" "tar -h -C '$remote' -cf - ${files[*]}" |
      tar -C "$PREFIX" --no-same-owner -xf - "${files[@]}" && ok "GeoIP databases from $FROM_HOST:$remote"
  fi
  if [ ! -s "$STATE/fp_secret.key" ]; then
    # shellcheck disable=SC2016
    ssh -o BatchMode=yes "$FROM_HOST" "cat '$remote/fp_secret.key'" 2>/dev/null |
      as_service sh -c 'cd "$1" && umask 077 && cat >new.key && if [ -s new.key ]; then mv new.key fp_secret.key; else rm new.key; false; fi' sh "$STATE" &&
      ok "fp_secret.key (comparison hashes carry over)"
  fi
  if ! has_cert; then
    # No renewal hooks: certbot would run the old host's commands as root.
    local names=(letsencrypt/accounts "letsencrypt/archive/$DOMAIN" "letsencrypt/live/$DOMAIN" "letsencrypt/renewal/$DOMAIN.conf")
    if ssh -o BatchMode=yes "$FROM_HOST" "tar -C /etc -cf - ${names[*]}" | tar -C /etc --no-same-owner -xf - "${names[@]}"; then
      ok "$DOMAIN's certificate and its renewal account"
    else
      warn "$FROM_HOST did not send all of $DOMAIN's certificate and renewal account"
    fi
    # Also when only a part came.
    local renewal=/etc/letsencrypt/renewal/$DOMAIN.conf
    [ ! -e "$renewal" ] || sed -i '/_hook/d' "$renewal"
  fi
}

maxmind_credentials() { [ -n "$MAXMIND_ACCOUNT_ID$MAXMIND_LICENSE_KEY" ]; }

# A database the operator got elsewhere (GeoLite2), or nothing.
own_geoip() {
  local file
  for file in "$PREFIX"/geoip/GeoLite2-{ASN,Country}.mmdb; do
    if [ -s "$file" ] && ! grep -aq DBIP- "$file"; then echo "$file"; return; fi
  done
}

# Settles where a download would come from before the host is changed.
check_geoip_source() {
  if maxmind_credentials; then validate_maxmind_credentials; return; fi
  [ "$UPDATE_GEOIP" -eq 0 ] || [ -z "$(own_geoip)" ] ||
    die "$(own_geoip) is not from DB-IP: refresh it with MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY, or delete it to switch to DB-IP Lite"
}

validate_maxmind_credentials() {
  [ -n "$MAXMIND_ACCOUNT_ID" ] && [ -n "$MAXMIND_LICENSE_KEY" ] ||
    die "a GeoLite2 download needs both MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY (see deploy/README.md); with neither, DB-IP Lite is used"
  [[ "$MAXMIND_ACCOUNT_ID" =~ ^[0-9]+$ ]] || die "MAXMIND_ACCOUNT_ID must be a numeric account ID"
  [[ "$MAXMIND_LICENSE_KEY" != *[[:space:][:cntrl:]]* ]] ||
    die "MAXMIND_LICENSE_KEY must not contain whitespace or control characters"
}

# MaxMind's permalinks (Basic auth: account id and license key), each archive
# checked against its published SHA-256 before it is unpacked.
maxmind_download() {
  # `-u account:key` exposes credentials in the process arguments. Curl's
  # stdin config avoids that; escape its quoted-string syntax and ignore any
  # user .curlrc that could enable tracing or forward auth across redirects.
  local auth="$MAXMIND_ACCOUNT_ID:$MAXMIND_LICENSE_KEY"
  auth=${auth//\\/\\\\}
  auth=${auth//\"/\\\"}
  printf 'user = "%s"\n' "$auth" |
    curl --disable --config - --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL "$@"
}

geolite() {
  step "GeoIP databases"
  check_geoip_source
  # A download it has under way could replace what this one installs;
  # systemd_units turns the timer on again.
  systemctl stop connguard-geoip.timer connguard-geoip.service 2>/dev/null || true
  local ed tmp url want missing=0
  if ! maxmind_credentials && [ -z "$(own_geoip)" ]; then
    "$HERE/geoip-update.sh" "$PREFIX" || warn "a DB-IP Lite download failed; connguard-geoip.timer tries again daily"
    UPDATE_GEOIP=0
  fi
  for ed in GeoLite2-ASN GeoLite2-Country; do
    # Credentials given for a host on DB-IP Lite ask for GeoLite2.
    if [ -s "$PREFIX/geoip/$ed.mmdb" ] && [ $UPDATE_GEOIP -eq 0 ] &&
      ! { maxmind_credentials && grep -aq DBIP- "$PREFIX/geoip/$ed.mmdb"; }; then ok "$ed.mmdb ($(date -r "$PREFIX/geoip/$ed.mmdb" +%F))"; continue; fi
    if ! maxmind_credentials; then missing=1; continue; fi
    tmp=$(mktemp -d) url="https://download.maxmind.com/geoip/databases/$ed/download"
    if maxmind_download "$url?suffix=tar.gz" -o "$tmp/db.tar.gz" &&
      want=$(maxmind_download "$url?suffix=tar.gz.sha256" | awk '{print $1}') &&
      [ -n "$want" ] && [ "$(sha256sum "$tmp/db.tar.gz" | awk '{print $1}')" = "$want" ] &&
      tar -xzf "$tmp/db.tar.gz" -C "$tmp" --wildcards --strip-components=1 "*/$ed.mmdb" &&
      install -p -m 644 "$tmp/$ed.mmdb" "$PREFIX/geoip/$ed.mmdb.new" && mv -f "$PREFIX/geoip/$ed.mmdb.new" "$PREFIX/geoip/$ed.mmdb"; then
      ok "$ed.mmdb downloaded, SHA-256 checked ($(date -r "$PREFIX/geoip/$ed.mmdb" +%F))"
    else
      warn "$ed.mmdb: the MaxMind download or its SHA-256 check failed; check your credentials and network access"
      [ -s "$PREFIX/geoip/$ed.mmdb" ] || missing=1
    fi
    rm -rf "$tmp"
  done
  [ $missing -eq 0 ] || warn "without both databases the country/ASN checks stay off (or copy them with FROM_HOST)"
  return $missing
}

# Matched with here-strings, not `cmd | grep -q`: grep -q quits at the first
# match, the writer then dies of SIGPIPE, and under pipefail a match reads as a
# failure.
dns_points_here() { grep -qx "$PUBLIC_IP" <<<"$(dig_short A "$DOMAIN" @1.1.1.1)"; }

tls() {
  step "TLS for $DOMAIN"
  local live=/etc/letsencrypt/live/$DOMAIN
  if ! has_cert && dns_points_here; then
    systemctl stop connguard 2>/dev/null || true # certbot answers on TCP 80
    local email=(--register-unsafely-without-email)
    [ -n "${CERT_EMAIL:-}" ] && email=(-m "$CERT_EMAIL")
    certbot certonly --standalone --non-interactive --agree-tos "${email[@]}" -d "$DOMAIN" --key-type ecdsa
  fi
  install -d /etc/letsencrypt/renewal-hooks/pre /etc/letsencrypt/renewal-hooks/post
  install -m 755 "$HERE/letsencrypt/renewal-hooks/pre/stop-connguard.sh" /etc/letsencrypt/renewal-hooks/pre/
  install -m 755 "$HERE/letsencrypt/renewal-hooks/post/start-connguard.sh" /etc/letsencrypt/renewal-hooks/post/
  if has_cert; then
    ln -sfn "$live/fullchain.pem" "$PREFIX/ssl/fullchain.pem"
    ln -sfn "$live/privkey.pem" "$PREFIX/ssl/privkey.pem"
    ok "Let's Encrypt, renewed by certbot.timer (stops connguard for TCP 80 meanwhile)"
  else
    # Until DNS points here: a self-signed certificate, so the service starts
    # and can be tried on https://$PUBLIC_IP/. Re-run after the DNS switch.
    if [ ! -s "$PREFIX/ssl/selfsigned.crt" ]; then
      (umask 077 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=$DOMAIN" \
        -addext "subjectAltName=DNS:$DOMAIN,IP:$PUBLIC_IP" \
        -keyout "$PREFIX/ssl/selfsigned.key" -out "$PREFIX/ssl/selfsigned.crt" 2>/dev/null)
    fi
    ln -sfn selfsigned.crt "$PREFIX/ssl/fullchain.pem"
    ln -sfn selfsigned.key "$PREFIX/ssl/privkey.pem"
    warn "$DOMAIN does not resolve to $PUBLIC_IP yet: a temporary self-signed certificate is in place; re-run after the DNS switch (or use FROM_HOST)"
  fi
}

pname() { if [ "$1" = t ]; then echo tcp; else echo udp; fi; }

# Who else holds a port connguard needs (anything but connguard itself).
port_holders() { # proto port [addr]
  ss -H "-ln$1p" "sport = :$2" 2>/dev/null | grep -v "\"$COMM\"" | awk -v a="${3:-}" 'a == "" || $4 ~ ("^(" a "|0\\.0\\.0\\.0|\\[::\\]|\\*):")' || true
}

check_ports_free() {
  step "Ports"
  local spec proto port holders busy=0
  for spec in t:80 t:443 t:8443 u:443 u:3478; do
    proto=${spec%%:*} port=${spec#*:}
    holders=$(port_holders "$proto" "$port")
    if [ -n "$holders" ]; then fail "$(pname "$proto") $port is taken: $(echo "$holders" | awk '{print $NF}' | sort -u | tr '\n' ' ')"; busy=1; fi
  done
  holders=
  [ "$DNS_PROBE_ENABLED" = 0 ] || holders=$(port_holders u 53 "$LOCAL_IP")
  [ -n "$holders" ] && warn "udp $LOCAL_IP:53 is taken ($(echo "$holders" | awk '{print $NF}' | sort -u | tr '\n' ' ')): the DNS-leak probe will not start"
  [ $busy -eq 0 ] || die "free the ports above first (another web server on 80/443?)"
  ok "80, 443, 8443/tcp; 443, 3478/udp"
}

systemd_units() {
  step "systemd"
  local file
  for file in "$PREFIX"/geoip/*; do
    [ ! -e "$file" ] || as_service test -r "$file" || die "the user $SERVICE_USER cannot read $file (chmod a+r)"
  done
  sed "s|@PREFIX@|$PREFIX|g" "$HERE/systemd/connguard.service" >"$UNIT.new" && mv "$UNIT.new" "$UNIT"
  install -m 755 "$HERE/geoip-update.sh" "$PREFIX/geoip/geoip-update.sh"
  sed "s|@PREFIX@|$PREFIX|g" "$HERE/systemd/connguard-geoip.service" >"${UNIT%.service}-geoip.service"
  install -m 644 "$HERE/systemd/connguard-geoip.timer" "${UNIT%.service}-geoip.timer"
  install -d "$DROPIN_DIR"
  # dns-leak.conf predates this script; host.conf carries the same settings.
  [ -f "$DROPIN_DIR/dns-leak.conf" ] && rm -f "$DROPIN_DIR/dns-leak.conf" && ok "dns-leak.conf folded into host.conf"
  cat >"$DROPIN" <<EOF
# Written by deploy/install.sh ($REV); re-running it rewrites this file.
[Service]
Environment=DOMAIN=$DOMAIN
Environment=IFACE=$IFACE
Environment=WAF_UPSTREAM=$WAF_UPSTREAM
Environment=XDP_DROP=$XDP_DROP
Environment=CONNGUARD_ADMIN_ADDR=$ADMIN_ADDR
Environment=SERVER_LOCATION=${SERVER_LOCATION,,}
Environment=DNS_ANSWER_IP=$PUBLIC_IP
EOF
  [ "$DNS_PROBE_ENABLED" = 0 ] || cat >>"$DROPIN" <<EOF
# DNS-leak probe: authoritative responder for *.$DNS_PROBE_ZONE, delegated at
# the parent zone to $NS_PROBE_HOST (A $PUBLIC_IP). Bound to the address, not
# 0.0.0.0: systemd-resolved holds the loopback :53 stub.
Environment=DNS_BIND_ADDR=$LOCAL_IP:53
Environment=DNS_PROBE_ZONE=$DNS_PROBE_ZONE
EOF
  [ "$XDP_DROP" = off ] || cat >>"$DROPIN" <<EOF
# XDP_DROP: to load the program and attach it to $IFACE.
AmbientCapabilities=CAP_NET_ADMIN CAP_BPF CAP_PERFMON
CapabilityBoundingSet=CAP_NET_ADMIN CAP_BPF CAP_PERFMON
SystemCallFilter=bpf
EOF
  [ -z "${GUARD_ENV_FILE:-}" ] || install -m 600 "$GUARD_ENV_FILE" "$VERIFIER_ENV"
  [ ! -s "$VERIFIER_ENV" ] || echo "EnvironmentFile=$VERIFIER_ENV" >>"$DROPIN"
  systemctl daemon-reload
  systemctl enable connguard >/dev/null 2>&1
  # Never beside databases of another source: it would fill a gap with DB-IP's.
  local timer=enable
  if maxmind_credentials || [ -n "$(own_geoip)" ]; then timer=disable; fi
  systemctl $timer --now connguard-geoip.timer >/dev/null 2>&1
  systemctl restart connguard
  ok "connguard.service (+ $DROPIN) enabled and restarted; connguard-geoip.timer ${timer}d"
}

ufw_active() { grep -q '^Status: active' <<<"$(ufw status 2>/dev/null || true)"; }

firewall() {
  step "Host firewall"
  local spec ssh_port
  local rules=("80/tcp|http -> https redirect, certbot renewals" "443/tcp|https (h1, h2)" "443/udp|http/3 (quic)"
    "8443/tcp|beacon (fresh tcp handshakes)" "3478/udp|webrtc/turn probe")
  [ "$DNS_PROBE_ENABLED" = 0 ] || rules+=("53/udp|dns-leak probe ($DNS_PROBE_ZONE)")
  if ! command -v ufw >/dev/null; then
    ok "no ufw (check nftables/iptables rules and the provider's panel firewall yourself)"
    return
  fi
  if [ $OPEN_FIREWALL -eq 0 ]; then
    if ufw_active; then
      local status missing=()
      status=$(ufw status 2>/dev/null || true)
      for spec in "${rules[@]}"; do grep -q "^${spec%%|*} " <<<"$status" || missing+=("${spec%%|*}"); done
      if [ ${#missing[@]} -eq 0 ]; then ok "ufw is on and lets connguard's ports in"; else
        warn "ufw is on but drops ${missing[*]}: re-run with --open-firewall"
      fi
    else
      ok "ufw is off: --open-firewall turns it on with ssh and connguard's ports only"
    fi
    return
  fi
  # SSH first, so enabling the firewall cannot lock this session out.
  ssh_port=$(sshd -T 2>/dev/null | awk '$1 == "port" && !p {print $2; p = 1}' || true)
  ufw allow "${ssh_port:-22}/tcp" comment "ssh" >/dev/null
  for spec in "${rules[@]}"; do ufw allow "${spec%%|*}" comment "connguard: ${spec#*|}" >/dev/null; done
  if ! ufw_active; then
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw --force enable >/dev/null
  fi
  ok "ufw: ssh ${ssh_port:-22}/tcp and connguard's ports in, all else in dropped (v4 and v6)"
}

# ------------------------------------------------------------------ check --

# In front of a site "/" is the check page (403), so ask for a file of its own.
UP_PATH=/
[ -z "$WAF_UPSTREAM" ] || UP_PATH=/__connguard/guard/finish.js

wait_up() {
  local code
  for _ in $(seq 1 30); do
    code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 3 --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN$UP_PATH" || true)
    [ "$code" = 200 ] && return 0
    sleep 1
  done
  return 1
}

check() {
  step "Checks"
  if systemctl is-active --quiet connguard; then ok "connguard is active"; else fail "connguard is not active (journalctl -u connguard -n 50)"; return; fi
  if wait_up; then ok "https://$DOMAIN$UP_PATH answers 200 on this host"; else fail "https://$DOMAIN$UP_PATH does not answer 200 on this host"; fi
  local spec proto port
  for spec in t:80 t:443 t:8443 u:443 u:3478; do
    proto=${spec%%:*} port=${spec#*:}
    if grep -q "\"$COMM\"" <<<"$(ss -H "-ln${proto}p" "sport = :$port")"; then ok "listening $(pname "$proto") $port"; else fail "not listening on $(pname "$proto") $port"; fi
  done
  if [ "$DNS_PROBE_ENABLED" = 0 ]; then
    ok "DNS-leak probe off"
  elif grep -q "$LOCAL_IP:53 .*\"$COMM\"" <<<"$(ss -H -lnup "sport = :53")"; then ok "DNS-leak probe on udp $LOCAL_IP:53"; else fail "DNS-leak probe not listening on udp $LOCAL_IP:53"; fi
  local loc
  loc=$(unit_env SERVER_LOCATION)
  if [ -n "$loc" ]; then ok "SERVER_LOCATION=$loc"; else warn "SERVER_LOCATION unset: Mumbai's RTT bands apply"; fi
  local journal
  journal=$(journalctl -u connguard -b --since "-10 min" --no-pager 2>/dev/null || true)
  grep -q "geo-RTT: WARNING" <<<"$journal" && warn "$(grep "geo-RTT: WARNING" <<<"$journal" | tail -1 | sed 's/.*geo-RTT: //')"
  local broken="DNS-leak check disabled|WebRTC probe endpoint exited|HTTP/3 listener exited|p0f: capture stopped"
  grep -qE "$broken" <<<"$journal" && fail "$(echo "$journal" | grep -E "$broken" | tail -1)"
  [ "$(systemctl show connguard -p User --value)" = "$SERVICE_USER" ] ||
    warn "connguard runs as root: run this script without --check to give it a user of its own"

  if [ -n "$WAF_UPSTREAM" ]; then
    local site site_port
    for site in ${WAF_UPSTREAM//,/ }; do
      # Any answer will do, an error page too: it shows that the site listens.
      if curl -s -o /dev/null --max-time 5 "$site"; then ok "the site answers at $site"; else fail "nothing answers at $site"; fi
      site_port=${site#http://}
      site_port=${site_port%/}
      if [[ $site_port =~ ^(127\.|localhost|\[::1\]) ]]; then
        if [[ $site_port =~ :([0-9]+)$ ]]; then site_port=${BASH_REMATCH[1]}; else site_port=80; fi
        ss -Hltn "sport = :$site_port" | awk '$4 !~ /^(127\.|\[::1\]|\[::ffff:127\.)/ {open = 1} END {exit !open}' &&
          warn "port $site_port listens beyond loopback: bind the site to 127.0.0.1, or visitors can go around ConnGuard"
      fi
    done
    local admin
    admin=$(unit_env CONNGUARD_ADMIN_ADDR)
    if [ -z "$admin" ] || [ "$admin" = off ]; then ok "web interface off"
    elif grep -q "<title>ConnGuard</title>" <<<"$(curl -sf --max-time 5 "http://$admin/")"; then ok "web interface on http://$admin"
    else fail "the web interface does not answer on $admin, or something else does"; fi
    local public
    public=$(unit_env CONNGUARD_PUBLIC_CHECK_PATH)
    case "$public" in '' | / | off) ;; *) ok "diagnostic page open to everybody at $public" ;; esac
    if [ "$XDP_DROP" != off ]; then
      local xdp
      xdp=$(journalctl "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value connguard)" -o cat --no-pager 2>/dev/null | awk '/XDP drop [au]/ && !found++' || true)
      # This start's word, and that the interface still has a program.
      if [[ $xdp == *"XDP drop attached"* ]] && grep -q "prog/xdp" <<<"$(ip -d link show dev "$IFACE")"; then
        ok "${xdp#* }"
      else
        warn "XDP drop on $IFACE not confirmed, floods may end at a 429: ${xdp:-the journal of this start says nothing of it}"
      fi
    fi
  fi
  local crt="$PREFIX/ssl/fullchain.pem" end issuer
  if [ -s "$crt" ]; then
    end=$(openssl x509 -noout -enddate -in "$crt" 2>/dev/null | cut -d= -f2 || true)
    issuer=$(openssl x509 -noout -issuer -in "$crt" 2>/dev/null | sed 's/.*O = \([^,]*\).*/\1/; s/^issuer=//' || true)
    if openssl x509 -noout -checkend $((14 * 86400)) -in "$crt" >/dev/null; then ok "certificate: $issuer, until $end"; else warn "certificate: $issuer, expires $end"; fi
    [ "$(readlink "$crt")" = selfsigned.crt ] && warn "the certificate is the temporary self-signed one"
  else
    fail "no certificate at $crt"
  fi
  local ed
  for ed in GeoLite2-ASN GeoLite2-Country; do
    if [ -s "$PREFIX/geoip/$ed.mmdb" ]; then ok "$ed.mmdb ($(date -r "$PREFIX/geoip/$ed.mmdb" +%F))"; else warn "$ed.mmdb missing"; fi
  done
  if [ -s "$STATE/fp_secret.key" ]; then ok "fp_secret.key"; else warn "fp_secret.key missing (written at first start)"; fi

  step "DNS (public view)"
  local a ns_a pns deleg probe
  a=$(dig_short A "$DOMAIN" @1.1.1.1 | tr '\n' ' ')
  if [ "${a% }" = "$PUBLIC_IP" ]; then ok "$DOMAIN A $PUBLIC_IP"; else warn "$DOMAIN A is '${a% }', not $PUBLIC_IP"; fi
  [ "$DNS_PROBE_ENABLED" = 1 ] || return 0
  pns=$(dig_short NS "$PARENT" @1.1.1.1 | head -1)
  deleg=
  [ -n "$pns" ] && deleg=$( (dig +norec +noall +authority +time=3 NS "$DNS_PROBE_ZONE" @"$pns" 2>/dev/null || true) |
    awk '$4 == "NS" {print $5}' | sed 's/\.$//' | tr '\n' ' ')
  if [ "${deleg% }" = "$NS_PROBE_HOST" ]; then ok "$DNS_PROBE_ZONE NS $NS_PROBE_HOST (at $pns)"; else warn "$DNS_PROBE_ZONE is delegated to '${deleg% }' at the parent, not $NS_PROBE_HOST"; fi
  ns_a=$(dig_short A "$NS_PROBE_HOST" @1.1.1.1 | tr '\n' ' ')
  if [ "${ns_a% }" = "$PUBLIC_IP" ]; then ok "$NS_PROBE_HOST A $PUBLIC_IP"; else warn "$NS_PROBE_HOST A is '${ns_a% }', not $PUBLIC_IP"; fi
  probe=$(dig_short +norec A "cg-check.$DNS_PROBE_ZONE" @"$PUBLIC_IP")
  if [ "$probe" = "$PUBLIC_IP" ]; then ok "the probe answers on $PUBLIC_IP:53"; else fail "no answer from the probe on $PUBLIC_IP:53 (got '$probe')"; fi
  probe=$(dig_short A "cg-check-$RANDOM$RANDOM.$DNS_PROBE_ZONE" @1.1.1.1)
  if [ "$probe" = "$PUBLIC_IP" ]; then ok "a recursive resolver reaches the probe (end to end)"; else warn "1.1.1.1 does not reach the probe yet (got '${probe:-nothing}')"; fi
}

notice() {
  local rec='  %-34s %-5s %s%s\n'
  printf '\n%s================ To do outside this host ================%s\n' "$B" "$N"
  printf '%sDNS records%s (in the %s zone):\n' "$B" "$N" "$PARENT"
  # shellcheck disable=SC2059
  {
    printf "$rec" "$DOMAIN." A "$PUBLIC_IP" ""
    if [ "$DNS_PROBE_ENABLED" = 1 ]; then
      printf "$rec" "$NS_PROBE_HOST." A "$PUBLIC_IP" "   ${Y}<- create, or move from the old server's IP${N}"
      printf "$rec" "$DNS_PROBE_ZONE." NS "$NS_PROBE_HOST." "   ${Y}<- the ns-probe delegation of the DNS-leak check${N}"
    fi
  }
  cat <<EOF
  No AAAA for $DOMAIN. The host's IPv6${PUBLIC_IP6:+ ($PUBLIC_IP6)}
  is for the WebRTC IPv6 leak check on udp 3478.

${B}Open inbound${N} (host firewall AND the provider's panel firewall):
  tcp 80     HTTP -> HTTPS redirect; Let's Encrypt renewals (certbot standalone)
  tcp 443    HTTPS (HTTP/1.1, HTTP/2)
  udp 443    HTTP/3 (QUIC)
  tcp 8443   beacon: fresh TCP handshakes for the OS fingerprint (BEACON_PORT)
  udp 3478   WebRTC/TURN probe, IPv4 and IPv6
  udp 53     $(if [ "$DNS_PROBE_ENABLED" = 1 ]; then echo "DNS-leak probe on $LOCAL_IP (authoritative for $DNS_PROBE_ZONE)"; else echo "not needed: the DNS-leak probe is off"; fi)
${B}Outbound${N}: tcp 443 (Let's Encrypt, DB-IP or MaxMind, Tor's exit list for a rule on
  Tor, crates.io and rustup when building).
  ICMP echo only with ICMP_PROBE=1 (off by default).
$([ "$ADMIN_ADDR" = off ] || cat <<ADMIN

${B}Web interface${N} (docs/waf.md):
  a user     sudo -u $SERVICE_USER env -C $STATE $PREFIX/target/release/$BIN --admin-user <name>
  a tunnel   ssh -L 9443:$ADMIN_ADDR <your account>@$PUBLIC_IP, then http://localhost:9443
ADMIN
)

${B}Not in git${N} (copied with FROM_HOST, or made here): geoip/*.mmdb (DB-IP Lite, or
  GeoLite2 with MAXMIND_ACCOUNT_ID/MAXMIND_LICENSE_KEY), $STATE, /etc/letsencrypt.
  rDNS lookups of visitors (deploy/rdns) stay off until the privacy notice allows them;
  in front of a site, those who say they are a search engine are looked up.
${B}SERVER_LOCATION${N}=${SERVER_LOCATION:-<unset: mumbai>} selects the RTT profile for this verifier.
Re-check any time: sudo $0 --check
EOF
}

case $MODE in
  install)
    need_root
    [ -n "$SERVER_LOCATION" ] || die "set SERVER_LOCATION (off, custom, frankfurt, mumbai or kuala-lumpur)"
    if [ "${SERVER_LOCATION,,}" = custom ]; then
      [ -s "$PREFIX/geoip/rtt-profile.json" ] || die "custom RTT profile missing: $PREFIX/geoip/rtt-profile.json"
    fi
    # The program from before 2027 ignored a wrong one; this one does not start.
    [[ $(unit_env FP_HMAC_SECRET) =~ ^([0-9a-fA-F]{2}){16,}$|^$ ]] || die "FP_HMAC_SECRET is not at least 32 hex digits"
    # A unit from before 2027 ran as root, which writes anywhere; this one does not.
    if [ "$(systemctl show connguard -p User --value 2>/dev/null)" != "$SERVICE_USER" ]; then
      for log in CONNGUARD_EVENT_LOG REQUEST_LOG_PATH; do
        path=$(unit_env $log)
        [[ $path != */* || ($path =~ ^/var/(lib|log)/connguard/ && $path != *..*) ]] ||
          die "$log=$path: the service may only write to $STATE and /var/log/connguard; change it first, then run systemctl daemon-reload"
      done
    fi
    if [ -n "$WAF_UPSTREAM" ] && { [ -n "${GUARD_ENV_FILE:-}" ] || [ -s "$VERIFIER_ENV" ]; }; then
      die "a host is either in front of its site (WAF_UPSTREAM) or a verifier (${GUARD_ENV_FILE:-$VERIFIER_ENV}), not both"
    fi
    if [ -n "${GUARD_ENV_FILE:-}" ] && [ -s "$VERIFIER_ENV" ] && ! cmp -s "$GUARD_ENV_FILE" "$VERIFIER_ENV"; then
      die "$VERIFIER_ENV holds other settings. To update and keep them, run connguard/deploy/install.sh without a bundle. For another site, add the client of $GUARD_ENV_FILE to its CONNGUARD_GUARD_CLIENTS and restart connguard."
    fi
    # Fail before installing packages or building when a download cannot work.
    # Migration may bring other files; geolite checks again after it.
    check_geoip_source
    printf '%sconnguard %s -> %s%s  (%s, %s, iface %s, probe %s:53 for %s)\n' "$B" "$REV" "$PREFIX" "$N" \
      "$DOMAIN" "$PUBLIC_IP" "$IFACE" "$LOCAL_IP" "$DNS_PROBE_ZONE"
    install_packages
    systemctl is-active --quiet connguard || check_ports_free
    # Before the build, which in an install that is its own checkout replaces the program.
    backup_previous
    if [ $PREBUILT -eq 1 ]; then
      [ -x "$CRATE/target/release/$BIN" ] || die "--prebuilt: no $CRATE/target/release/$BIN"
      "$CRATE/target/release/$BIN" --turn-selftest 127.0.0.1:0 >/dev/null 2>&1 &
      sleep 1
      kill $! 2>/dev/null || die "--prebuilt: the binary does not run here (glibc or arch?); drop --prebuilt"
      ok "prebuilt binary runs here"
    else
      install_rust
      build
    fi
    if [ "${SERVER_LOCATION,,}" = custom ]; then
      (cd "$PREFIX" && SERVER_LOCATION=custom "$CRATE/target/release/$BIN" --check-rtt-profile) ||
        die "invalid custom RTT configuration"
    fi
    if [ -n "$WAF_UPSTREAM" ]; then
      # Without XDP: a check must not load the program. In /, away from guard.json.
      (cd / && WAF_UPSTREAM=$WAF_UPSTREAM CONNGUARD_ADMIN_ADDR=$ADMIN_ADDR XDP_DROP=off SERVER_LOCATION=off \
        HTTP_BIND_ADDR=$(unit_env HTTP_BIND_ADDR) HTTPS_BIND_ADDR=$(unit_env HTTPS_BIND_ADDR) BEACON_PORT=$(unit_env BEACON_PORT) \
        "$CRATE/target/release/$BIN" --check-config >/dev/null) || die "invalid WAF_UPSTREAM or ADMIN_ADDR"
    fi
    if [ -n "${GUARD_ENV_FILE:-}" ]; then
      (export_env "$GUARD_ENV_FILE" && SERVER_LOCATION=off "$CRATE/target/release/$BIN" --check-config) ||
        die "invalid verifier configuration: $GUARD_ENV_FILE"
    fi
    install_files
    service_user
    copy_from_host
    geolite || true
    tls
    firewall
    systemd_units
    check
    ;;
  check)
    check
    ;;
esac
notice
printf '\n%s%d failed, %d warning(s)%s\n' "$B" "$FAILURES" "$WARNINGS" "$N"
[ "$FAILURES" -eq 0 ]
