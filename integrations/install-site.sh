#!/usr/bin/env bash
# Install the gate and one HTTPS frontend on a Debian/Ubuntu site host.
set -euo pipefail
[[ $# == 1 && $EUID == 0 ]] || { echo "Usage: sudo $0 PRIVATE_BUNDLE" >&2; exit 2; }
bundle=$(realpath -- "$1")
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
runtime=/opt/connguard-integration
unit=/etc/systemd/system/connguard-gate.service
envfile=/etc/connguard-gate.env

case $(<"$bundle/frontend") in
  nginx) frontend=nginx; site=/etc/nginx/conf.d/connguard-site.conf ;;
  apache) frontend=apache2; site=/etc/apache2/sites-available/connguard-site.conf ;;
  *) echo 'Use run-api.sh with an API bundle.' >&2; exit 2 ;;
esac

for path in "$runtime" "$unit" "$envfile" "$site"; do
  [[ ! -e $path && ! -L $path ]] || { echo "Existing installation at $path" >&2; exit 1; }
done
# As text, not as commands.
setting() { sed -n "s/^$1=//p" "$bundle/site.env"; }
CG_SITE_HOST=$(setting CG_SITE_HOST) CG_TLS_CERT=$(setting CG_TLS_CERT) CG_TLS_KEY=$(setting CG_TLS_KEY)
[[ -r $CG_TLS_CERT && -r $CG_TLS_KEY ]] || { echo "Install the site TLS certificate first." >&2; exit 1; }
grep -q 'does match' <<<"$(LC_ALL=C openssl x509 -in "$CG_TLS_CERT" -noout -checkhost "$CG_SITE_HOST")" ||
  { echo "$CG_TLS_CERT does not cover $CG_SITE_HOST" >&2; exit 1; }
! command -v python3 >/dev/null || python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' ||
  { echo "Python 3.11 or later is required (Debian 12, Ubuntu 24.04)" >&2; exit 1; }
apt-get update -qq || true # a dead foreign source; the next command fails if it matters
if [[ $frontend == nginx ]]; then
  apt-get install -y --no-install-recommends nginx curl python3-venv
else
  apt-get install -y --no-install-recommends apache2 lua-socket curl python3-venv
fi

umask 077
install -d -m 0755 "$runtime"
if ! getent passwd connguard-gate >/dev/null; then
  useradd --system --no-create-home --user-group --shell /usr/sbin/nologin connguard-gate
fi

rollback() {
  systemctl disable --now connguard-gate >/dev/null 2>&1 || true
  [[ $frontend != apache2 ]] || a2dissite connguard-site >/dev/null 2>&1 || true
  rm -f -- "$site" "$unit" "$envfile"
  systemctl daemon-reload
  systemctl reload "$frontend" >/dev/null 2>&1 || true
  echo "Rolled back. Delete $runtime before you try again." >&2
}
trap rollback EXIT
install -m 0644 "$here/nginx/guard_gate.py" "$here/nginx/requirements.txt" "$runtime/"
python3 -m venv "$runtime/venv"
"$runtime/venv/bin/python" -m pip install --require-hashes --only-binary :all: -r "$runtime/requirements.txt"
chmod -R a+rX "$runtime/venv"
install -m 0600 "$bundle/gate.env" "$envfile"
sed -e "s|/opt/connguard/integrations/nginx|$runtime|" \
    -e "s|/opt/connguard-gate-venv|$runtime/venv|" "$here/nginx/connguard-gate.service" > "$unit"
chmod 0644 "$unit"
install -m 0644 "$bundle/site.conf" "$site"
if [[ $frontend == apache2 ]]; then
  install -m 0644 "$here/apache/guard.lua" "$runtime/guard.lua"
  a2enmod alias ssl headers lua proxy proxy_http
  a2ensite connguard-site
  apache2ctl configtest
else
  [[ -e /proc/net/if_inet6 ]] || sed -i '/listen \[::\]/d' "$site" # a kernel without IPv6
  report=$(nginx -t 2>&1) || { echo "$report" >&2; exit 1; }
  # Such a host may still answer over HTTP/3, which the requests below do not see.
  [[ $report != *"conflicting server name \"$CG_SITE_HOST\""* ]] ||
    { echo "Another virtual host serves $CG_SITE_HOST: disable it first" >&2; exit 1; }
fi
systemctl daemon-reload
systemctl enable --now connguard-gate
systemctl is-active --quiet connguard-gate
systemctl enable "$frontend"
systemctl reload-or-restart "$frontend"
# Every address of this host has to lead to the gate: an older virtual host bound
# to one address or to IPv6 would bypass it. 000: nothing answers there.
probe() {
  curl -ksS --noproxy '*' --max-time 10 --resolve "$CG_SITE_HOST:$2:$1" "${@:4}" \
    "$3://$CG_SITE_HOST/api/__connguard-install-check" 2>/dev/null || true
}
check() {
  local address answer
  for address in 127.0.0.1 ::1 $(hostname -I); do
    [[ $address != *:* ]] || address="[$address]"
    # The body, because an application may answer 401, too.
    answer=$(probe "$address" 443 https -w '%{http_code}')
    [[ $answer == '{"error":"verification_required",'*401 || $answer == 000 && $address != 127.0.0.1 ]] ||
      { wrong="port 443 of $address answers ${answer: -3}, not the gate's 401"; return 1; }
    answer=$(probe "$address" 80 http -o /dev/null -w '%{redirect_url}%{http_code}')
    [[ $answer == "https://$CG_SITE_HOST/api/__connguard-install-check308" || $answer == 000 ]] ||
      { wrong="port 80 of $address answers ${answer: -3}, not the redirect"; return 1; }
  done
}
# The gate needs a moment to listen, a reloaded frontend to stop its old workers.
for _ in {1..15}; do
  if check; then wrong=; break; fi
  sleep 1
done
[[ -z $wrong ]] || { echo "$CG_SITE_HOST: $wrong. Is another virtual host in front of the gate?" >&2; exit 1; }
trap - EXIT
echo "ConnGuard site enabled for https://$CG_SITE_HOST"
