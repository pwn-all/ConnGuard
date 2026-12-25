#!/usr/bin/env bash
# Country and network databases that need no account: DB-IP Lite, monthly,
# CC BY 4.0 ("IP Geolocation by DB-IP", https://db-ip.com). Same record format
# as GeoLite2, so they are kept under GeoLite2's file names.
#   geoip-update.sh PREFIX [restart]   # restart: connguard, for new files
# connguard-geoip.timer runs it daily: a month's files come out on its first
# days, and once they are here it does nothing until the next month. A database
# from elsewhere (your own GeoLite2) is left alone; delete it to switch.
set -euo pipefail
dir=$1/geoip bin=$1/target/release/axum-static-https restart=${2:-} failed=0
this=$(date -u +%Y-%m) last=$(date -u -d "$(date -u +%Y-%m-15) -1 month" +%Y-%m)
pending=$dir/.restart-pending # outlives a restart that failed
ulimit -f 262144              # 256 MB a file; the real ones are under 10
tmp=$(mktemp -d "$dir/.update.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

fetch() { # KIND TYPE MONTH FILE
  # shortcut: DB-IP publishes checksums only on its web page; TLS, gzip's CRC
  # and the reader's own check stand in, add the SHA-1 when it comes as a file.
  curl --disable --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL \
    --connect-timeout 20 --max-time 300 -o "$tmp/db.gz" \
    "https://download.db-ip.com/free/dbip-$1-lite-$3.mmdb.gz" 2>/dev/null &&
    gunzip -c "$tmp/db.gz" >"$tmp/db" &&
    [[ "$(timeout 60 "$bin" --check-mmdb "$tmp/db")" == "$2"* ]] &&
    # Dated by its month, not by the download.
    touch -d "$3-01T00:00:00Z" "$tmp/db" && chmod 644 "$tmp/db" &&
    { [ "$restart" != restart ] || touch "$pending"; } &&
    mv -f "$tmp/db" "$4"
}

for db in asn:DBIP-ASN-Lite:GeoLite2-ASN country:DBIP-Country-Lite:GeoLite2-Country; do
  IFS=: read -r kind type name <<<"$db"
  file=$dir/$name.mmdb have=none
  if grep -aqs "$type" "$file"; then have=$(date -u -r "$file" +%Y-%m); elif [ -s "$file" ]; then continue; fi
  [ "$have" != "$this" ] || continue
  if fetch "$kind" "$type" "$this" "$file" || { [ "$have" != "$last" ] && fetch "$kind" "$type" "$last" "$file"; }; then
    echo "$name.mmdb: DB-IP Lite $(date -u -r "$file" +%Y-%m)"
  elif [ "$have" = "$last" ] && [ "$(date -u +%-d)" -le 5 ]; then
    echo "$name.mmdb: DB-IP Lite $have kept, $this is not out yet"
  else
    echo "$name.mmdb: the DB-IP Lite download failed, the old file is kept" >&2
    failed=1
  fi
done
if [ "$restart" = restart ] && [ -e "$pending" ]; then
  if systemctl try-restart connguard; then rm -f "$pending"; else failed=1; fi
fi
exit $failed
