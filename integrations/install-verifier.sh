#!/usr/bin/env bash
# Install ConnGuard as a verifier, with the settings of a bundle from setup.py.
set -euo pipefail
[[ $# -ge 1 && $EUID == 0 ]] || { echo "Usage: sudo $0 BUNDLE [deploy/install.sh options]" >&2; exit 2; }
bundle=$(realpath -- "$1")
shift
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
DOMAIN=$(sed -n 's/^DOMAIN=//p' "$bundle/host.env")
export DOMAIN GUARD_ENV_FILE="$bundle/verifier.env"
# A running install keeps its own.
if [[ ! -f /etc/systemd/system/connguard.service.d/host.conf ]]; then
  export SERVER_LOCATION="${SERVER_LOCATION:-off}" DNS_PROBE_ENABLED="${DNS_PROBE_ENABLED:-0}"
fi
exec "$here/../connguard/deploy/install.sh" "$@"
