#!/usr/bin/env bash
set -euo pipefail

# Run with the Python interpreter and working directory of your ASGI application,
# as its own user: root's rights would be the application's.
[[ $EUID != 0 ]] || { echo "Run this as the application's user, not as root (integrations/README.md)." >&2; exit 2; }
bundle=$(cd -- "$(dirname -- "$0")" && pwd -P)
# As text, not as commands; exported, so that no secret shows among arguments.
while IFS= read -r line; do
  [[ $line =~ ^CG_[A-Z_]+= ]] && export "${line?}"
done < <(cat "$bundle/gate.env"; echo; cat "$bundle/site.env"; echo)
# A unit's LoadCredential=: the key stays readable to root only.
if [[ -n ${CREDENTIALS_DIRECTORY:-} && -r $CREDENTIALS_DIRECTORY/tls.key ]]; then
  CG_TLS_CERT=$CREDENTIALS_DIRECTORY/tls.crt CG_TLS_KEY=$CREDENTIALS_DIRECTORY/tls.key
fi
export CG_DB_PATH="$bundle/transactions.sqlite3"
export PYTHONPATH="$bundle:${PYTHONPATH:-}"
umask 077
python="${CONNGUARD_PYTHON:-python3}"
if [[ ${1:-} == --install-deps ]]; then
  "$python" -m pip install --require-hashes --only-binary :all: -r "$bundle/requirements.txt"
  shift
fi
exec "$python" -m uvicorn connguard_app:app \
  --host "${CONNGUARD_API_BIND:-0.0.0.0}" --port "${CONNGUARD_API_PORT:-443}" \
  --ssl-certfile "$CG_TLS_CERT" --ssl-keyfile "$CG_TLS_KEY" \
  --no-proxy-headers --no-access-log "$@"
