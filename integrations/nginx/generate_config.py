"""Generate separate random verifier/cookie keys without printing them.

Writes new files exclusively (0600); never replaces a running configuration.
The generated verifier.env is an EnvironmentFile for the ConnGuard service.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
from urllib.parse import urlsplit

from guard_gate import Settings, origin


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", required=True, help="https://site.example.com")
    parser.add_argument("--verifier", required=True, help="https://verify.example.com")
    parser.add_argument("--audience", help="alphanumeric identifier with ._-; defaults to the site hostname")
    parser.add_argument("--output", required=True, help="new private configuration directory")
    args = parser.parse_args()
    site, verifier = origin(args.site), origin(args.verifier)
    audience = args.audience or urlsplit(site).hostname
    shared, cookie = secrets.token_bytes(32), secrets.token_bytes(32)
    Settings(site, verifier, audience, shared, (cookie,), "/var/lib/connguard-gate/transactions.sqlite3")
    output = Path(args.output)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    gate = (
        f"CG_SITE_ORIGIN={site}\nCG_VERIFIER_ORIGIN={verifier}\nCG_AUDIENCE={audience}\n"
        f"CG_SHARED_SECRET_HEX={shared.hex()}\nCG_COOKIE_KEY_HEX={cookie.hex()}\n"
        "CG_DB_PATH=/var/lib/connguard-gate/transactions.sqlite3\n"
        "CG_POLICY_EPOCH=guard-v1\nCG_CLEARANCE_TTL=300\nCG_ALLOW_OBSERVE=0\n"
    )
    clients = json.dumps([{"audience": audience, "secret_hex": shared.hex(),
                           "callback": site + "/__connguard/callback"}], separators=(",", ":"))
    verifier_env = f"CONNGUARD_GUARD_ORIGIN={verifier}\nCONNGUARD_GUARD_CLIENTS='{clients}'\nCONNGUARD_GUARD_ALLOW_OBSERVE=0\n"
    for name, content in [("gate.env", gate), ("verifier.env", verifier_env)]:
        fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as file:
            file.write(content)
        print(f"Created {output / name} (contains private keys; do not commit)")


if __name__ == "__main__":
    main()
