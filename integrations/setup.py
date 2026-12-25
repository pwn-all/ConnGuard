#!/usr/bin/env python3
"""Generate a private ConnGuard deployment bundle for a verifier and a site."""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
NGINX = HERE / "nginx"
sys.path.insert(0, str(NGINX))
from guard_gate import Settings, origin

RUNTIME = "/opt/connguard-integration"


def https_host(value):
    canonical = origin(value)
    host = urlsplit(canonical).netloc
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", host):
        raise ValueError("Use an HTTPS hostname on port 443")
    return canonical, host


def local_backend(value):
    host, sep, port = value.rpartition(":")
    if not sep or not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("Use a numeric loopback backend, such as 127.0.0.1:8000")
    address = ipaddress.IPv4Address(host)
    if not address.is_loopback:
        raise ValueError("The protected backend must bind to loopback")
    return f"{address}:{int(port)}"


def config_path(value):
    if not re.fullmatch(r"/[a-zA-Z0-9._/-]+", value) or ".." in Path(value).parts:
        raise ValueError("Certificate paths must be absolute paths with no spaces or '..'")
    return value


def check_path(value):
    # ConnGuard refuses its own paths itself, before the installer changes the host.
    if not re.fullmatch(r"/|(?:/[a-zA-Z0-9_-]+)+", value):
        raise ValueError("Use a path such as /public_check")
    return value


def nginx_site(host, backend, cert, key):
    complete = (NGINX / "nginx.conf.example").read_text()
    config = complete.split("http {\n", 1)[1].rsplit("\n}", 1)[0]
    config = "\n".join(line[4:] if line.startswith("    ") else line for line in config.splitlines())
    for listener in (
        "server {\n    listen 80 default_server;\n    listen [::]:80 default_server;\n    server_name _;\n    return 444;\n}\n",
        "server {\n    listen 443 ssl default_server;\n    listen [::]:443 ssl default_server;\n    ssl_reject_handshake on;\n}\n",
    ):
        config = config.replace(listener, "")
    for directive in ("access_log", "server_tokens", "client_header_timeout", "client_body_timeout",
                      "client_max_body_size", "keepalive_timeout"):
        config = re.sub(rf"(?m)^{directive} [^\n]+\n", "", config)
    config = config.replace("log_format safe ", "log_format connguard_safe ")
    config = config.replace("    server_name site.example.com;\n    ssl_certificate ",
                            "    server_name site.example.com;\n"
                            "    access_log /var/log/nginx/connguard-access.log connguard_safe;\n"
                            "    ssl_certificate ")
    return (config.replace("/etc/letsencrypt/live/site.example.com/fullchain.pem", cert)
            .replace("/etc/letsencrypt/live/site.example.com/privkey.pem", key)
            .replace("site.example.com", host).replace("127.0.0.1:8000", backend) + "\n")


def apache_site(host, backend, cert, key):
    config = (HERE / "apache" / "site.conf.example").read_text()
    for token, value in {"SITE": host, "BACKEND": backend, "CERT": cert, "KEY": key,
                         "RUNTIME": RUNTIME}.items():
        config = config.replace(f"@{token}@", value)
    return config


def load_app(app):
    if not app or not re.fullmatch(r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*:[a-zA-Z_]\w*", app, re.ASCII):
        raise ValueError("--app must be an ASGI module:object, such as myapp.main:app")
    module, attribute = app.split(":")
    return ("import importlib\n"
            "from api_middleware import ProtectedAPI\n"
            "from guard_gate import create_app\n\n"
            f"app = ProtectedAPI.from_env(getattr(importlib.import_module({module!r}), "
            f"{attribute!r}), create_app())\n")


def bundle(args):
    site, host = https_host(args.site)
    verifier, verifier_host = https_host(args.verifier)
    cert = config_path(args.cert or f"/etc/letsencrypt/live/{host}/fullchain.pem")
    key = config_path(args.key or f"/etc/letsencrypt/live/{host}/privkey.pem")
    backend = local_backend(args.backend)
    public_check = check_path(args.public_check) if args.public_check is not None else "off"
    audience = host
    shared, cookie = secrets.token_bytes(32), secrets.token_bytes(32)
    Settings(site, verifier, audience, shared, (cookie,), "/var/lib/connguard-gate/transactions.sqlite3")

    allow_observe = int(args.allow_observe)
    gate_env = (
        f"CG_SITE_ORIGIN={site}\nCG_VERIFIER_ORIGIN={verifier}\nCG_AUDIENCE={audience}\n"
        f"CG_SHARED_SECRET_HEX={shared.hex()}\nCG_COOKIE_KEY_HEX={cookie.hex()}\n"
        "CG_DB_PATH=/var/lib/connguard-gate/transactions.sqlite3\n"
        f"CG_POLICY_EPOCH=guard-v1\nCG_CLEARANCE_TTL=300\nCG_ALLOW_OBSERVE={allow_observe}\n"
    )
    clients = json.dumps([{"audience": audience, "secret_hex": shared.hex(),
                           "callback": site + "/__connguard/callback"}], separators=(",", ":"))
    verifier_env = (
        f"CONNGUARD_GUARD_ORIGIN={verifier}\nCONNGUARD_GUARD_CLIENTS='{clients}'\n"
        f"CONNGUARD_PUBLIC_CHECK_PATH={public_check}\nCONNGUARD_GUARD_ALLOW_OBSERVE={allow_observe}\n"
    )
    if args.turnstile_site_key or args.turnstile_secret_file:
        if not args.turnstile_site_key or not args.turnstile_secret_file:
            raise ValueError("Provide both Turnstile options")
        secret = args.turnstile_secret_file.read_text().strip()
        if not all(re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", value)
                   for value in (args.turnstile_site_key, secret)):
            raise ValueError("Invalid Turnstile site or secret key format")
        verifier_env += (f"CONNGUARD_TURNSTILE_SITE_KEY={args.turnstile_site_key}\n"
                         f"CONNGUARD_TURNSTILE_SECRET_KEY={secret}\n")
    files = {
        "frontend": args.frontend + "\n",
        "host.env": f"DOMAIN={verifier_host}\n",
        "verifier.env": verifier_env,
        "site.env": f"CG_SITE_HOST={host}\nCG_TLS_CERT={cert}\nCG_TLS_KEY={key}\n",
    }
    if args.frontend == "api":
        files["connguard_app.py"] = load_app(args.app)
        if args.machine_key:
            machine = secrets.token_hex(32)
            gate_env += f"CG_SERVICE_KEY_HEX={machine}\n"
            files["api-client.env"] = f"CONNGUARD_API_KEY={machine}\n"
        for name in ("api_middleware.py", "guard_gate.py", "requirements.txt"):
            files[name] = (NGINX / name).read_text()
        files["run-api.sh"] = (HERE / "run-api.sh").read_text()
    else:
        files["site.conf"] = {"nginx": nginx_site, "apache": apache_site}[args.frontend](
            host, backend, cert, key
        )
    files["gate.env"] = gate_env
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frontend", choices=("nginx", "apache", "api"), required=True)
    parser.add_argument("--site", required=True, help="protected HTTPS origin")
    parser.add_argument("--verifier", required=True, help="direct ConnGuard HTTPS origin")
    parser.add_argument("--backend", default="127.0.0.1:8000", help="local application host:port for nginx or Apache")
    parser.add_argument("--cert", help="site TLS fullchain path")
    parser.add_argument("--key", help="site TLS private key path")
    parser.add_argument("--app", help="existing ASGI module:object for API mode")
    parser.add_argument("--machine-key", action="store_true", help="enable machine authentication in API mode")
    parser.add_argument("--public-check", nargs="?", const="/public_check", help="enable public diagnostics on the verifier")
    parser.add_argument("--turnstile-site-key", help="use Cloudflare Turnstile as the second step: site key of a widget for the verifier hostname")
    parser.add_argument("--turnstile-secret-file", type=Path, help="file containing the matching secret key")
    parser.add_argument("--allow-observe", action="store_true", help="allow the low-risk observe actions on both sides")
    parser.add_argument("--install-site", action="store_true", help="install and verify a local nginx or Apache site after generation")
    parser.add_argument("--output", type=Path, required=True, help="new private directory")
    args = parser.parse_args()
    try:
        if args.frontend != "api" and (args.app or args.machine_key):
            raise ValueError("--app and --machine-key require --frontend api")
        if args.install_site and (args.frontend == "api" or os.geteuid() != 0):
            raise ValueError("--install-site requires root and nginx or Apache")
        files = bundle(args)
        args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
        files[".gitignore"] = "*\n"  # keys, wherever the bundle was put
        for name, content in files.items():
            mode = 0o700 if name == "run-api.sh" else 0o600
            fd = os.open(args.output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            with os.fdopen(fd, "w") as file:
                file.write(content)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(f"Private ConnGuard bundle created at {args.output}")
    if args.install_site:
        raise SystemExit(subprocess.run([HERE / "install-site.sh", args.output]).returncode)


if __name__ == "__main__":
    main()
