"""ConnGuard relying-party gate. Run behind the accompanying nginx configuration.

The ASGI application uses Python's standard library. Uvicorn supplies the HTTP
server. Neither a browser-supplied score nor a GET /me from this server is an
authorization proof. Only the authenticated, one-use verifier exchange is.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

HEX64 = re.compile(r"[0-9a-f]{64}\Z")
B64 = re.compile(r"[A-Za-z0-9_-]+\Z")
CLEARANCE = "__Host-cg_clearance"
TRANSACTION = "__Host-cg_transaction"
AUTHORIZE_DOMAIN = b"connguard-authorize-v1\n"
REDEEM_DOMAIN = b"connguard-redeem-v1\n"
COOKIE_DOMAIN = b"connguard-clearance-v1\n"
MAX_RESPONSE = 8192
MAX_COOKIE = 4096


class Rejected(Exception):
    """A deliberately generic, safe-to-display rejection."""


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64(value: str) -> bytes:
    if not B64.fullmatch(value):
        raise Rejected("Invalid token")
    result = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if b64(result) != value:
        raise Rejected("Non-canonical token")
    return result


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Rejected("Duplicate JSON key")
        result[key] = value
    return result


def compact(key: bytes, domain: bytes, claims: dict) -> str:
    payload = b64(json.dumps(claims, separators=(",", ":"), ensure_ascii=True).encode())
    signature = b64(hmac.digest(key, domain + payload.encode("ascii"), "sha256"))
    return payload + "." + signature


def open_compact(keys: tuple[bytes, ...], domain: bytes, value: str) -> dict:
    if not value or len(value) > MAX_COOKIE or value.count(".") != 1:
        raise Rejected("Invalid token")
    payload, signature = value.split(".")
    supplied = unb64(signature)
    if len(supplied) != 32 or not any(
        hmac.compare_digest(hmac.digest(key, domain + payload.encode("ascii"), "sha256"), supplied)
        for key in keys
    ):
        raise Rejected("Invalid signature")
    try:
        data = json.loads(unb64(payload), object_pairs_hook=no_duplicates)
    except (ValueError, UnicodeError) as exc:
        raise Rejected("Invalid payload") from exc
    if not isinstance(data, dict):
        raise Rejected("Invalid payload")
    return data


def digest_ua(ua: str) -> str:
    # Header bytes are decoded as latin-1 by ASGI. Browser User-Agent is ASCII;
    # UTF-8 here matches Rust's HeaderValue::to_str()/SHA-256 contract.
    if not ua or not ua.isascii() or len(ua) > 2048:
        raise Rejected("Invalid User-Agent")
    return hashlib.sha256(ua.encode("utf-8")).hexdigest()


def safe_return_path(value: str) -> str:
    """Keep redirects on this origin, including after repeated URL decoding.

    Reject ambiguous separators, controls, fragments, dot segments and guard
    endpoints instead of trying to normalize them differently from a browser.
    The original query is kept so a successful GET can resume exactly.
    """
    if not value or len(value) > 2048 or not value.isascii():
        raise Rejected("Invalid return path")
    current = value
    for _ in range(5):
        if (not current.startswith("/") or current.startswith("//")
                or "\\" in current or "#" in current
                or any(ord(c) < 32 or ord(c) == 127 for c in current)):
            raise Rejected("Unsafe return path")
        path = current.split("?", 1)[0]
        if any(segment in (".", "..") for segment in path.split("/")):
            raise Rejected("Ambiguous return path")
        if path.lower().startswith("/__connguard"):
            raise Rejected("Guard redirect loop")
        decoded = urllib.parse.unquote(current, errors="strict")
        if decoded == current:
            return value
        current = decoded
    raise Rejected("Excessively encoded return path")


def origin(value: str) -> str:
    p = urllib.parse.urlsplit(value)
    if (p.scheme != "https" or not p.hostname or p.username or p.password
            or p.path not in ("", "/") or p.query or p.fragment
            or not value.isascii() or any(c.isspace() for c in value)):
        raise ValueError("Origins must be literal https://host[:port] URLs")
    port = p.port  # validate numeric port; match reqwest's default-port removal
    host = p.hostname.lower()
    if ":" in host:
        host = "[" + host + "]"
    return "https://" + host + (":" + str(port) if port is not None and port != 443 else "")


def key_from_hex(value: str) -> bytes:
    if not HEX64.fullmatch(value):
        raise ValueError("Each key must contain exactly 64 lowercase hex characters")
    key = bytes.fromhex(value)
    if len(set(key)) < 8:
        raise ValueError("Use a randomly generated key, not a repeated example value")
    return key


@dataclass(frozen=True)
class Settings:
    site_origin: str
    verifier_origin: str
    audience: str
    shared_key: bytes
    cookie_keys: tuple[bytes, ...]
    db_path: str
    policy_epoch: str = "guard-v1"
    allow_observe: bool = False
    clearance_ttl: int = 300
    starts_per_minute: int = 20
    max_transactions: int = 10000

    def __post_init__(self):
        if origin(self.site_origin) != self.site_origin or origin(self.verifier_origin) != self.verifier_origin:
            raise ValueError("Use canonical origins without a trailing slash")
        if self.site_origin == self.verifier_origin:
            raise ValueError("This integration requires a separate direct verifier origin")
        if not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", self.audience):
            raise ValueError("Invalid audience")
        if (len(self.shared_key) != 32 or not 1 <= len(self.cookie_keys) <= 2
                or any(len(k) != 32 or k == self.shared_key for k in self.cookie_keys)):
            raise ValueError("Use distinct 32-byte verifier and cookie keys")
        if not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", self.policy_epoch):
            raise ValueError("Invalid policy epoch")
        if not 1 <= self.clearance_ttl <= 300:
            raise ValueError("Clearance TTL must be 1..300 seconds")
        if not 1 <= self.starts_per_minute <= 1000 or not 1 <= self.max_transactions <= 100000:
            raise ValueError("Invalid capacity limit")

    @classmethod
    def from_env(cls):
        keys = [key_from_hex(os.environ["CG_COOKIE_KEY_HEX"])]
        if os.environ.get("CG_PREVIOUS_COOKIE_KEY_HEX"):
            keys.append(key_from_hex(os.environ["CG_PREVIOUS_COOKIE_KEY_HEX"]))
        site = origin(os.environ["CG_SITE_ORIGIN"])
        return cls(
            site, origin(os.environ["CG_VERIFIER_ORIGIN"]),
            os.environ.get("CG_AUDIENCE", urllib.parse.urlsplit(site).hostname),
            key_from_hex(os.environ["CG_SHARED_SECRET_HEX"]), tuple(keys),
            os.environ["CG_DB_PATH"], os.environ.get("CG_POLICY_EPOCH", "guard-v1"),
            os.environ.get("CG_ALLOW_OBSERVE") == "1",
            int(os.environ.get("CG_CLEARANCE_TTL", "300")),
            int(os.environ.get("CG_STARTS_PER_MINUTE", "20")),
        )


class Transactions:
    """Atomic single-host state shared by local Uvicorn worker processes.

    Use a local filesystem, never an NFS/shared-network SQLite file. Multi-host
    deployment needs a transactional shared store, not copies of this file.
    """

    def __init__(self, settings: Settings):
        self.settings = settings
        path = Path(settings.db_path)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Create restrictively from the outset; do not print the DB contents.
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE IF NOT EXISTS transactions (nonce TEXT PRIMARY KEY, csrf TEXT NOT NULL, ua TEXT NOT NULL, destination TEXT NOT NULL, expires INTEGER NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS rate (identity TEXT PRIMARY KEY, window INTEGER NOT NULL, count INTEGER NOT NULL)")

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.settings.db_path, timeout=2, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            yield db
        finally:
            if db.in_transaction:
                db.rollback()
            db.close()

    def create(self, nonce: str, csrf: str, ua: str, destination: str, ip: str, now: int):
        address = ipaddress.ip_address(ip)
        address = getattr(address, "ipv4_mapped", None) or address
        limits = [(str(address), self.settings.starts_per_minute)]
        if address.version == 6:
            # One IPv6 subscriber holds a whole /64, one site up to a /48.
            limits = [(str(ipaddress.ip_network((address, 48), strict=False)), 50 * self.settings.starts_per_minute),
                      (str(ipaddress.ip_network((address, 64), strict=False)), self.settings.starts_per_minute)]
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM transactions WHERE expires <= ?", (now,))
            db.execute("DELETE FROM rate WHERE window < ?", (now // 60,))
            for network, limit in limits:
                identity = hmac.digest(self.settings.cookie_keys[0], b"rate\n" + network.encode(), "sha256").hex()
                row = db.execute("SELECT count FROM rate WHERE identity=?", (identity,)).fetchone()
                if row and row[0] >= limit:
                    raise Rejected("Too many verification attempts; retry later")
                db.execute("INSERT INTO rate VALUES (?, ?, 1) ON CONFLICT(identity) DO UPDATE SET count=count+1", (identity, now // 60))
            # At the cap the oldest make room: a flood must not lock everybody out.
            for table in ("transactions", "rate"):
                if db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] >= self.settings.max_transactions:
                    db.execute(f"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} ORDER BY rowid LIMIT ?)",
                               (self.settings.max_transactions // 10 + 1,))
            db.execute("INSERT INTO transactions VALUES (?, ?, ?, ?, ?)",
                       (nonce, hashlib.sha256(csrf.encode()).hexdigest(), ua, destination, now + 120))
            db.commit()

    def consume(self, nonce: str, csrf: str, ua: str, now: int) -> str:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM transactions WHERE nonce=?", (nonce,)).fetchone()
            if (row is None or row["expires"] <= now or not hmac.compare_digest(row["ua"], ua)
                    or not hmac.compare_digest(row["csrf"], hashlib.sha256(csrf.encode()).hexdigest())):
                raise Rejected("Verification transaction expired or belongs to another browser")
            # Consume before the remote exchange. On a network failure the user
            # starts a new flow; a concurrent callback cannot race this one.
            db.execute("DELETE FROM transactions WHERE nonce=?", (nonce,))
            db.commit()
            return row["destination"]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def redeem_https(settings: Settings, signed_request: str) -> dict:
    # No proxy-env inheritance or redirects: a shared-secret-authenticated
    # request is sent only to the explicitly configured HTTPS verifier.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), NoRedirect(),
    )
    request = urllib.request.Request(
        settings.verifier_origin + "/guard/redeem",
        data=json.dumps({"request": signed_request}, separators=(",", ":")).encode(),
        headers={"Content-Type": "application/json", "Accept": "application/json"}, method="POST",
    )
    try:
        with opener.open(request, timeout=5) as response:
            if response.status != 200 or response.headers.get_content_type() != "application/json":
                raise Rejected("Verifier unavailable")
            body = response.read(MAX_RESPONSE + 1)
        if len(body) > MAX_RESPONSE:
            raise Rejected("Invalid verifier response")
        result = json.loads(body, object_pairs_hook=no_duplicates)
        if not isinstance(result, dict):
            raise Rejected("Invalid verifier response")
        return result
    except (OSError, ValueError, urllib.error.URLError) as exc:
        raise Rejected("Verifier unavailable; restart verification") from exc


def cookies(headers: dict[str, str]) -> dict[str, str]:
    raw = headers.get("cookie", "")
    if len(raw) > 16384:
        raise Rejected("Cookie header too large")
    result = {}
    for item in raw.split(";"):
        name, sep, value = item.strip().partition("=")
        if sep and name in (CLEARANCE, TRANSACTION):
            if name in result:
                raise Rejected("Duplicate security cookie")
            result[name] = value
    return result


def cookie(name: str, value: str, max_age: int) -> tuple[bytes, bytes]:
    return b"set-cookie", f"{name}={value}; Max-Age={max_age}; Path=/; Secure; HttpOnly; SameSite=Lax".encode("ascii")


class Gate:
    def __init__(self, settings: Settings, redeem: Callable = redeem_https, clock: Callable = time.time):
        self.settings = settings
        self.store = Transactions(settings)
        self.redeem = redeem
        self.clock = clock

    def validate_clearance(self, value: str, ua: str, now: int) -> bool:
        try:
            data = open_compact(self.settings.cookie_keys, COOKIE_DOMAIN, value)
            required = {"v", "audience", "ua_sha256", "issued_at", "expires_at", "epoch", "policy_version", "action", "id"}
            return (set(data) == required and type(data["v"]) is int and data["v"] == 1
                    and data["audience"] == self.settings.audience and data["epoch"] == self.settings.policy_epoch
                    and data["ua_sha256"] == ua and type(data["issued_at"]) is int and type(data["expires_at"]) is int
                    and data["issued_at"] <= now + 5 and now < data["expires_at"]
                    and 0 < data["expires_at"] - data["issued_at"] <= self.settings.clearance_ttl
                    and data["action"] in self.allowed_actions()
                    and isinstance(data["id"], str) and HEX64.fullmatch(data["id"]) is not None
                    and isinstance(data["policy_version"], str) and 0 < len(data["policy_version"]) <= 128)
        except (Rejected, ValueError, UnicodeError, TypeError):
            return False

    def allowed_actions(self):
        # The verifier wanted more and got a solved proof of work or a Turnstile token.
        allowed = {"clean", "allow", "pow", "turnstile"}
        return allowed | {"observe", "allow_log"} if self.settings.allow_observe else allowed

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                event = await receive()
                if event["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif event["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        now = int(self.clock())
        try:
            peer = scope.get("client")
            if not peer or not ipaddress.ip_address(peer[0]).is_loopback:
                raise Rejected("Gate accepts only the local reverse proxy")
            headers = {}
            for k, v in scope["headers"]:
                name = k.decode("ascii").lower()
                if name in headers and name in {"host", "cookie", "user-agent", "x-cg-mode", "x-cg-client-ip", "x-original-uri", "x-original-method"}:
                    raise Rejected("Duplicate request header")
                headers[name] = v.decode("latin-1")
            expected_host = urllib.parse.urlsplit(self.settings.site_origin).netloc
            if headers.get("host", "").lower() != expected_host:
                raise Rejected("Wrong site")
            if scope.get("method") != "GET":
                return await self.respond(send, 405, {"error": "method_not_allowed"})
            ua = digest_ua(headers.get("user-agent", ""))
            jar = cookies(headers)
            mode = headers.get("x-cg-mode")
            if mode == "auth":
                status = 204 if self.validate_clearance(jar.get(CLEARANCE, ""), ua, now) else 401
                return await self.respond(send, status, None if status == 204 else self.required())
            if mode == "start":
                return await self.start(scope, headers, jar, ua, now, send)
            if mode == "callback":
                return await self.callback(scope, jar, ua, now, send)
            raise Rejected("Unknown gate route")
        except Rejected as exc:
            return await self.respond(send, 403, {"error": "verification_rejected", "message": str(exc),
                                                   "verification_url": "/__connguard/start"})
        except (sqlite3.Error, OSError, ValueError, UnicodeError):
            # No tokens, keys or query strings are logged. Store/network faults
            # never grant clearance. Existing signed cookies need no DB read.
            return await self.respond(send, 503, {"error": "verification_unavailable"})

    @staticmethod
    def required():
        return {"error": "verification_required", "verification_url": "/__connguard/start"}

    async def start(self, scope, headers, jar, ua, now, send):
        if (headers.get("x-original-method") != "GET" or "text/html" not in headers.get("accept", "")
                or headers.get("sec-fetch-dest", "document") != "document"
                or "prefetch" in headers.get("sec-purpose", headers.get("purpose", "")).lower()):
            return await self.respond(send, 401, self.required())
        destination = headers.get("x-original-uri", "/")
        if destination.split("?", 1)[0] == "/__connguard/start":
            params = self.query(scope)
            if set(params) - {"return"}:
                raise Rejected("Invalid start parameters")
            destination = params.get("return", "/")
        destination = safe_return_path(destination)
        csrf = jar.get(TRANSACTION, "")
        if not HEX64.fullmatch(csrf):
            csrf = secrets.token_hex(32)
        nonce = secrets.token_hex(32)
        await asyncio.to_thread(self.store.create, nonce, csrf, ua, destination, headers.get("x-cg-client-ip", ""), now)
        request = compact(self.settings.shared_key, AUTHORIZE_DOMAIN, {
            "audience": self.settings.audience, "nonce": nonce, "ua_sha256": ua,
            "issued_at": now, "expires_at": now + 120,
        })
        location = self.settings.verifier_origin + "/guard/check?request=" + request
        await self.respond(send, 303, None, [(b"location", location.encode("ascii")), cookie(TRANSACTION, csrf, 120)])

    @staticmethod
    def query(scope):
        raw = scope.get("query_string", b"")
        if len(raw) > 4096:
            raise Rejected("Query too large")
        pairs = urllib.parse.parse_qsl(raw.decode("ascii"), keep_blank_values=True, strict_parsing=True, max_num_fields=4)
        return no_duplicates(pairs)

    async def callback(self, scope, jar, ua, now, send):
        params = self.query(scope)
        if set(params) != {"code", "state"} or not all(HEX64.fullmatch(v) for v in params.values()):
            raise Rejected("Invalid callback")
        csrf = jar.get(TRANSACTION, "")
        if not HEX64.fullmatch(csrf):
            raise Rejected("Missing browser transaction cookie")
        nonce, code = params["state"], params["code"]
        destination = await asyncio.to_thread(self.store.consume, nonce, csrf, ua, now)
        request = compact(self.settings.shared_key, REDEEM_DOMAIN, {
            "audience": self.settings.audience, "nonce": nonce, "code": code,
            "issued_at": now, "expires_at": now + 30,
        })
        result = await asyncio.to_thread(self.redeem, self.settings, request)
        issued = int(self.clock())
        if (not isinstance(result, dict) or not isinstance(result.get("action"), str)
                or result.get("audience") != self.settings.audience or result.get("nonce") != nonce
                or result.get("ua_sha256") != ua or result.get("action") not in self.allowed_actions()
                or type(result.get("expires_at")) is not int or not issued < result["expires_at"] <= issued + 305
                or not isinstance(result.get("policy_version"), str) or not 0 < len(result["policy_version"]) <= 128):
            raise Rejected("Invalid verifier decision")
        expiry = min(result["expires_at"], issued + self.settings.clearance_ttl)
        value = compact(self.settings.cookie_keys[0], COOKIE_DOMAIN, {
            "v": 1, "audience": self.settings.audience, "ua_sha256": ua,
            "issued_at": issued, "expires_at": expiry, "epoch": self.settings.policy_epoch,
            "policy_version": result["policy_version"], "action": result["action"], "id": secrets.token_hex(32),
        })
        await self.respond(send, 303, None, [
            (b"location", safe_return_path(destination).encode("ascii")),
            cookie(CLEARANCE, value, expiry - issued),
            # Retain the short-lived transaction cookie for other tabs. Each
            # nonce is independently one-use and bound to the same browser.
        ])

    @staticmethod
    async def respond(send, status, data, extra=()):
        body = b"" if data is None else json.dumps(data, separators=(",", ":")).encode()
        headers = [
            (b"content-type", b"application/json; charset=utf-8"),
            (b"cache-control", b"no-store, private"), (b"pragma", b"no-cache"),
            (b"referrer-policy", b"no-referrer"), (b"x-content-type-options", b"nosniff"),
            (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"),
            (b"content-length", str(len(body)).encode()), *extra,
        ]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})


def create_app():
    """uvicorn guard_gate:create_app --factory --host 127.0.0.1 ..."""
    return Gate(Settings.from_env())
