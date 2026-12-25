"""ConnGuard enforcement for a standalone ASGI API."""

import hmac
import os
from urllib.parse import urlsplit

from guard_gate import CLEARANCE, Rejected, cookies, digest_ua, key_from_hex


# Set by this gate or by a proxy in front of an application, never by a client.
INTERNAL = {
    b"x-cg-mode", b"x-cg-client-ip", b"proxy", b"fastly-client-ip", b"forwarded",
    b"x-real-ip", b"x-client-ip", b"x-cluster-client-ip",
    b"x-originating-ip", b"x-remote-ip", b"x-remote-addr", b"client-ip", b"true-client-ip",
    b"cf-connecting-ip", b"x-host", b"x-http-host-override", b"x-rewrite-url",
}


class ProtectedAPI:
    """Require a browser clearance or a dedicated machine credential."""

    def __init__(self, app, gate, service_key=None):
        self.app = app
        self.gate = gate
        self.site_host = urlsplit(gate.settings.site_origin).netloc.encode("ascii")
        self.service_key = service_key

    @classmethod
    def from_env(cls, app, gate):
        value = os.environ.get("CG_SERVICE_KEY_HEX")
        key = key_from_hex(value).hex().encode("ascii") if value else None
        return cls(app, gate, key)

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] not in {"http", "websocket"}:
            return

        sensitive = {b"host", b"cookie", b"user-agent", b"x-connguard-api-key"}
        headers = {}
        forwarded = []
        for name, value in scope["headers"]:
            name = name.lower()
            if name in sensitive and name in headers:
                return await self.deny(scope, send, 400, {"error": "duplicate_header"})
            headers[name] = value
            # WSGI and CGI read X_Real_IP as X-Real-IP, so either spelling goes.
            plain = name.replace(b"_", b"-")
            if plain not in INTERNAL and not plain.startswith((b"x-forwarded", b"x-original-", b"x-connguard-")):
                forwarded.append((name, value))

        if headers.get(b"host", b"").lower() != self.site_host:
            return await self.deny(scope, send, 403, {"error": "wrong_site"})
        path = scope["path"]
        if path == "/__connguard" or path.startswith("/__connguard/"):
            mode = {"/__connguard/start": b"start", "/__connguard/callback": b"callback"}.get(path)
            if scope["type"] != "http" or mode is None:
                return await self.deny(scope, send, 404, {"error": "not_found"})
            if not scope.get("client"):
                return await self.deny(scope, send, 503, {"error": "verification_unavailable"})
            gate_headers = forwarded + [
                (b"x-cg-mode", mode),
                (b"x-cg-client-ip", scope["client"][0].encode("ascii")),
                (b"x-original-uri", path.encode("ascii")),
                (b"x-original-method", scope["method"].encode("ascii")),
            ]
            return await self.gate({**scope, "client": ("127.0.0.1", 0), "headers": gate_headers}, receive, send)

        service_token = headers.get(b"x-connguard-api-key", b"")
        allowed = self.service_key is not None and hmac.compare_digest(self.service_key, service_token)
        if not allowed:
            try:
                ua = digest_ua(headers.get(b"user-agent", b"").decode("latin-1"))
                jar = cookies({"cookie": headers.get(b"cookie", b"").decode("latin-1")})
                allowed = self.gate.validate_clearance(jar.get(CLEARANCE, ""), ua, int(self.gate.clock()))
            except Rejected:
                allowed = False
        if not allowed:
            return await self.deny(scope, send, 401, self.gate.required())
        return await self.app({**scope, "headers": forwarded}, receive, send)

    async def deny(self, scope, send, status, body):
        if scope["type"] == "websocket":
            return await send({"type": "websocket.close", "code": 1008})
        return await self.gate.respond(send, status, body)
