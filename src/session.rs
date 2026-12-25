//! Session identification.
//!
//! Preferred: a session id from a cookie (stable, accurate). Fallback when no
//! cookie is present: a hash of `ip + user_agent + tls_fingerprint + time
//! bucket`. The fallback is explicitly *less accurate* — it collapses distinct
//! clients behind a NAT and rotates every bucket — so `ResolvedSession::from_cookie`
//! is exposed and should down-weight the signal when false.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;

use axum::extract::ConnectInfo;
use http::Request;

/// Optional TLS/JA3-style fingerprint, injected as a request extension by the
/// TLS-terminating layer. Absent in plain dev setups.
#[derive(Debug, Clone)]
pub struct TlsFingerprint(pub String);

#[derive(Debug, Clone)]
pub struct ResolvedSession {
    pub id: String,
    /// True when derived from a cookie; false when synthesised from the
    /// fallback key (treat as lower confidence).
    pub from_cookie: bool,
}

/// A longer cookie is not one a site issued; it would be kept as it came.
const MAX_COOKIE_BYTES: usize = 128;

#[derive(Debug, Clone)]
pub struct SessionResolver {
    pub cookie_name: String,
    /// Width of the fallback time bucket, in seconds.
    pub bucket_secs: i64,
}

impl Default for SessionResolver {
    fn default() -> Self {
        SessionResolver {
            cookie_name: "sid".to_owned(),
            bucket_secs: 600, // 10-minute buckets
        }
    }
}

impl SessionResolver {
    pub fn resolve<B>(&self, req: &Request<B>) -> ResolvedSession {
        if let Some(id) = self.cookie_value(req) {
            return ResolvedSession { id, from_cookie: true };
        }
        ResolvedSession {
            id: self.fallback_key(req),
            from_cookie: false,
        }
    }

    fn cookie_value<B>(&self, req: &Request<B>) -> Option<String> {
        let header = req.headers().get(http::header::COOKIE)?.to_str().ok()?;
        for pair in header.split(';') {
            let pair = pair.trim();
            if let Some((k, v)) = pair.split_once('=') {
                let v = v.trim();
                // A fallback key is a hash a client can work out for another one.
                if k.trim() == self.cookie_name
                    && !v.is_empty()
                    && v.len() <= MAX_COOKIE_BYTES
                    && !v.starts_with("fb_")
                {
                    return Some(v.to_owned());
                }
            }
        }
        None
    }

    fn fallback_key<B>(&self, req: &Request<B>) -> String {
        let ip = client_ip(req).unwrap_or_else(|| "unknown".to_owned());
        let ua = req
            .headers()
            .get(http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let tls = req
            .extensions()
            .get::<TlsFingerprint>()
            .map(|f| f.0.as_str())
            .unwrap_or("");
        let bucket = time_bucket(self.bucket_secs);

        let mut h = DefaultHasher::new();
        ip.hash(&mut h);
        ua.hash(&mut h);
        tls.hash(&mut h);
        bucket.hash(&mut h);
        // `fb_` prefix marks this id as a lower-confidence fallback.
        format!("fb_{:016x}", h.finish())
    }
}

/// Best-effort client IP.
///
/// `X-Forwarded-For` is **attacker-controlled** and is only honoured when the
/// direct peer (`ConnectInfo`) is a *trusted* reverse proxy, configured via the
/// `TRUSTED_PROXIES` env var (comma-separated IPs or `a.b.c.`-style prefixes).
/// Otherwise the connection's peer IP is authoritative. With no trusted proxies
/// configured (the secure default) XFF is ignored entirely, so a client cannot
/// forge its IP / session-fallback key by sending a header.
pub fn client_ip<B>(req: &Request<B>) -> Option<String> {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string());

    if let Some(p) = peer.as_deref() {
        if peer_is_trusted(p) {
            if let Some(xff) = req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
                // From the right: each proxy appends the address it saw, and
                // what stands before the last untrusted one is the client's.
                let mut hops = xff.rsplit(',').map(str::trim);
                if let Some(ip) = hops.find(|ip| !ip.is_empty() && !peer_is_trusted(ip)) {
                    return Some(ip.to_owned());
                }
            }
        }
    }
    peer
}

/// Whether `peer_ip` matches the `TRUSTED_PROXIES` allowlist (exact IP or a
/// dotted/colon prefix such as `10.0.0.` or `192.168.`). Empty/unset ⇒ nothing
/// is trusted.
fn peer_is_trusted(peer_ip: &str) -> bool {
    static TRUSTED: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    let list = TRUSTED.get_or_init(|| {
        std::env::var("TRUSTED_PROXIES")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    });
    ip_in_allowlist(peer_ip, list)
}

/// Pure allowlist match: exact IP, or a dotted/colon prefix (`10.0.0.`).
fn ip_in_allowlist(peer_ip: &str, list: &[String]) -> bool {
    list.iter()
        .any(|t| peer_ip == t || (t.ends_with(['.', ':']) && peer_ip.starts_with(t)))
}

fn time_bucket(bucket_secs: i64) -> i64 {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    if bucket_secs <= 0 {
        now
    } else {
        now / bucket_secs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_cookie() {
        let r = Request::builder()
            .header(http::header::COOKIE, "a=1; sid=abc123; b=2")
            .body(())
            .unwrap();
        let resolved = SessionResolver::default().resolve(&r);
        assert_eq!(resolved.id, "abc123");
        assert!(resolved.from_cookie);
    }

    #[test]
    fn a_fallback_key_or_a_long_value_is_no_cookie() {
        for sid in ["fb_0123456789abcdef", "", &"a".repeat(MAX_COOKIE_BYTES + 1)] {
            let r = Request::builder()
                .header(http::header::COOKIE, format!("sid={sid}"))
                .body(())
                .unwrap();
            let resolved = SessionResolver::default().resolve(&r);
            assert!(!resolved.from_cookie, "{sid}");
            assert_ne!(resolved.id, sid);
        }
    }

    #[test]
    fn xff_allowlist_matching() {
        let list = vec!["10.0.0.5".to_string(), "192.168.".to_string(), "203.0.113.".to_string()];
        assert!(ip_in_allowlist("10.0.0.5", &list)); // exact
        assert!(ip_in_allowlist("192.168.1.7", &list)); // prefix
        assert!(ip_in_allowlist("203.0.113.99", &list));
        assert!(!ip_in_allowlist("8.8.8.8", &list)); // untrusted
        assert!(!ip_in_allowlist("10.0.0.50", &list)); // not the exact IP, no prefix
        assert!(!ip_in_allowlist("1.2.3.4", &[])); // empty = trust nothing
    }

    #[test]
    fn fallback_is_stable_within_bucket() {
        let resolver = SessionResolver::default();
        let build = || {
            Request::builder()
                .header(http::header::USER_AGENT, "curl/8")
                .header("x-forwarded-for", "9.9.9.9")
                .body(())
                .unwrap()
        };
        let a = resolver.resolve(&build());
        let b = resolver.resolve(&build());
        assert!(!a.from_cookie);
        assert_eq!(a.id, b.id);
        assert!(a.id.starts_with("fb_"));
    }
}
