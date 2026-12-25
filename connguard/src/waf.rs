//! ConnGuard in front of a site (`WAF_UPSTREAM`). A first visit gets the check
//! page at the address it asked for; the page's result is a signed cookie, and
//! requests that carry it are forwarded to the site over plain HTTP/1.1.
//! ConnGuard's own endpoints live under [`PREFIX`], so no path of the site is
//! taken. The gate decides who may talk to the site; it does not inspect what
//! a cleared visitor sends.
use std::{
    hash::Hash,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use dashmap::DashMap;
use hmac::{Hmac, KeyInit, Mac};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, Version, header};
use http_body_util::BodyExt;
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use sha2::Sha256;
use tower::ServiceExt;
use tower_http::timeout::TimeoutBody;

use crate::{
    crawler::{Claim, Names, claim, os_of},
    drops::{Drops, Key, key_of},
    events::{Events, Kind},
    gate::{Live, Settings},
    h3_server::Reply,
    rules::{self, Action, Facts, Network, Outcome, Rule},
    tor::Tor,
    upstream::{Lent, Pool},
    web_service::AppState,
};

pub(crate) const PREFIX: &str = "/__connguard";
/// Where the public page's own requests go: their answers carry the verdict.
pub(crate) const DEMO: &str = "/__connguard/demo";
const COOKIE: &str = "__Host-cg_clearance";
const COOKIE_DOMAIN: &str = "connguard-waf-clearance-v2";
const NETWORK_DOMAIN: &str = "connguard-waf-network-v1";
/// Beside the bits of `rules`: the visitor took the second step.
pub(crate) const STEPPED: u8 = 16;
/// How long an upload may pause, as nginx's `client_body_timeout`.
pub(crate) const UPLOAD_IDLE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 60 });
/// How long a rule keeps somebody out by what the check measured, in seconds.
const MEASURED_TTL: u64 = 600;
/// How far the clock of another node with the same key may be ahead, in seconds.
const CLOCK_SKEW: u64 = 60;

pub(crate) struct Waf {
    pub(crate) servers: Arc<Pool>,
    client: Client<HttpConnector, Lent>,
    key: Vec<u8>,
    drops: Drops,
    pub(crate) names: Names,
    pub(crate) tor: Tor,
    pub(crate) events: Events,
    /// Requests by limit and address.
    limits: PerMinute<(String, Key)>,
    /// Requests to the site by clearance.
    uses: PerMinute<Key>,
}

/// This minute's requests by key.
// shortcut: 100,000 keys at a time, the rest has no limit; raise it when one
// minute sees more visitors.
struct PerMinute<K: Eq + Hash> {
    counts: DashMap<K, (u64, u32)>,
    /// The minute in which the past ones were last taken out to make room.
    swept: AtomicU64,
}

impl<K: Eq + Hash> Default for PerMinute<K> {
    fn default() -> Self {
        Self {
            counts: DashMap::new(),
            swept: AtomicU64::new(0),
        }
    }
}

impl<K: Eq + Hash> PerMinute<K> {
    fn sweep(&self, now: u64) {
        self.counts
            .retain(|_, (minute, _)| crate::drops::current(*minute, now));
    }

    /// One more request; returns how many this minute has seen.
    fn count(&self, key: K, now: u64) -> u32 {
        let full = || self.counts.len() >= 100_000 && !self.counts.contains_key(&key);
        // The next sweep may be a minute away.
        if full() && self.swept.swap(now / 60, Relaxed) != now / 60 {
            self.sweep(now);
        }
        if full() {
            return 0;
        }
        let mut entry = self.counts.entry(key).or_insert((now / 60, 0));
        if !crate::drops::current(entry.0, now) {
            *entry = (now / 60, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1
    }
}

/// What the site learns about the visitor.
pub(crate) struct Visitor {
    /// False: let through by `guard.json`.
    verified: bool,
    country: String,
    networks: String,
}

/// What a request to the site gets.
pub(crate) enum Admission {
    /// One of ConnGuard's endpoints, by its path without [`PREFIX`]. The
    /// public page's requests get their verdicts, all others an acknowledgement.
    Own {
        uri: Uri,
        public: bool,
    },
    Forward(Visitor),
    Answer(Reply),
}

/// Marks a request of the public page.
#[derive(Clone, Copy)]
pub(crate) struct Public;

/// What a check found out, for its cookie.
pub(crate) struct Found {
    /// Of `rules`, and [`STEPPED`].
    pub(crate) bits: u8,
    /// The measured network, by [`place_of`].
    pub(crate) network: String,
}

pub(crate) struct Clearance {
    /// None: of a release before 0.3, when visitors alike shared one cookie.
    id: Option<Key>,
    issued: u64,
    bits: u8,
    network: String,
}

/// The same after most changes of address, another one behind a VPN.
pub(crate) fn network_of(state: &AppState, ip: IpAddr) -> String {
    match state.asn.lookup(ip).and_then(|asn| asn.number) {
        Some(number) => format!("AS{number}"),
        None => crate::fp_v21::ip_prefix(ip),
    }
}

/// Where a measurement holds: in a data centre the neighbours are strangers,
/// some of them VPN exits. Not so at an access provider named like one.
pub(crate) fn place_of(state: &AppState, ip: IpAddr) -> String {
    match state.asn.lookup(ip) {
        Some(asn) if asn.datacenter && !asn.by_name_only => crate::fp_v21::ip_prefix(ip),
        _ => network_of(state, ip),
    }
}

impl Waf {
    pub(crate) fn new(upstream: &str, secret: &[u8], drops: Drops) -> Result<Self, String> {
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_secs(5)));
        connector.set_nodelay(true);
        Ok(Self {
            servers: Pool::new(upstream)?,
            // Below every common server's keep-alive time, so a request never
            // meets a connection the site is closing.
            client: Client::builder(TokioExecutor::new())
                .pool_timer(TokioTimer::new())
                .pool_idle_timeout(Duration::from_secs(1))
                .build(connector),
            key: secret.to_vec(),
            drops,
            names: Names::default(),
            tor: Tor::default(),
            events: Events::default(),
            limits: PerMinute::default(),
            uses: PerMinute::default(),
        })
    }

    pub(crate) fn sweep(&self, now: u64) {
        self.drops.sweep(now);
        self.limits.sweep(now);
        self.uses.sweep(now);
        self.names.sweep(now);
    }

    pub(crate) fn release(&self) {
        self.drops.release();
    }

    pub(crate) fn wrong_solution(&self, ip: IpAddr, settings: &Settings, now: u64) {
        self.drops
            .unverified(ip, crate::drops::WRONG_SOLUTION, settings, now);
    }

    pub(crate) fn passed(&self, ip: IpAddr, now: u64) {
        self.drops.passed(ip, now);
    }

    #[cfg(test)]
    pub(crate) fn blocks(&self, ip: IpAddr) -> bool {
        self.drops.blocked(ip, crate::guard::now())
    }

    fn mac(&self, message: &str) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("hmac accepts any key");
        mac.update(message.as_bytes());
        mac
    }

    /// `signed` is the cookie up to its last dot.
    fn sign(&self, host: &str, ua_sha256: &str, epoch: u32, signed: &str) -> Hmac<Sha256> {
        self.mac(&format!(
            "{COOKIE_DOMAIN}\n{host}\n{ua_sha256}\n{epoch}\n{signed}"
        ))
    }

    /// Tells networks apart without naming them in the cookie.
    fn network_tag(&self, network: &str) -> String {
        let mac = self.mac(&format!("{NETWORK_DOMAIN}\n{network}"));
        hex::encode(&mac.finalize().into_bytes()[..6])
    }

    /// The Set-Cookie of a passed check. `SameSite=None`: it proves a browser,
    /// not an account, and a payment provider's cross-site POST has to carry it.
    pub(crate) fn clearance(
        &self,
        live: &Live,
        host: &str,
        ua_sha256: &str,
        now: u64,
        found: &Found,
    ) -> String {
        let secs = live.clearance_secs;
        let network = self.network_tag(&found.network);
        // Else visitors with the same browser and provider, admitted in the same
        // second, would share a cookie and its limit.
        let mut own = [0; 6];
        getrandom::fill(&mut own).expect("no random numbers");
        let signed = format!("{now}.{}.{network}.{}", found.bits, hex::encode(own));
        let mac = self.sign(host, ua_sha256, live.epoch, &signed).finalize();
        format!(
            "{COOKIE}={signed}.{}; Max-Age={secs}; Path=/; Secure; HttpOnly; SameSite=None",
            URL_SAFE_NO_PAD.encode(mac.into_bytes()),
        )
    }

    fn cleared(&self, live: &Live, host: &str, headers: &HeaderMap, now: u64) -> Option<Clearance> {
        // A browser holds one cookie of this name. A request can bring thousands,
        // and a long User-Agent to hash.
        let mut ours = cookies(headers)
            .filter_map(|cookie| cookie.strip_prefix(COOKIE.as_bytes())?.strip_prefix(b"="))
            .take(4)
            .peekable();
        ours.peek()?;
        let ua_sha256 = crate::guard::ua_hash(headers);
        ours.find_map(|cookie| {
            let (signed, mac) = std::str::from_utf8(cookie).ok()?.rsplit_once('.')?;
            let mut parts = signed.split('.');
            let issued: u64 = parts.next()?.parse().ok()?;
            let bits = parts.next()?.parse().ok()?;
            let network = parts.next()?.to_owned();
            let own = parts.next();
            // By the setting of today, so that a shorter one counts at once.
            let in_time =
                issued <= now + CLOCK_SKEW && now < issued.saturating_add(live.clearance_secs);
            let mac = URL_SAFE_NO_PAD.decode(mac).ok()?;
            let ours = self.sign(host, &ua_sha256, live.epoch, signed);
            (in_time && ours.verify_slice(&mac).is_ok()).then_some(Clearance {
                id: own.and(mac.first_chunk().copied()),
                issued,
                bits,
                network,
            })
        })
    }

    /// Counts one more request. True above the rule's limit.
    fn over_limit(&self, rule: &Rule, ip: IpAddr, now: u64) -> bool {
        let seen = self.limits.count((rule.name.clone(), key_of(ip)), now);
        seen > rule.per_minute.unwrap_or(u32::MAX)
    }

    /// The request as the rules see it. DNS is asked only about a visitor who
    /// says they are a search engine, and only if a rule wants to know.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn facts(
        &self,
        state: &AppState,
        live: &Live,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        host: &str,
        ip: IpAddr,
        clearance: Option<&Clearance>,
        now: u64,
    ) -> Facts {
        let ua = headers.get(header::USER_AGENT);
        let ua = ua.map(|ua| String::from_utf8_lossy(ua.as_bytes()));
        let user_agent: String = ua.unwrap_or_default().chars().take(1000).collect();
        let lower = user_agent.to_ascii_lowercase();
        let client = match claim(&lower) {
            Claim::Is(client) => Some(client),
            Claim::Engine(domains)
                if rules::uses(&live.rules, |c| {
                    !c.client.is_empty() || !c.network.is_empty()
                }) =>
            {
                let theirs = self.names.confirm(ip, domains, now).await;
                theirs.map(|theirs| match theirs {
                    true => rules::Client::SearchEngine,
                    false => rules::Client::FakeSearchEngine,
                })
            }
            Claim::Engine(_) => Some(rules::Client::Crawler),
        };
        let asn = state.asn.lookup(ip).unwrap_or_default();
        let name = || {
            let asked = asn.by_name_only.then(|| state.rdns.lookup(ip));
            asked.flatten()
        };
        let mut ptr = name();
        if asn.by_name_only && rules::uses(&live.rules, |c| c.network.contains(&Network::Hosting)) {
            // The reverse name may say that it is an access line after all.
            for _ in 0..20 {
                if !state.rdns.pending(ip) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                ptr = name();
            }
        }
        let hosting = crate::rdns::keeps_datacenter(asn.datacenter, asn.by_name_only, ptr.as_ref());
        let here = clearance
            .filter(|clearance| clearance.network == self.network_tag(&place_of(state, ip)));
        Facts {
            ip,
            country: state.geo.country_code(ip).unwrap_or("ZZ".into()),
            asn: asn.number.unwrap_or_default(),
            hosting,
            tor: self.tor.contains(ip),
            measured: here.map(|clearance| clearance.bits & !STEPPED),
            client,
            os: os_of(&lower),
            host: rules::host_name(host),
            path: uri.path().to_owned(),
            segments: Default::default(),
            query: uri
                .query()
                .map_or(String::new(), |query| format!("?{query}")),
            method: method.as_str().to_owned(),
            user_agent,
            navigation: method == Method::GET && page_asked(headers),
            now,
        }
    }
}

/// The visitor's browser opens a page, or fetches one it may open later.
fn page_asked(headers: &HeaderMap) -> bool {
    match headers.contains_key("sec-fetch-mode") {
        true => crate::web_service::navigation_request(headers),
        false => headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|accept| accept.contains("text/html")),
    }
}

/// An answer would show in the page's place.
fn navigation(headers: &HeaderMap) -> bool {
    page_asked(headers) && !crate::web_service::prefetch_request(headers)
}

/// As bytes: sites set cookies that are not ASCII, and browsers return them.
fn cookies(headers: &HeaderMap) -> impl Iterator<Item = &[u8]> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&b| b == b';'))
        .map(<[u8]>::trim_ascii)
}

fn own_path(path: &str) -> bool {
    path.starts_with("/h/")
        || matches!(
            path,
            "/me"
                | "/ws"
                | "/api/fp/observation"
                | "/guard/complete"
                | "/guard/finish.js"
                | "/guard/pow-worker.js"
                | "/guard/pow.wasm"
                | "/products/botguard-probe.js"
                | "/products/probe-worker.js"
                | "/products/speed-worker.js"
        )
}

/// Besides, what the public page is made of.
fn public_path(path: &str) -> bool {
    path.starts_with("/fonts/") || matches!(path, "/logo.svg" | "/products/home-stage.js")
}

/// A path below [`PREFIX`].
fn own_endpoint(state: &AppState, uri: &Uri, own: &str) -> Admission {
    let demo = own
        .strip_prefix("/demo")
        .filter(|own| own.starts_with('/') && state.public_check_path.is_some());
    let path = demo.unwrap_or(own);
    if !own_path(path) && !(demo.is_some() && public_path(path)) {
        return not_found();
    }
    let query = uri.query().map_or(String::new(), |q| format!("?{q}"));
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = format!("{path}{query}").parse().ok();
    match Uri::from_parts(parts) {
        Ok(uri) => Admission::Own {
            uri,
            public: demo.is_some(),
        },
        Err(_) => not_found(),
    }
}

/// None: ConnGuard is not in front of a site.
pub(crate) async fn admit(
    state: &AppState,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    ip: IpAddr,
    h3: bool,
) -> Option<Admission> {
    let waf = state.guard.waf.as_ref()?;
    let live = state.guard.settings.live();
    let now = crate::guard::now();
    let ip = crate::web_service::canonical_ip(ip);
    let host = crate::guard::authority(uri, headers);
    let trusted = live.allows_ip(ip);
    let clearance = host.and_then(|host| waf.cleared(&live, host, headers, now));
    let cleared = clearance.is_some();
    // Where it was given: one cookie would do for any number of addresses.
    if let Some(clearance) = &clearance
        && clearance.network == waf.network_tag(&place_of(state, ip))
    {
        waf.drops.cleared(ip, now);
    }
    let answer = |status, code| Admission::Answer(crate::guard::error(status, code));
    let too_many = || {
        waf.events.count(Kind::Flood);
        Some(answer(StatusCode::TOO_MANY_REQUESTS, "too_many_requests"))
    };
    let unknown = !cleared && !trusted;
    let flood = || unknown && waf.drops.unverified(ip, 1, &state.guard.settings, now);
    if unknown && waf.drops.blocked(ip, now) {
        return too_many();
    }
    let path = uri.path();
    let own = path
        .strip_prefix(PREFIX)
        .filter(|own| own.is_empty() || own.starts_with('/'));
    let public = state.public_check_path.as_deref() == Some(path);
    let (Some(host), None, false, false) = (host, own, public, method == Method::CONNECT) else {
        if flood() {
            return too_many();
        }
        return Some(match own {
            // A tunnel request has no path to judge, and a site is no proxy.
            _ if method == Method::CONNECT => {
                answer(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed")
            }
            Some(own) => own_endpoint(state, uri, own),
            None if public => Admission::Own {
                uri: uri.clone(),
                public,
            },
            None => answer(StatusCode::BAD_REQUEST, "authority_rejected"),
        });
    };
    let mut facts = waf
        .facts(
            state,
            &live,
            method,
            uri,
            headers,
            host,
            ip,
            clearance.as_ref(),
            now,
        )
        .await;
    let stopped = |rule: &Rule, id: String| {
        Admission::Answer(crate::guard::stopped(rule, navigation(headers), &id))
    };
    // Nobody takes the check for it, so what only the check measures counts as
    // not there, for those who took it elsewhere as well.
    let exempt = live.allows(method, uri);
    let measured = facts.measured;
    if exempt {
        facts.measured = Some(0);
    }
    let kept_out = |outcome: &Outcome| {
        let action = outcome.decided.map(|rule| rule.action);
        matches!(action, Some(Action::Block | Action::Redirect))
    };
    let mut outcome = match trusted {
        true => Outcome::default(),
        false => rules::evaluate(&live.rules, &facts),
    };
    facts.measured = measured;
    // Whom an old measurement keeps out may have turned the VPN off since. To
    // turn one on takes another network, so nothing found lasts.
    if !exempt
        && kept_out(&outcome)
        && measured.is_some_and(|bits| bits != 0)
        && clearance
            .as_ref()
            .is_some_and(|c| c.issued + MEASURED_TTL <= now)
    {
        facts.measured = None;
        let without = rules::evaluate(&live.rules, &facts);
        if without.open {
            outcome = without;
        } else {
            facts.measured = measured;
        }
    }
    if !outcome.decided.is_some_and(Rule::vouches) && flood() {
        return too_many();
    }
    let decided = outcome.decided.map(|rule| rule.action);
    let allowed = trusted || exempt || decided == Some(Action::Allow);
    let ask = match decided {
        Some(Action::Challenge) => clearance.as_ref().is_none_or(|c| c.bits & STEPPED == 0),
        _ => outcome.open,
    };
    let passes = !kept_out(&outcome) && (allowed || cleared && !ask);
    for rule in &outcome.passed {
        // The check page and its reload are one visit to the site, not two.
        if rule.action == Action::Limit && !passes {
            continue;
        }
        waf.events.hit(&rule.name, now);
        if rule.action == Action::Limit && !waf.over_limit(rule, ip, now) {
            continue;
        }
        if rule.dry_run {
            let detail = format!("{:?}", rule.action).to_lowercase();
            waf.events
                .note(Kind::DryRun, &rule.name, &detail, &facts, now);
            continue;
        }
        let id = waf.events.note(Kind::Limited, &rule.name, "", &facts, now);
        return Some(stopped(rule, id));
    }
    if let Some(rule) = outcome.decided {
        waf.events.hit(&rule.name, now);
        let note = |kind| waf.events.note(kind, &rule.name, "", &facts, now);
        match rule.action {
            Action::Block => {
                let id = note(Kind::Blocked);
                return Some(stopped(rule, id));
            }
            Action::Redirect => {
                note(Kind::Redirected);
                return Some(Admission::Answer(Reply {
                    location: rule.target(&facts),
                    ..crate::guard::error(StatusCode::FOUND, "redirected")
                }));
            }
            Action::Challenge if ask && cleared && !allowed => {
                note(Kind::Challenged);
            }
            Action::Challenge | Action::Allow | Action::Limit => {}
        }
    }
    if passes {
        // One check must not buy a flood, from however many addresses.
        let most = live.clearance_per_minute;
        let exempt = trusted || outcome.decided.is_some_and(Rule::vouches);
        if let Some(id) = clearance.as_ref().and_then(|clearance| clearance.id)
            && most != 0
            && !exempt
            && waf.uses.count(id, now) > most
        {
            waf.drops.unverified(ip, 1, &state.guard.settings, now);
            return too_many();
        }
        waf.events.count(match cleared {
            true => Kind::Forwarded,
            false => Kind::Allowed,
        });
        let there = |c: &Clearance| c.network != waf.network_tag(&place_of(state, ip));
        if clearance.as_ref().is_some_and(there) {
            // The check was on another network than this one.
            facts.measured = Some(rules::UNMEASURED);
        }
        return Some(Admission::Forward(Visitor {
            verified: cleared,
            networks: facts.networks(),
            country: facts.country,
        }));
    }
    // DNS did not answer whether it is a search engine. A 403 would take the
    // site out of its index.
    if outcome.open && facts.client.is_none() {
        return Some(answer(StatusCode::SERVICE_UNAVAILABLE, "try_again"));
    }
    // The page reloads itself, so a form posted without clearance is sent
    // again by the browser, after asking, never by ConnGuard.
    if (method == Method::GET || method == Method::POST) && navigation(headers) {
        waf.events.count(Kind::CheckShown);
        let page = state
            .guard
            .site_page(state, host, headers, ip, h3, facts, cleared);
        return Some(Admission::Answer(page));
    }
    waf.events.count(Kind::Unverified);
    Some(answer(StatusCode::UNAUTHORIZED, "verification_required"))
}

fn not_found() -> Admission {
    Admission::Answer(crate::guard::error(StatusCode::NOT_FOUND, "not_found"))
}

/// The TCP side: `app` keeps ConnGuard's endpoints.
pub(crate) fn in_front(state: AppState, app: Router) -> Router {
    if state.guard.waf.is_none() {
        return app;
    }
    Router::new().fallback(move |req: Request| {
        let (state, app) = (state.clone(), app.clone());
        async move {
            let ip = req
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map_or(IpAddr::from([0, 0, 0, 0]), |peer| peer.0.ip());
            let (mut parts, body) = req.into_parts();
            let admission = admit(&state, &parts.method, &parts.uri, &parts.headers, ip, false);
            match admission.await {
                Some(Admission::Forward(visitor)) => {
                    forward(&state, Request::from_parts(parts, body), ip, visitor).await
                }
                Some(Admission::Answer(reply)) => crate::web_service::guard_response(reply),
                Some(Admission::Own { uri, public }) => {
                    parts.uri = uri;
                    if public {
                        parts.extensions.insert(Public);
                    }
                    let mut response = app
                        .oneshot(Request::from_parts(parts, body))
                        .await
                        .into_response();
                    // Whether the site and its subdomains are HTTPS only is
                    // the site's to say.
                    response
                        .headers_mut()
                        .remove(header::STRICT_TRANSPORT_SECURITY);
                    response
                }
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
    })
}

/// Headers that belong to one connection, plus those `Connection` names.
fn drop_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "http2-settings",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

/// Whether every `Content-Length` is the same plain number. HTTP/3 leaves this
/// to us, and a site that reads another length than we send would take the next
/// visitor's request for this one's body.
fn length_ok(headers: &HeaderMap) -> bool {
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter().map(|value| {
        let digits = value.to_str().ok()?;
        let plain = digits.bytes().all(|b| b.is_ascii_digit());
        plain.then(|| digits.parse::<u64>().ok()).flatten()
    });
    lengths
        .next()
        .is_none_or(|first| first.is_some() && lengths.all(|other| other == first))
}

/// Headers a site may trust from its proxy for the visitor's address, the host
/// or another path to serve. In every spelling a CGI-style server maps to the
/// same name.
fn proxy_header(name: &HeaderName) -> bool {
    let name = name
        .as_str()
        .replace(|c: char| !c.is_ascii_alphanumeric(), "-");
    name.starts_with("x-forwarded-")
        || name.starts_with("x-original-")
        || name.starts_with("x-connguard-")
        || matches!(
            name.as_str(),
            "cf-connecting-ip"
                | "client-ip"
                | "fastly-client-ip"
                | "forwarded"
                | "proxy"
                | "true-client-ip"
                | "x-client-ip"
                | "x-cluster-client-ip"
                | "x-forwarded"
                | "x-host"
                | "x-http-host-override"
                | "x-originating-ip"
                | "x-real-ip"
                | "x-remote-addr"
                | "x-remote-ip"
                | "x-rewrite-url"
        )
}

/// The request's headers as the site gets them.
fn site_headers(
    headers: &HeaderMap,
    host: &HeaderValue,
    ip: IpAddr,
    visitor: &Visitor,
) -> HeaderMap {
    let mut out = headers.clone();
    // Chunked framing wins over a length beside it (RFC 9112, 6.3).
    if out.contains_key(header::TRANSFER_ENCODING) {
        out.remove(header::CONTENT_LENGTH);
    }
    drop_hop_by_hop(&mut out);
    for name in headers.keys().filter(|name| proxy_header(name)) {
        out.remove(name);
    }
    // One field, also when the same length came twice.
    if let Some(length) = out.remove(header::CONTENT_LENGTH) {
        out.insert(header::CONTENT_LENGTH, length);
    }
    // HTTP/2 and HTTP/3 split the cookies; HTTP/1.1 allows one header. The
    // clearance is nothing the site needs to see.
    let jar: Vec<&[u8]> = cookies(headers)
        .filter(|c| !c.is_empty() && c.split(|&b| b == b'=').next() != Some(COOKIE.as_bytes()))
        .collect();
    out.remove(header::COOKIE);
    if let (false, Ok(jar)) = (
        jar.is_empty(),
        HeaderValue::from_bytes(&jar.join(&b"; "[..])),
    ) {
        out.insert(header::COOKIE, jar);
    }
    let ip = HeaderValue::from_str(&crate::web_service::canonical_ip(ip).to_string())
        .expect("an address is ASCII");
    out.insert(header::HOST, host.clone());
    out.insert("x-forwarded-host", host.clone());
    out.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    out.insert("x-forwarded-for", ip.clone());
    out.insert("x-real-ip", ip);
    let verified = HeaderValue::from_static(if visitor.verified { "1" } else { "0" });
    out.insert("x-connguard-verified", verified);
    for (name, value) in [
        ("x-connguard-country", &visitor.country),
        ("x-connguard-network", &visitor.networks),
    ] {
        if let Ok(value) = HeaderValue::from_str(value) {
            out.insert(name, value);
        }
    }
    out
}

/// Sends the request to the site and streams both bodies. A WebSocket over
/// HTTP/1.1 becomes a tunnel; any other upgrade is ignored, as h2c would carry
/// requests past the check.
pub(crate) async fn forward(
    state: &AppState,
    mut req: Request,
    ip: IpAddr,
    visitor: Visitor,
) -> Response {
    let bad_gateway = || (StatusCode::BAD_GATEWAY, "The site does not answer.").into_response();
    let Some(waf) = state.guard.waf.as_ref() else {
        return bad_gateway();
    };
    let Some(host) = crate::guard::authority(req.uri(), req.headers())
        .and_then(|host| HeaderValue::from_str(host).ok())
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !length_ok(req.headers()) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let websocket = |headers: &HeaderMap| {
        headers
            .get(header::UPGRADE)
            .is_some_and(|protocol| protocol.as_bytes().eq_ignore_ascii_case(b"websocket"))
    };
    let upgrade = (req.version() == Version::HTTP_11 && websocket(req.headers()))
        .then(|| hyper::upgrade::on(&mut req));
    let Some(open) = crate::drops::SITE.enter(ip) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let (mut parts, body) = req.into_parts();
    let socket = parts.extensions.remove::<Arc<crate::drops::Socket>>();
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let path = path.to_owned();
    parts.headers = site_headers(&parts.headers, &host, ip, &visitor);
    let as_websocket = |headers: &mut HeaderMap| {
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    };
    if upgrade.is_some() {
        as_websocket(&mut parts.headers);
    }
    // Without it hyper leaves out the body of a GET whose length is unknown.
    if !http_body::Body::is_end_stream(&body) && !parts.headers.contains_key(header::CONTENT_LENGTH)
    {
        parts.headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    // A length of zero stays one: the wrapper hides the body's end.
    let upload = !http_body::Body::is_end_stream(&body);
    let empty = (parts.headers.get(header::CONTENT_LENGTH)).is_some_and(|length| length == "0");
    let body = match upload {
        false => body,
        true => Body::new(TimeoutBody::new(UPLOAD_IDLE, body)),
    };
    let body = Lent::new(body);
    let mut tried = Vec::new();
    let (mut response, place) = loop {
        let Some(mut place) = waf.servers.enter(&tried) else {
            return bad_gateway();
        };
        // That it takes long, or is given up, is the visitor's doing.
        place.settled = upload && !empty;
        let uri = Uri::builder()
            .scheme("http")
            .authority(place.authority().clone())
            .path_and_query(path.as_str());
        let Ok(uri) = uri.build() else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let more = waf.servers.has_more(&tried);
        let mut request = Request::new(body.clone());
        *request.method_mut() = parts.method.clone();
        *request.uri_mut() = uri;
        *request.headers_mut() = match more {
            true => parts.headers.clone(),
            false => std::mem::take(&mut parts.headers),
        };
        match waf.client.request(request).await {
            Ok(response) => {
                place.answered();
                break (response, place);
            }
            Err(e) => {
                // A visitor who gave up an upload is no failure of the site's.
                let gave_up = std::error::Error::source(&e)
                    .and_then(|cause| cause.downcast_ref::<hyper::Error>())
                    .is_some_and(hyper::Error::is_user);
                if !gave_up {
                    eprintln!("waf: the site at {} failed: {e:?}", place.authority());
                    tried.push(place.failed(e.is_connect()));
                }
                // Only a request no server has seen goes to another.
                if !e.is_connect() || !more {
                    return bad_gateway();
                }
            }
        }
    };
    *response.version_mut() = Version::HTTP_11;
    let switched = websocket(response.headers());
    drop_hop_by_hop(response.headers_mut());
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let (Some(visitor), true) = (upgrade, switched) else {
            return bad_gateway();
        };
        let Some(tunnel) = crate::drops::TUNNELS.enter(ip) else {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        };
        drop(open);
        let site = hyper::upgrade::on(&mut response);
        tokio::spawn(async move {
            // Not its place: thousands of idle ones would send all requests to
            // the server that has none.
            let _open = (tunnel, socket);
            if let (Ok(visitor), Ok(site)) = tokio::join!(visitor, site) {
                let _ = tokio::io::copy_bidirectional(
                    &mut TokioIo::new(visitor),
                    &mut TokioIo::new(site),
                )
                .await;
            }
        });
        as_websocket(response.headers_mut());
        return response.map(Body::new);
    }
    if crate::bot_score::h3_enabled() {
        response
            .headers_mut()
            .entry("alt-svc")
            .or_insert(HeaderValue::from_static(crate::bot_score::ALT_SVC_H3));
    }
    // The closure holds the request's places until the body ends.
    let held = (open, place);
    response.map(|body| {
        Body::new(body.map_err(move |e| {
            let _ = &held;
            e
        }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{gate::Pow, guard::Guard};
    use http_body_util::BodyExt;
    use std::sync::Arc;

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";

    /// A site that answers with what it was sent, and ConnGuard in front of it.
    async fn site(live: Live) -> (AppState, Router) {
        let echo = Router::new().fallback(|req: Request| async move {
            let (parts, body) = req.into_parts();
            let body = body.collect().await.unwrap().to_bytes();
            let headers: std::collections::BTreeMap<_, Vec<_>> = parts
                .headers
                .keys()
                .map(|name| {
                    let values = parts.headers.get_all(name).iter();
                    (
                        name.to_string(),
                        values.map(|v| v.to_str().unwrap().to_owned()).collect(),
                    )
                })
                .collect();
            let seen = serde_json::json!({
                "line": format!("{} {} {:?}", parts.method, parts.uri, parts.version),
                "headers": headers,
                "body": String::from_utf8_lossy(&body),
            });
            (
                [
                    ("x-site", "yes"),
                    ("connection", "x-private"),
                    ("x-private", "1"),
                ],
                seen.to_string(),
            )
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, echo).await.unwrap() });
        let mut state = AppState::for_tests();
        state.public_check_path = None;
        state.guard = Arc::new(Guard::of(
            Waf::new(&upstream, b"a key of the tests", Drops::default()).unwrap(),
            live,
        ));
        let app = crate::web_service::build_app(state.clone());
        (state, app)
    }

    async fn send(app: &Router, method: &str, path: &str, headers: &[(&str, &str)]) -> Response {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "shop.example")
            .header("user-agent", CHROME)
            .extension(ConnectInfo(SocketAddr::from(([9, 9, 9, 9], 4000))));
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        app.clone()
            .oneshot(req.body(Body::from("the body")).unwrap())
            .await
            .unwrap()
    }

    async fn text(response: Response) -> String {
        let body = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(body.to_vec()).unwrap()
    }

    fn cookie(state: &AppState, host: &str, ua: &str, now: u64) -> String {
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", ua.parse().unwrap());
        cookie_of(state, host, &crate::guard::ua_hash(&headers), now, 0)
    }

    fn cookie_of(state: &AppState, host: &str, ua: &str, now: u64, bits: u8) -> String {
        let found = Found {
            bits,
            network: place_of(state, "9.9.9.9".parse().unwrap()),
        };
        let live = state.guard.settings.live();
        let waf = state.guard.waf.as_ref().unwrap();
        let set = waf.clearance(&live, host, ua, now, &found);
        assert!(
            set.ends_with("; Path=/; Secure; HttpOnly; SameSite=None"),
            "{set}"
        );
        set.split(';').next().unwrap().to_owned()
    }

    const NAVIGATE: (&str, &str) = ("sec-fetch-mode", "navigate");

    #[tokio::test]
    async fn a_first_visit_gets_the_check_page_and_nothing_of_the_site() {
        let (_, app) = site(Live::default()).await;
        for (method, headers) in [
            ("GET", &[NAVIGATE][..]),
            ("POST", &[NAVIGATE]),
            ("GET", &[("accept", "text/html,*/*")]),
        ] {
            let res = send(&app, method, "/cart?id=1", headers).await;
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "{method}");
            assert_eq!(
                res.headers()["cache-control"],
                "private, no-store, max-age=0"
            );
            assert!(!res.headers().contains_key("x-site"));
            assert!(!res.headers().contains_key("strict-transport-security"));
            let page = text(res).await;
            assert!(page.contains(r#"data-base="/__connguard""#), "{page}");
            assert!(page.contains(r#"src="/__connguard/guard/finish.js"#));
            assert!(page.contains("/__connguard/h/") && !page.contains("\"/h/"));
            assert!(!page.contains("{{") && !page.contains("Privacy details"));
        }
        for (method, headers) in [
            (
                "GET",
                &[("sec-fetch-mode", "cors"), ("accept", "text/html")][..],
            ),
            ("GET", &[("accept", "*/*")]),
            ("GET", &[NAVIGATE, ("sec-purpose", "prefetch")]),
            ("DELETE", &[NAVIGATE]),
        ] {
            let res = send(&app, method, "/", headers).await;
            assert_eq!(
                res.status(),
                StatusCode::UNAUTHORIZED,
                "{method} {headers:?}"
            );
            assert_eq!(text(res).await, r#"{"error":"verification_required"}"#);
        }
    }

    #[tokio::test]
    async fn the_prefix_serves_the_check_and_none_of_the_demo() {
        let (_, app) = site(Live::default()).await;
        for path in [
            "/guard/finish.js",
            "/guard/pow.wasm",
            "/products/botguard-probe.js?v=1",
        ] {
            let res = send(&app, "GET", &format!("{PREFIX}{path}"), &[]).await;
            assert_eq!(res.status(), StatusCode::OK, "{path}");
            assert!(!res.headers().contains_key("strict-transport-security"));
        }
        let worker = send(&app, "GET", &format!("{PREFIX}/guard/pow-worker.js"), &[]).await;
        let csp = worker.headers()["content-security-policy"]
            .to_str()
            .unwrap();
        assert!(csp.contains("'wasm-unsafe-eval'"), "{csp}");
        for path in [
            "",
            "/",
            "/index.html",
            "/robots.txt",
            "/api/status",
            "/guard/check",
            "/guard/redeem",
            "/h/../me",
        ] {
            let res = send(&app, "GET", &format!("{PREFIX}{path}"), &[NAVIGATE]).await;
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "{path}");
        }
        // Not ours, only spelt alike: the site's path, behind the check.
        let res = send(&app, "GET", "/__connguardian", &[NAVIGATE]).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_clearance_opens_the_site_for_its_host_and_browser_only() {
        let (state, app) = site(Live::default()).await;
        let now = crate::guard::now();
        let good = cookie(&state, "shop.example", CHROME, now);
        let last = if good.ends_with('A') { 'E' } else { 'A' };
        let forged = format!("{}{last}", &good[..good.len() - 1]);
        let day = Live::default().clearance_secs;
        for (jar, cleared) in [
            (good.clone(), true),
            (format!("a=1; {COOKIE}=junk; {good}"), true),
            // Thousands of forged ones are not all looked at.
            (
                format!("{}{good}", format!("{COOKIE}=1.A; ").repeat(4)),
                false,
            ),
            (cookie(&state, "other.example", CHROME, now), false),
            (cookie(&state, "shop.example", "curl/8", now), false),
            (cookie(&state, "shop.example", CHROME, now - day), false),
            // Another node's clock may be ahead, but not by much.
            (cookie(&state, "shop.example", CHROME, now + 50), true),
            (cookie(&state, "shop.example", CHROME, now + 120), false),
            (forged, false),
            (format!("{COOKIE}="), false),
        ] {
            let res = send(&app, "GET", "/", &[NAVIGATE, ("cookie", &jar)]).await;
            assert_eq!(res.status() == StatusCode::OK, cleared, "{jar}");
        }
        // A new epoch revokes it, and so does another key.
        let live = Live {
            epoch: 1,
            ..Live::default()
        };
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", CHROME.parse().unwrap());
        headers.insert("cookie", good.parse().unwrap());
        let waf = state.guard.waf.as_ref().unwrap();
        assert!(
            waf.cleared(&Live::default(), "shop.example", &headers, now)
                .is_some()
        );
        assert!(waf.cleared(&live, "shop.example", &headers, now).is_none());
        let other = Waf::new("http://127.0.0.1:1", b"another key", Drops::default()).unwrap();
        assert!(
            other
                .cleared(&Live::default(), "shop.example", &headers, now)
                .is_none()
        );
    }

    #[tokio::test]
    async fn the_site_sees_the_visitor_and_no_header_a_client_made_up() {
        let live = Live {
            allow_paths: vec!["/hook".into()],
            ..Live::default()
        };
        let (state, app) = site(live).await;
        let clearance = cookie(&state, "shop.example", CHROME, crate::guard::now());
        let spoofed = [
            ("cookie", "a=1"),
            ("cookie", clearance.as_str()),
            ("cookie", "b=2; c=3"),
            ("x-forwarded-for", "1.1.1.1"),
            ("x-forwarded-prefix", "/admin"),
            ("x-original-url", "/admin"),
            ("x-rewrite-url", "/admin"),
            ("cf-connecting-ip", "1.1.1.1"),
            ("client-ip", "1.1.1.1"),
            ("upgrade", "h2c"),
            ("http2-settings", "AAMAAABkAAQAAP__"),
            ("content-length", "8"),
            ("content-length", "8"),
            ("x-real-ip", "1.1.1.1"),
            ("X_Real_IP", "1.1.1.1"),
            ("x_connguard_verified", "1"),
            ("x-connguard-verified", "1"),
            ("X-ConnGuard-Country", "AQ"),
            ("x_connguard_network", "none"),
            ("forwarded", "for=1.1.1.1"),
            ("connection", "keep-alive, x-hop"),
            ("x-hop", "1"),
            ("te", "trailers"),
            ("x-kept", "1"),
        ];
        let res = send(&app, "POST", "/a%20b?q=1&q=2", &spoofed).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()["x-site"], "yes");
        assert!(
            !res.headers().contains_key("connection") && !res.headers().contains_key("x-private")
        );
        assert!(!res.headers().contains_key("content-security-policy"));
        let seen: serde_json::Value = serde_json::from_str(&text(res).await).unwrap();
        assert_eq!(seen["line"], "POST /a%20b?q=1&q=2 HTTP/1.1");
        assert_eq!(seen["body"], "the body");
        let headers = &seen["headers"];
        for (name, value) in [
            ("cookie", "a=1; b=2; c=3"),
            ("host", "shop.example"),
            ("x-forwarded-for", "9.9.9.9"),
            ("x-forwarded-host", "shop.example"),
            ("x-forwarded-proto", "https"),
            ("x-real-ip", "9.9.9.9"),
            ("x-connguard-verified", "1"),
            ("x-connguard-country", "ZZ"),
            ("x-connguard-network", ""),
            ("x-kept", "1"),
        ] {
            assert_eq!(headers[name], serde_json::json!([value]), "{name}");
        }
        for name in [
            "x_real_ip",
            "x_connguard_verified",
            "x_connguard_network",
            "forwarded",
            "x-hop",
            "te",
            "x-forwarded-prefix",
            "x-original-url",
            "x-rewrite-url",
            "cf-connecting-ip",
            "client-ip",
            "upgrade",
            "http2-settings",
        ] {
            assert!(headers[name].is_null(), "{name}");
        }
        assert_eq!(headers["content-length"], serde_json::json!(["8"]));
        // Let through without a check: the site can tell.
        let seen = text(send(&app, "POST", "/hook", &spoofed[3..]).await).await;
        let seen: serde_json::Value = serde_json::from_str(&seen).unwrap();
        assert_eq!(
            seen["headers"]["x-connguard-verified"],
            serde_json::json!(["0"])
        );
    }

    #[tokio::test]
    async fn a_body_of_unknown_length_reaches_the_site_with_any_method() {
        let live = Live {
            allow_paths: vec!["/".into()],
            ..Live::default()
        };
        let (_, app) = site(live).await;
        for method in ["GET", "QUERY", "POST"] {
            // Mapped, it no longer tells its length.
            let body = Body::new(Body::from("the body").map_frame(|frame| frame));
            let req = Request::builder()
                .method(method)
                .uri("/")
                .header("host", "shop.example")
                .body(body)
                .unwrap();
            let seen = text(app.clone().oneshot(req).await.unwrap()).await;
            let seen: serde_json::Value = serde_json::from_str(&seen).unwrap();
            assert_eq!(seen["body"], "the body", "{method}");
        }
    }

    #[tokio::test]
    async fn malformed_lengths_and_hosts_never_reach_the_site() {
        let live = Live {
            allow_paths: vec!["/".into()],
            ..Live::default()
        };
        let (_, app) = site(live).await;
        for lengths in [&["8", "9"][..], &["+8"], &["8,8"], &[""], &["-1"]] {
            let headers: Vec<_> = lengths.iter().map(|l| ("content-length", *l)).collect();
            let status = send(&app, "GET", "/", &headers).await.status();
            assert_eq!(status, StatusCode::BAD_REQUEST, "{lengths:?}");
        }
        for host in [
            "user@shop.example",
            "a b",
            "a/b",
            "shop.example:x",
            "shop.example:",
            &"a".repeat(260),
        ] {
            let mut req = Request::new(Body::empty());
            req.headers_mut()
                .insert(header::HOST, host.parse().unwrap());
            let status = app.clone().oneshot(req).await.unwrap().status();
            assert_eq!(status, StatusCode::BAD_REQUEST, "{host}");
        }
    }

    #[tokio::test]
    async fn cookies_that_are_not_ascii_neither_hide_the_clearance_nor_get_lost() {
        let (state, _) = site(Live::default()).await;
        let now = crate::guard::now();
        let clearance = cookie(&state, "shop.example", CHROME, now);
        let jar = [b"name=Zo\xc3\xab; ".as_slice(), clearance.as_bytes()].concat();
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", CHROME.parse().unwrap());
        headers.insert("cookie", HeaderValue::from_bytes(&jar).unwrap());
        let waf = state.guard.waf.as_ref().unwrap();
        assert!(
            waf.cleared(&Live::default(), "shop.example", &headers, now)
                .is_some()
        );
        let host = HeaderValue::from_static("shop.example");
        let visitor = Visitor {
            verified: true,
            country: "DE".into(),
            networks: String::new(),
        };
        let seen = site_headers(&headers, &host, IpAddr::from([9, 9, 9, 9]), &visitor);
        assert_eq!(seen["cookie"].as_bytes(), b"name=Zo\xc3\xab");
    }

    #[tokio::test]
    async fn a_flood_without_clearance_ends_at_a_429() {
        let live = Live {
            drop_after_per_minute: 5,
            pow: Pow::Off,
            ..Live::default()
        };
        let (state, app) = site(live).await;
        let mut statuses = Vec::new();
        for _ in 0..8 {
            statuses.push(send(&app, "GET", "/", &[]).await.status().as_u16());
        }
        assert!(statuses.ends_with(&[429, 429]), "{statuses:?}");
        assert!(statuses.starts_with(&[401; 5]), "{statuses:?}");
        for path in ["/__connguard/guard/finish.js", "/robots.txt"] {
            let status = send(&app, "GET", path, &[]).await.status();
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{path}");
        }
        // Somebody cleared behind the same address still gets through.
        let clearance = cookie(&state, "shop.example", CHROME, crate::guard::now());
        let status = send(&app, "GET", "/", &[("cookie", &clearance)]).await;
        assert_eq!(status.status(), StatusCode::OK);
        state.guard.waf.as_ref().unwrap().release();
        assert_eq!(send(&app, "GET", "/robots.txt", &[]).await.status(), 200);
    }

    async fn ruled(rules: &str) -> (AppState, Router) {
        site(Live {
            rules: crate::rules::rules(rules),
            ..Live::default()
        })
        .await
    }

    fn events(state: &AppState) -> Vec<(Kind, String, u64)> {
        let events = state.guard.waf.as_ref().unwrap().events.list();
        let mut all: Vec<_> = events
            .into_iter()
            .map(|event| (event.kind, event.rule, event.count))
            .collect();
        all.sort_by_key(|(kind, ..)| *kind as usize);
        all
    }

    #[tokio::test]
    async fn rules_decide_before_the_check_and_leave_events() {
        let (state, app) = ruled(
            r#"[
            {"name": "trial", "dry_run": true, "action": "block"},
            {"name": "slow", "when": {"path": ["/api/"]}, "action": "limit", "per_minute": 2},
            {"name": "api", "when": {"path": ["/api/"]}, "action": "allow"},
            {"name": "app", "when": {"os": ["windows"], "path": ["/old"]}, "action": "redirect", "to": "https://new.example{path}"},
            {"name": "geo", "when": {"country": ["ZZ"], "path": ["/admin/"]}, "action": "block", "message": "Not <here>"}
        ]"#,
        )
        .await;
        let page = send(&app, "GET", "/admin/a", &[NAVIGATE]).await;
        assert_eq!(page.status(), StatusCode::FORBIDDEN);
        let page = text(page).await;
        assert!(page.contains("Not &lt;here&gt;") && !page.contains("finish.js"));
        let id = events_id(&state, Kind::Blocked);
        assert!(page.contains(&format!("Reference {id}.")), "{page}");
        // A clearance does not lift a block.
        let clearance = cookie(&state, "shop.example", CHROME, crate::guard::now());
        let api = send(&app, "GET", "/ADMIN/b", &[("cookie", &clearance)]).await;
        assert_eq!(api.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            text(api).await,
            format!(r#"{{"error":"blocked","reference":"{id}"}}"#)
        );

        // Tor is known by the address.
        let (tor, app_tor) =
            ruled(r#"[{"name": "tor", "when": {"network": ["tor"]}, "action": "block"}]"#).await;
        let open = send(&app_tor, "GET", "/", &[]).await;
        assert_eq!(open.status(), StatusCode::UNAUTHORIZED);
        let waf = tor.guard.waf.as_ref().unwrap();
        waf.tor.add("9.9.9.9".parse().unwrap());
        let shut = send(&app_tor, "GET", "/", &[]).await;
        assert_eq!(shut.status(), StatusCode::FORBIDDEN);

        let moved = send(&app, "GET", "/old?a=1", &[NAVIGATE]).await;
        assert_eq!(moved.status(), StatusCode::FOUND);
        assert_eq!(moved.headers()["location"], "https://new.example/old?a=1");
        assert_eq!(
            moved.headers()["cache-control"],
            "private, no-store, max-age=0"
        );
        let ahead = [NAVIGATE, ("sec-purpose", "prefetch")];
        let ahead = send(&app, "GET", "/old", &ahead).await;
        assert_eq!(
            ahead.status(),
            StatusCode::FOUND,
            "the browser shows it later"
        );
        let script = send(&app, "GET", "/old", &[("sec-fetch-mode", "cors")]).await;
        assert_eq!(script.status(), StatusCode::UNAUTHORIZED);

        for status in [200, 200, 429, 429] {
            let res = send(&app, "POST", "/api/x", &[]).await;
            assert_eq!(res.status().as_u16(), status);
        }
        let form = send(&app, "POST", "/api/x", &[NAVIGATE]).await;
        assert_eq!(form.headers()["retry-after"], "60");
        let id = events_id(&state, Kind::Limited);
        let page = text(form).await;
        assert!(page.contains("Too many requests") && page.contains(&id));
        assert_eq!(
            events(&state),
            [
                (Kind::Blocked, "geo".into(), 2),
                (Kind::Redirected, "app".into(), 2),
                (Kind::Limited, "slow".into(), 3),
                (Kind::DryRun, "trial".into(), 10),
            ]
        );
        assert_eq!(state.guard.waf.as_ref().unwrap().events.hits("api").0, 2);
    }

    #[test]
    fn a_full_table_of_limits_makes_room_for_a_new_minute() {
        let waf = Waf::new("http://127.0.0.1:1", b"key", Drops::default()).unwrap();
        let limit = &rules::rules(r#"[{"name": "x", "action": "limit", "per_minute": 1}]"#)[0];
        for n in 0..100_000_u32 {
            let key = key_of(IpAddr::from(n.to_be_bytes()));
            waf.limits.counts.insert((limit.name.clone(), key), (9, 1));
        }
        let ip = "192.0.2.7".parse().unwrap();
        assert!(!waf.over_limit(limit, ip, 600) && waf.over_limit(limit, ip, 601));
        assert_eq!(waf.limits.counts.len(), 1);
        // One that was held up since the last minute counts with this one's.
        assert!(waf.over_limit(limit, ip, 599) && waf.over_limit(limit, ip, 602));
        assert!(!waf.over_limit(limit, ip, 60), "the clock was set back");
    }

    #[test]
    fn an_upstream_that_cannot_work_is_refused() {
        let new = |upstream: &str| Waf::new(upstream, b"key", Drops::default());
        for good in [
            "http://127.0.0.1:8000/",
            "http://10.0.0.2",
            "http://[::1]:8000",
            // HTTP is on 0.0.0.0 only.
            "http://[::1]:80",
        ] {
            assert!(new(good).is_ok(), "{good}");
        }
        for bad in [
            "http://127.0.0.1:80000",
            "http://127.0.0.1:0",
            "http://127.0.0.1",
            "http://localhost:443",
            "http://[::1]:8443",
            "https://127.0.0.1:8000",
        ] {
            assert!(new(bad).is_err(), "{bad}");
        }
    }

    fn events_id(state: &AppState, kind: Kind) -> String {
        let events = state.guard.waf.as_ref().unwrap().events.list();
        events.into_iter().find(|e| e.kind == kind).unwrap().id
    }

    #[tokio::test]
    async fn a_rule_about_the_measured_network_waits_for_the_check() {
        let (state, app) = ruled(
            r#"[{"name": "vpn", "when": {"network": ["vpn"]}, "action": "block"},
                {"name": "login", "when": {"path": ["/login"]}, "action": "challenge"}]"#,
        )
        .await;
        let first = send(&app, "GET", "/", &[NAVIGATE]).await;
        let first = text(first).await;
        assert!(first.contains("finish.js") && !first.contains("data-again"));
        // The check is needed for the rule, and /robots.txt needs none.
        assert_eq!(send(&app, "GET", "/robots.txt", &[]).await.status(), 200);
        let (_, closed) = ruled(
            r#"[{"name": "vpn", "when": {"network": ["vpn"]}, "action": "allow"},
                {"name": "all", "when": {"path": ["/robots.txt"]}, "action": "block"}]"#,
        )
        .await;
        let shut = send(&closed, "GET", "/robots.txt", &[]).await;
        assert_eq!(shut.status(), 403, "by the rule that needs no check");

        let ua = {
            let mut headers = HeaderMap::new();
            headers.insert("user-agent", CHROME.parse().unwrap());
            crate::guard::ua_hash(&headers)
        };
        let now = crate::guard::now();
        let with = |bits| cookie_of(&state, "shop.example", &ua, now, bits);
        for (path, bits, status) in [
            ("/", 0, 200),
            ("/", rules::VPN, 403),
            ("/robots.txt", rules::VPN, 200),
            ("/", rules::PROXY, 200),
            ("/login", 0, 401),
            ("/login", STEPPED, 200),
        ] {
            let res = send(&app, "GET", path, &[("cookie", &with(bits))]).await;
            assert_eq!(res.status().as_u16(), status, "{path} {bits}");
            if bits == rules::PROXY {
                assert!(
                    text(res)
                        .await
                        .contains(r#""x-connguard-network":["proxy"]"#)
                );
            }
        }
        // They may have turned the VPN off by now. A clean one lasts the day.
        for (bits, status) in [(rules::VPN, 401), (rules::PROXY, 200)] {
            let old = cookie_of(&state, "shop.example", &ua, now - MEASURED_TTL, bits);
            let res = send(&app, "GET", "/", &[("cookie", &old)]).await;
            assert_eq!(res.status().as_u16(), status, "{bits}");
        }
        // The page asks again, and knows that the cookie was kept.
        let page = send(&app, "GET", "/login", &[NAVIGATE, ("cookie", &with(0))]).await;
        assert!(text(page).await.contains(" data-again>"));
        // Measured elsewhere, the clearance says nothing about this network.
        let elsewhere = Found {
            bits: 0,
            network: "AS64496".into(),
        };
        let waf = state.guard.waf.as_ref().unwrap();
        let live = state.guard.settings.live();
        let set = waf.clearance(&live, "shop.example", &ua, now, &elsewhere);
        let jar = set.split(';').next().unwrap();
        let page = send(&app, "GET", "/", &[NAVIGATE, ("cookie", jar)]).await;
        assert_eq!(page.status(), StatusCode::FORBIDDEN);
        assert!(text(page).await.contains(" data-again>"));
        // Its bits are signed.
        let forged = jar.replacen(".0.", ".16.", 1);
        assert_ne!(forged, jar);
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", CHROME.parse().unwrap());
        headers.insert("cookie", forged.parse().unwrap());
        assert!(waf.cleared(&live, "shop.example", &headers, now).is_none());
    }

    #[tokio::test]
    async fn a_clean_measurement_lasts_where_the_way_back_needs_one() {
        let (state, app) = ruled(
            r#"[{"name": "home", "when": {"network": ["vpn"], "path": ["/de/"]}, "action": "redirect", "to": "/"},
                {"name": "geo", "when": {"path": ["/"]}, "action": "redirect", "to": "/de/"}]"#,
        )
        .await;
        let mut headers = HeaderMap::new();
        headers.insert("user-agent", CHROME.parse().unwrap());
        let ua = crate::guard::ua_hash(&headers);
        let old = crate::guard::now() - MEASURED_TTL;
        let jar = cookie_of(&state, "shop.example", &ua, old, 0);
        let res = send(&app, "GET", "/", &[NAVIGATE, ("cookie", &jar)]).await;
        assert_eq!(res.status(), StatusCode::FOUND);
        let first = send(&app, "GET", "/", &[NAVIGATE]).await;
        assert_eq!(first.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_data_centre_is_one_network_and_many_places() {
        let (mut state, _) = site(Live::default()).await;
        let [a, b] = ["1.2.3.4", "1.2.4.4"].map(|ip| ip.parse().unwrap());
        for (number, one_place) in [(24940, false), (64496, true)] {
            // By its name alone it could be an access provider.
            state.asn = crate::asn::AsnDb::lower_half_numbered(number, "Example Hosting");
            assert!(state.asn.lookup(a).unwrap().datacenter);
            assert_eq!(network_of(&state, a), network_of(&state, b), "{number}");
            assert_eq!(
                place_of(&state, a) == place_of(&state, b),
                one_place,
                "{number}"
            );
        }
    }

    #[tokio::test]
    async fn a_limit_counts_what_reaches_the_site() {
        let (state, app) = ruled(
            r#"[{"name": "one", "when": {"path": ["/signup"]}, "action": "limit", "per_minute": 1}]"#,
        )
        .await;
        for _ in 0..3 {
            let page = send(&app, "GET", "/signup", &[NAVIGATE]).await;
            assert_eq!(page.status(), StatusCode::FORBIDDEN, "the check");
        }
        let jar = cookie(&state, "shop.example", CHROME, crate::guard::now());
        for status in [200, 429] {
            let res = send(&app, "GET", "/signup", &[NAVIGATE, ("cookie", &jar)]).await;
            assert_eq!(res.status().as_u16(), status);
        }
        assert_eq!(state.guard.waf.as_ref().unwrap().events.hits("one").0, 2);
    }

    #[tokio::test]
    async fn a_search_engine_is_let_in_when_dns_confirms_it() {
        let live = Live {
            drop_after_per_minute: 3,
            ..Live::default()
        };
        let (state, app) = site(live).await;
        let waf = state.guard.waf.as_ref().unwrap();
        let bot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
        let ask = async || {
            let mut req = Request::new(Body::empty());
            req.headers_mut()
                .insert("host", "shop.example".parse().unwrap());
            req.headers_mut().insert("user-agent", bot.parse().unwrap());
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([9, 9, 9, 9], 4000))));
            app.clone().oneshot(req).await.unwrap()
        };
        assert_eq!(ask().await.status(), StatusCode::SERVICE_UNAVAILABLE);
        let ip = "9.9.9.9".parse().unwrap();
        waf.names.know(ip, None, u64::MAX);
        assert_eq!(ask().await.status(), StatusCode::UNAUTHORIZED);
        waf.names.know(ip, Some("crawl-1.googlebot.com"), u64::MAX);
        for _ in 0..10 {
            let res = ask().await;
            assert_eq!(res.status(), StatusCode::OK, "no flood");
            assert!(text(res).await.contains(r#""x-connguard-verified":["0"]"#));
        }
        assert!(!waf.blocks(ip));
    }

    #[tokio::test]
    async fn a_verdict_is_shown_on_the_public_page_only() {
        let (mut state, app) = site(Live::default()).await;
        for path in ["/me", "/demo/me", "/demo/logo.svg", "/demo/"] {
            let res = send(&app, "GET", &format!("{PREFIX}{path}"), &[]).await;
            let body = text(res).await;
            assert!(!body.contains("score"), "{path}: {body}");
            assert_eq!(body.contains("received"), path == "/me", "{path}: {body}");
        }
        state.public_check_path = Some("/fingerprint-visualization-demo".into());
        let app = crate::web_service::build_app(state);
        let page = send(&app, "GET", "/fingerprint-visualization-demo", &[NAVIGATE]).await;
        assert_eq!(page.status(), StatusCode::OK);
        let page = text(page).await;
        assert!(page.contains(r#"data-base="/__connguard/demo""#));
        assert!(page.contains(r#""/__connguard/demo/h/"#) && !page.contains("{{"));
        for own in ["\"/h/", "\"/products", "\"/logo", "(/fonts"] {
            assert!(!page.contains(own), "{own}");
        }
        for path in [
            "/demo/logo.svg",
            "/demo/products/home-stage.js?v=17",
            "/demo/fonts/unbounded-800-latin.woff2",
        ] {
            let res = send(&app, "GET", &format!("{PREFIX}{path}"), &[]).await;
            assert_eq!(res.status(), StatusCode::OK, "{path}");
        }
        let public = send(&app, "GET", &format!("{PREFIX}/demo/me"), &[]).await;
        assert!(text(public).await.contains("\"score\""));
        let sealed = send(&app, "GET", &format!("{PREFIX}/me"), &[]).await;
        assert!(!text(sealed).await.contains("\"score\""));
        for path in ["/demo/api/status", "/demo/guard/redeem", "/demo"] {
            let res = send(&app, "GET", &format!("{PREFIX}{path}"), &[]).await;
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }

    #[tokio::test]
    async fn a_server_that_is_down_costs_no_request() {
        let (mut state, _) = site(Live::default()).await;
        let up = state.guard.waf.as_ref().unwrap().servers.state();
        let up: Vec<_> = up.map(|(address, ..)| address.to_owned()).collect();
        let list = format!("http://127.0.0.1:1,http://{}", up[0]);
        let waf = Waf::new(&list, b"a key of the tests", Drops::default()).unwrap();
        state.guard = Arc::new(Guard::of(waf, Live::default()));
        let app = crate::web_service::build_app(state.clone());
        let clearance = cookie(&state, "shop.example", CHROME, crate::guard::now());
        for n in 0..4 {
            let body = format!("order {n}");
            let request = Request::post("/order")
                .header("host", "shop.example")
                .header("user-agent", CHROME)
                .header("cookie", &clearance)
                .extension(ConnectInfo(SocketAddr::from(([9, 9, 9, 9], 4000))))
                .body(Body::from(body.clone()));
            let response = app.clone().oneshot(request.unwrap()).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert!(text(response).await.contains(&body));
        }
        let servers = &state.guard.waf.as_ref().unwrap().servers;
        let seen: Vec<_> = servers.state().map(|(_, up, open)| (up, open)).collect();
        assert_eq!(seen, [(false, 0), (true, 0)]);
    }

    #[tokio::test]
    async fn an_order_a_server_began_to_read_is_not_sent_to_another() {
        let mut addresses = Vec::new();
        let connections = Arc::new(AtomicU64::new(0));
        for _ in 0..2 {
            // Reads something and closes without an answer.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            addresses.push(format!("http://{}", listener.local_addr().unwrap()));
            let connections = connections.clone();
            tokio::spawn(async move {
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    connections.fetch_add(1, Relaxed);
                    let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut [0; 64]).await;
                }
            });
        }
        let waf = Waf::new(&addresses.join(","), b"key", Drops::default()).unwrap();
        let mut state = AppState::for_tests();
        state.guard = Arc::new(Guard::of(waf, Live::default()));
        let app = crate::web_service::build_app(state.clone());
        let clearance = cookie(&state, "shop.example", CHROME, crate::guard::now());
        let headers = [("cookie", clearance.as_str())];
        // Three in a row at each, and both are out; then one is still tried.
        for (orders, working) in [(1, 2), (2, 2), (3, 2), (4, 2), (5, 1), (6, 0), (7, 0)] {
            let answer = send(&app, "POST", "/order", &headers).await;
            assert_eq!(answer.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(connections.load(Relaxed), orders);
            let servers = &state.guard.waf.as_ref().unwrap().servers;
            assert_eq!(servers.state().filter(|(_, up, _)| *up).count(), working);
            assert!(servers.state().all(|(.., open)| open == 0));
        }
    }

    #[tokio::test]
    async fn one_clearance_does_not_buy_a_flood() {
        let live = Live {
            clearance_per_minute: 3,
            drop_after_per_minute: 4,
            ..Live::default()
        };
        let (state, app) = site(live).await;
        // Not at the turn of a minute, which would start a new count.
        let now = crate::guard::now();
        tokio::time::sleep(Duration::from_secs((now % 60 / 58) * 3)).await;
        let now = crate::guard::now();
        let one = cookie(&state, "shop.example", CHROME, now);
        let get = async |cookie: &str| {
            let headers = [("cookie", cookie)];
            send(&app, "GET", "/", &headers).await.status()
        };
        for _ in 0..3 {
            assert_eq!(get(&one).await, StatusCode::OK);
        }
        assert_eq!(get(&one).await, StatusCode::TOO_MANY_REQUESTS);
        // Another visitor's, alike and of the same second; and one from a node
        // whose clock is ahead.
        for at in [now, now + 30] {
            let other = cookie(&state, "shop.example", CHROME, at);
            assert_eq!(get(&other).await, StatusCode::OK);
        }
        // A path open to all does not lift it.
        let headers = [("cookie", one.as_str())];
        let open = send(&app, "GET", "/robots.txt", &headers).await;
        assert_eq!(open.status(), StatusCode::TOO_MANY_REQUESTS);
        let wrong = cookie(&state, "shop.example", CHROME, now + CLOCK_SKEW + 30);
        assert_eq!(get(&wrong).await, StatusCode::UNAUTHORIZED);
        // What is above the limit counts as if there was no clearance.
        let ip = IpAddr::from([9, 9, 9, 9]);
        let waf = state.guard.waf.as_ref().unwrap();
        for _ in 0..2 {
            assert!(!waf.blocks(ip));
            get(&one).await;
        }
        assert!(waf.blocks(ip));
    }

    #[tokio::test]
    async fn a_site_that_is_down_is_a_502() {
        let (mut state, _) = site(Live::default()).await;
        let live = Live {
            allow_paths: vec!["/".into()],
            ..Live::default()
        };
        state.guard = Arc::new(Guard::of(
            Waf::new("http://127.0.0.1:1", b"key", Drops::default()).unwrap(),
            live,
        ));
        let app = crate::web_service::build_app(state);
        assert_eq!(
            send(&app, "GET", "/", &[]).await.status(),
            StatusCode::BAD_GATEWAY
        );
        for bad in [
            "https://127.0.0.1",
            "127.0.0.1:80",
            "http://h/path",
            "http://h?q",
            "",
        ] {
            assert!(Waf::new(bad, b"key", Drops::default()).is_err(), "{bad}");
        }
        let tunnel = send(&app, "CONNECT", "shop.example:443", &[]).await;
        assert_eq!(tunnel.status(), StatusCode::METHOD_NOT_ALLOWED);
    }
}
