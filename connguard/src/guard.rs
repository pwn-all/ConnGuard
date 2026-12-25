//! Optional first-visit authorization bridge. Diagnostic scores are NOT credentials.
//!
//! A relying site's server signs a short-lived request. The browser visits this
//! listener directly (preserving TCP/TLS/QUIC evidence), runs the existing probes,
//! and receives an opaque code only after both server-side scorers allow it, or
//! after a second step when they ask for more: an Argon2id proof of work, or
//! Cloudflare Turnstile where its keys are set (`turnstile`). The site's backend
//! redeems the code exactly once before issuing its own cookie. In front of a
//! site (`waf`) the same check ends in ConnGuard's own cookie instead.
//! State is intentionally bounded, process-local and fail-closed: use one verifier
//! process with affinity; a restart or another replica cannot redeem its codes.
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use http::{HeaderMap, Method, StatusCode, Uri, header};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use crate::{
    bot_score::{Axis, ClientSignals, DetectionSignal, MeVerdict, WEBRTC_OWN_UDP_REASON},
    drops::{Key, key_of},
    events::Kind,
    fp_v21::{ClientObserved, Observation},
    gate::{Pow, Settings},
    rules::{Action, Facts, Network, PROXY, RELAY, UNMEASURED, VPN},
    turnstile::Turnstile,
    waf::{Found, STEPPED},
    web_service::AppState,
};

const AUTHORIZE_DOMAIN: &[u8] = b"connguard-authorize-v1\n";
const REDEEM_DOMAIN: &[u8] = b"connguard-redeem-v1\n";
const MAX_PENDING: usize = 20_000;
const MAX_PER_IP: usize = 256;
/// Seconds a browser far away may need from its page to the first request.
const ROUND_TRIP: u64 = 2;
const MAX_REQUEST: usize = 4096;
const REQUEST_TTL: u64 = 120;
/// A page of the built-in proxy: long enough for a slow phone's proof of work.
const SITE_PAGE_TTL: u64 = 300;
const CODE_TTL: u64 = 30;
const CLEARANCE_TTL: u64 = 300;
/// Room for others' pages there besides all that are held for this store.
const _: () = assert!(crate::honeypot::MAX_HP_ENTRIES >= 2 * MAX_PENDING);
/// The score of a visitor whose evidence is incomplete, for the difficulty.
const INCOMPLETE_SCORE: u32 = 60;
/// Checking a solution costs what one attempt does: on half the cores at a time,
/// so a flood of wrong ones takes neither the host's memory nor all of its CPU.
static VERIFIERS: LazyLock<Semaphore> = LazyLock::new(|| {
    let half = std::thread::available_parallelism().map_or(1, |n| n.get().div_ceil(2));
    // Tests share it and must not make each other wait.
    Semaphore::new(if cfg!(test) { 64 } else { half })
});
macro_rules! csp {
    ($script:literal, $frame:literal) => {
        concat!(
            "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'",
            $script,
            "; style-src 'self' 'unsafe-inline'; img-src 'self'; connect-src 'self' https://*:8443 wss:; worker-src 'self'; ",
            $frame,
            "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        )
    };
}
pub(crate) const CSP: &str = csp!("", "");
const TURNSTILE_CSP: &str = csp!(
    " https://challenges.cloudflare.com",
    "frame-src https://challenges.cloudflare.com; "
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientConfig {
    audience: String,
    secret_hex: String,
    callback: String,
}

struct Client {
    key: Vec<u8>,
    callback: String,
}

struct Config {
    authority: String,
    clients: HashMap<String, Client>,
    allow_observe: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Authorize {
    audience: String,
    nonce: String,
    ua_sha256: String,
    issued_at: u64,
    expires_at: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Redeem {
    audience: String,
    nonce: String,
    code: String,
    issued_at: u64,
    expires_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    request: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Completion {
    hp_token: String,
    nonce: String,
    /// The nonce that solves the proof of work asked for before.
    pow: Option<u32>,
    /// The token of the Turnstile widget asked for before.
    turnstile: Option<String>,
}

#[derive(Clone)]
struct Decision {
    score: u32,
    action: String,
    complete: bool,
    /// Codes of its findings, for the operators.
    findings: Vec<&'static str>,
}

/// An anonymity score that asks a sensitive site for a second look
/// (`bot_score::contextual_site_risk`).
const ANONYMOUS: u32 = 45;

/// What the findings say about the visitor's network, as bits of `rules`.
fn network_bits(anonymity: u32, flags: &[&str], findings: &[DetectionSignal]) -> u8 {
    let mut bits = 0;
    if flags.contains(&"VPN") || flags.contains(&"datacenter") && anonymity >= ANONYMOUS {
        bits |= VPN;
    }
    for finding in findings {
        bits |= match finding.code {
            "network.rdns" if finding.message.contains("VPN or proxy exit") => VPN,
            "network.proxy_header" | "network.udp_egress" | "network.relay_leg" => PROXY,
            "network.webrtc_split" if finding.message != WEBRTC_OWN_UDP_REASON => PROXY,
            // Also what a carrier's or satellite link's accelerator looks like.
            "network.tcp_relay" => RELAY,
            _ => 0,
        };
    }
    bits
}

fn codes(findings: &[DetectionSignal]) -> Vec<&'static str> {
    findings
        .iter()
        .filter(|finding| finding.axis == Axis::Automation)
        .map(|finding| finding.code)
        .collect()
}

/// A proof of work as it was asked for: new settings do not change it.
#[derive(Clone, Serialize)]
struct Task {
    salt: String,
    memory_kib: u32,
    iterations: u32,
    difficulty: u32,
}

impl Task {
    fn solved_by(&self, nonce: u32) -> bool {
        let mut salt = [0; connguard_pow::SALT_LEN];
        hex::decode_to_slice(&self.salt, &mut salt).is_ok()
            && connguard_pow::solves(
                &salt,
                nonce,
                self.memory_kib,
                self.iterations,
                self.difficulty,
                &mut Vec::new(),
            )
    }
}

/// The second step a page was asked for.
#[derive(Clone)]
enum Step {
    Pow(Task),
    Turnstile,
}

struct Pending {
    claims: Authorize,
    ip: IpAddr,
    me: Option<Decision>,
    v21: Option<Decision>,
    step: Option<Step>,
    // A rejected or completed transaction can never become allowed on retry.
    spent: bool,
    /// The page's images were asked for, as a browser does within a round trip.
    asked: Arc<AtomicBool>,
    /// By this host's clock, unlike `claims`.
    opened: u64,
    /// In front of a site: the request the page answers.
    visit: Option<Facts>,
    /// What its reports say about its network, as bits of `rules`.
    network: u8,
}

impl Pending {
    /// Whether a report came from the page's own address. Of two networks one
    /// is a detour: the page could be loaded over a VPN, and reported without.
    fn from_here(&mut self, state: &AppState, ip: IpAddr) -> bool {
        let ip = crate::web_service::canonical_ip(ip);
        let network = |ip| crate::waf::network_of(state, ip);
        if ip != self.ip && network(ip) != network(self.ip) {
            self.network |= PROXY;
        }
        ip == self.ip
    }
}

#[derive(Clone, Serialize)]
struct Grant {
    audience: String,
    nonce: String,
    ua_sha256: String,
    expires_at: u64,
    policy_version: &'static str,
    action: String,
    me_score: u32,
    v21_score: u32,
}

struct Code {
    deadline: u64,
    grant: Grant,
}

#[derive(Default)]
struct Store {
    pending: HashMap<String, Pending>,
    /// Pages in `pending` per address, IPv6 ones per /64.
    open: HashMap<Key, usize>,
    /// Tokens of pages that ended, for [`crate::honeypot::Honeypot::forget`].
    ended: Vec<String>,
    swept: u64,
    nonces: HashMap<String, u64>,
    codes: HashMap<String, Code>,
}

impl Store {
    /// Every time counts in whole seconds, so once per second is enough.
    fn sweep(&mut self, now: u64) {
        if std::mem::replace(&mut self.swept, now) == now {
            return;
        }
        let ended = &mut self.ended;
        self.pending.retain(|token, p| {
            let open = p.claims.expires_at > now;
            if !open {
                ended.push(token.clone());
            }
            open
        });
        self.nonces.retain(|_, exp| *exp > now);
        self.codes.retain(|_, c| c.deadline > now);
        self.recount();
    }

    fn recount(&mut self) {
        self.open.clear();
        for page in self.pending.values() {
            *self.open.entry(key_of(page.ip)).or_default() += 1;
        }
    }

    /// Admits one more page load. At a cap others make room instead of locking
    /// new visitors out, several at once: one scan pays for that many loads.
    fn admit(&mut self, token: String, page: Pending) {
        let address = key_of(page.ip);
        if self.open.get(&address).is_some_and(|&n| n >= MAX_PER_IP) {
            self.evict(Some(address), MAX_PER_IP / 8);
        } else if self.pending.len() >= MAX_PENDING {
            self.evict(None, MAX_PENDING / 10);
        }
        *self.open.entry(address).or_default() += 1;
        self.pending.insert(token, page);
    }

    /// Expired and spent pages go first, then those that asked for nothing, as a flood of bare
    /// requests does, then those that sent no report; the oldest first in each
    /// group.
    fn evict(&mut self, address: Option<Key>, count: usize) {
        let now = now();
        let mut pages: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, p)| address.is_none_or(|address| key_of(p.ip) == address))
            .map(|(token, p)| {
                let reported = p.me.is_some() || p.v21.is_some();
                let asked = p.asked.load(Ordering::Relaxed);
                // A browser's first requests may still be on their way.
                let new = p.opened + ROUND_TRIP >= now;
                let live = p.claims.expires_at > now;
                let rank = (live, !p.spent, reported, asked, new);
                (rank, p.claims.expires_at, token)
            })
            .collect();
        if pages.len() > count {
            pages.select_nth_unstable(count);
            pages.truncate(count);
        }
        let tokens: Vec<_> = pages.into_iter().map(|(.., token)| token.clone()).collect();
        for token in tokens {
            self.pending.remove(&token);
            self.ended.push(token);
        }
        self.recount();
    }
}

#[derive(Default)]
pub(crate) struct Guard {
    config: Option<Config>,
    pub(crate) waf: Option<crate::waf::Waf>,
    pub(crate) settings: Settings,
    turnstile: Option<Turnstile>,
    store: Mutex<Store>,
    /// Held while the effects of changed settings are brought about, one change
    /// after the other.
    applying: Mutex<()>,
}

#[cfg(test)]
impl Guard {
    pub(crate) fn of(waf: crate::waf::Waf, live: crate::gate::Live) -> Self {
        Guard {
            waf: Some(waf),
            settings: Settings::of(live),
            ..Guard::default()
        }
    }
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn is_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn audience_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
}

fn window_ok(issued: u64, expiry: u64, now: u64, max: u64) -> bool {
    issued <= now.saturating_add(5) && expiry > now && expiry > issued && expiry - issued <= max
}

fn random_hex() -> Result<String, ()> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| ())?;
    Ok(hex::encode(bytes))
}

pub(crate) fn ua_hash(headers: &HeaderMap) -> String {
    hex::encode(Sha256::digest(
        headers
            .get(header::USER_AGENT)
            .map(|v| v.as_bytes())
            .unwrap_or_default(),
    ))
}

fn confidence_ok(value: &str) -> bool {
    matches!(value, "medium" | "high")
}

/// A browser that says a program drives it is refused, whatever its score: a
/// proof of work costs a bot nothing.
fn declared_or(driver: bool, action: &str) -> String {
    if driver { "block" } else { action }.into()
}

/// The browser says so, or shows what only a driver leaves in it. Properties an
/// extension or a start flag alone can cause are not in the list.
fn driven(js: &crate::bot_score::JsLeaks) -> bool {
    let has = |name: &str| js.automation_props.iter().any(|prop| prop == name);
    js.webdriver
        || ["cdc_win_prop", "cdc_renamed", "__playwright__binding__", "__pwInitScripts"]
            .into_iter()
            .any(has)
        // Playwright's and Puppeteer's start flag, and a client that uses it.
        || has("history_unthrottled") && js.devtools_client
}

fn keep_strongest(slot: &mut Option<Decision>, fresh: Decision) {
    // Missing or malformed observations are never repaired by sending a smaller
    // payload; evidence and risk monotonically accumulate for this transaction.
    if let Some(old) = slot {
        old.complete &= fresh.complete;
        if crate::bot_score::action_rank(&fresh.action) > crate::bot_score::action_rank(&old.action)
            || (crate::bot_score::action_rank(&fresh.action)
                == crate::bot_score::action_rank(&old.action)
                && fresh.score > old.score)
        {
            old.score = fresh.score;
            old.action = fresh.action;
            old.findings = fresh.findings;
        }
    } else {
        *slot = Some(fresh);
    }
}

impl Guard {
    /// `secret` keys the clearance cookie of the built-in proxy.
    pub(crate) fn from_env(secret: &[u8]) -> Result<Self, String> {
        let origin = std::env::var("CONNGUARD_GUARD_ORIGIN").ok();
        let clients = std::env::var("CONNGUARD_GUARD_CLIENTS").ok();
        let upstream = std::env::var("WAF_UPSTREAM").ok().filter(|u| !u.is_empty());
        let guard = match (origin, clients) {
            (None, None) => Ok(Self {
                waf: match upstream {
                    None => None,
                    Some(url) => {
                        let drops = crate::drops::Drops::from_env()?;
                        let mut waf = crate::waf::Waf::new(&url, secret, drops)?;
                        waf.names = crate::crawler::Names::system();
                        waf.tor = crate::tor::Tor::open("tor-exits.txt");
                        waf.events = crate::events::Events::from_env()?;
                        Some(waf)
                    }
                },
                ..Self::default()
            }),
            _ if upstream.is_some() => {
                Err("WAF_UPSTREAM and CONNGUARD_GUARD_* exclude each other".into())
            }
            (Some(origin), Some(clients)) => Self::configured(
                &origin,
                &clients,
                std::env::var("CONNGUARD_GUARD_ALLOW_OBSERVE")
                    .ok()
                    .as_deref()
                    == Some("1"),
            ),
            _ => Err("set both CONNGUARD_GUARD_ORIGIN and CONNGUARD_GUARD_CLIENTS".into()),
        }?;
        Ok(Self {
            settings: Settings::open("guard.json"),
            turnstile: Turnstile::from_env()?,
            ..guard
        })
    }

    /// Where the public page finds its files and sends its reports.
    pub(crate) fn public_base(&self) -> &'static str {
        match self.waf {
            Some(_) => crate::waf::DEMO,
            None => "",
        }
    }

    fn configured(origin: &str, clients: &str, allow_observe: bool) -> Result<Self, String> {
        let url = url::Url::parse(origin).map_err(|_| "invalid guard HTTPS origin")?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(
                "guard origin must be an HTTPS origin without credentials, query or path".into(),
            );
        }
        let origin = url.origin().ascii_serialization();
        let authority = origin.strip_prefix("https://").unwrap().to_owned();
        let raw: Vec<ClientConfig> =
            serde_json::from_str(clients).map_err(|_| "invalid guard client configuration")?;
        if raw.is_empty() || raw.len() > 32 {
            return Err("configure 1 to 32 guard clients".into());
        }
        let mut clients = HashMap::new();
        for c in raw {
            if !audience_ok(&c.audience) || !is_hex(&c.secret_hex) {
                return Err("invalid audience or 32-byte lowercase hex guard key".into());
            }
            let callback = url::Url::parse(&c.callback).map_err(|_| "invalid guard callback")?;
            if callback.scheme() != "https"
                || callback.host_str().is_none()
                || callback.query().is_some()
                || callback.fragment().is_some()
                || !callback.username().is_empty()
                || callback.password().is_some()
            {
                return Err("guard callback must be an exact HTTPS URL without credentials, query or fragment".into());
            }
            if clients
                .insert(
                    c.audience,
                    Client {
                        key: hex::decode(c.secret_hex).map_err(|_| "invalid guard key")?,
                        callback: callback.to_string(),
                    },
                )
                .is_some()
            {
                return Err("duplicate guard audience".into());
            }
        }
        Ok(Self {
            config: Some(Config {
                authority,
                clients,
                allow_observe,
            }),
            ..Self::default()
        })
    }

    /// Every few seconds: reads changed settings, closes the events of past
    /// minutes and keeps the list of Tor exits fresh.
    pub(crate) fn tick(self: &Arc<Self>) {
        self.settings.reload();
        self.applied();
        let Some(waf) = &self.waf else { return };
        let now = now();
        waf.events.sweep(now);
        let rules = &self.settings.live().rules;
        if crate::rules::uses(rules, |c| c.network.contains(&Network::Tor)) && waf.tor.due(now) {
            let guard = self.clone();
            tokio::spawn(async move {
                if let Some(waf) = &guard.waf {
                    waf.tor.fetch(now).await;
                }
            });
        }
    }

    /// What follows from a change of the settings, in the file or the interface.
    pub(crate) fn applied(&self) {
        let _applying = self.applying.lock();
        for change in self.settings.changes() {
            let Some(waf) = &self.waf else { continue };
            let (before, live) = (&change.before, &change.after);
            // Other limits apply to blocked addresses too. Any other change must
            // not end their blocks.
            if live.drop_after_per_minute != before.drop_after_per_minute
                || live.drop_secs != before.drop_secs
                || live.allow_nets != before.allow_nets
            {
                waf.release();
            }
            waf.events.keep_rules(&self.settings.live().rules);
            let changes = crate::gate::changes(before, live);
            if !changes.is_empty() {
                waf.events.audit(&json!({
                    "at": now(),
                    "kind": "settings",
                    "by": change.by,
                    "note": change.note,
                    "changes": changes,
                }));
            }
        }
    }

    /// Before the process ends.
    pub(crate) fn close(&self) {
        if let Some(waf) = &self.waf {
            waf.events.close(now());
        }
    }

    /// Also after a request panicked with it: the others go on.
    fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        let store = self.store.lock();
        store.unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn sweep(&self, honeypot: &crate::honeypot::Honeypot) {
        let ended = {
            let mut store = self.store();
            store.sweep(now());
            std::mem::take(&mut store.ended)
        };
        for token in ended {
            honeypot.forget(&token);
        }
        if let Some(waf) = &self.waf {
            waf.sweep(now());
        }
    }

    fn decode<T: for<'de> Deserialize<'de>>(&self, compact: &str, domain: &[u8]) -> Result<T, ()> {
        if compact.len() > MAX_REQUEST {
            return Err(());
        }
        let (payload, signature) = compact.split_once('.').ok_or(())?;
        let bytes = URL_SAFE_NO_PAD.decode(payload).map_err(|_| ())?;
        let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
        let audience = value.get("audience").and_then(|v| v.as_str()).ok_or(())?;
        let client = self
            .config
            .as_ref()
            .ok_or(())?
            .clients
            .get(audience)
            .ok_or(())?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&client.key).map_err(|_| ())?;
        mac.update(domain);
        mac.update(payload.as_bytes());
        mac.verify_slice(&URL_SAFE_NO_PAD.decode(signature).map_err(|_| ())?)
            .map_err(|_| ())?;
        serde_json::from_slice(&bytes).map_err(|_| ())
    }

    /// Called only inside the server's scorer handler, never from the completion
    /// JSON. Presence flags establish schema completeness, not human attestation.
    pub(crate) fn note_me(
        &self,
        state: &AppState,
        client: Option<&ClientSignals>,
        v: &MeVerdict,
        ip: IpAddr,
    ) {
        let Some(c) = client else { return };
        let Some(token) = c.hp_token.as_deref() else {
            return;
        };
        let mut store = self.store();
        let Some(p) = store
            .pending
            .get_mut(token)
            .filter(|p| !p.spent && p.claims.expires_at > now())
        else {
            return;
        };
        let here = p.from_here(state, ip);
        p.network |= network_bits(v.anonymity, &v.anonymity_flags, &v.signals);
        let complete = here
            && c.ua
                .as_ref()
                .is_some_and(|ua| hex::encode(Sha256::digest(ua.as_bytes())) == p.claims.ua_sha256)
            && v.server
                .user_agent
                .as_ref()
                .is_some_and(|ua| hex::encode(Sha256::digest(ua.as_bytes())) == p.claims.ua_sha256)
            && c.js.reported
            && c.media.reported
            && c.contexts.reported
            && !c.contexts.main.ua.is_empty()
            && c.contexts.worker.as_ref().is_some_and(|w| !w.ua.is_empty())
            && c.screen.width > 0
            && c.screen.height > 0
            && v.client_seen
            && confidence_ok(v.evidence_confidence)
            && !v.server.may_have_missed()
            && (v.server.fp_exact || v.server.ja4_exact);
        keep_strongest(
            &mut p.me,
            Decision {
                score: v.score,
                action: declared_or(driven(&c.js), v.action),
                complete,
                findings: codes(&v.signals),
            },
        );
    }

    pub(crate) fn note_v21(
        &self,
        state: &AppState,
        c: &ClientObserved,
        obs: &Observation,
        ip: IpAddr,
    ) {
        let Some(token) = c.hp_token.as_deref() else {
            return;
        };
        let mut store = self.store();
        let Some(p) = store
            .pending
            .get_mut(token)
            .filter(|p| !p.spent && p.claims.expires_at > now())
        else {
            return;
        };
        let here = p.from_here(state, ip);
        let risk = &obs.risk;
        p.network |= network_bits(risk.anonymity, &risk.anonymity_flags, &risk.signals);
        let complete = here
            && !c.ua.is_empty()
            && hex::encode(Sha256::digest(c.ua.as_bytes())) == p.claims.ua_sha256
            && !c.screen.is_empty()
            && !c.capabilities.is_empty()
            && c.consent.security_purpose
            && confidence_ok(&obs.risk.evidence_confidence);
        keep_strongest(
            &mut p.v21,
            Decision {
                score: obs.risk.bot_score,
                action: declared_or(c.webdriver, &obs.risk.final_action),
                complete,
                findings: codes(&obs.risk.signals),
            },
        );
    }

    /// Both modes' check page: a page token, its decoys and a transaction.
    /// `again`: for a visitor whose cookie the browser did keep.
    fn page(
        &self,
        state: &AppState,
        claims: Authorize,
        ip: IpAddr,
        h3: bool,
        visit: Option<Facts>,
        again: bool,
    ) -> crate::h3_server::Reply {
        let (token, decoys) = state.honeypot.issue_page(ip);
        let asked = state.honeypot.hold(&token);
        if h3 {
            state.honeypot.served_over_h3(&token);
        }
        let base = match self.waf {
            Some(_) => crate::waf::PREFIX,
            None => "",
        };
        let privacy = match self.settings.live().privacy_url.as_str() {
            "" => String::new(),
            url => format!(
                r#" <a href="{}" target="_blank" rel="noopener noreferrer">Privacy details</a> ·"#,
                escape(url)
            ),
        };
        let html = include_str!("guard_check.html")
            .replace("{{AUDIENCE}}", &escape(&claims.audience))
            .replace("{{NONCE}}", &claims.nonce)
            .replace("{{TOKEN}}", &token)
            .replace("{{AGAIN}}", if again { " data-again" } else { "" })
            .replace("{{PRIVACY}}", &privacy)
            .replace("{{TURN}}", &crate::web_service::turn_attrs(state, &token))
            .replace(
                "{{DECOYS}}",
                &decoys.replace(&format!("/h/{token}/"), &format!("{base}/h/{token}/")),
            )
            .replace("{{BASE}}", base);
        let mut store = self.store();
        store.admit(
            token,
            Pending {
                claims,
                ip,
                me: None,
                v21: None,
                step: None,
                spent: false,
                asked,
                opened: now(),
                visit,
                network: 0,
            },
        );
        let ended = std::mem::take(&mut store.ended);
        drop(store);
        for token in ended {
            state.honeypot.forget(&token);
        }
        crate::h3_server::Reply {
            csp: Some(match self.turnstile {
                Some(_) => TURNSTILE_CSP,
                None => CSP,
            }),
            ..html_reply(StatusCode::OK, html.into_bytes())
        }
    }

    /// The check page the built-in proxy answers a first visit to `host` with,
    /// and one the rules want to know more about (`again`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn site_page(
        &self,
        state: &AppState,
        host: &str,
        headers: &HeaderMap,
        ip: IpAddr,
        h3: bool,
        visit: Facts,
        again: bool,
    ) -> crate::h3_server::Reply {
        let Ok(nonce) = random_hex() else {
            return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        };
        let now = now();
        let claims = Authorize {
            audience: host.to_owned(),
            nonce,
            ua_sha256: ua_hash(headers),
            issued_at: now,
            expires_at: now + SITE_PAGE_TTL,
        };
        let ip = crate::web_service::canonical_ip(ip);
        // Kept as long as the page, so no more than the rules and events need.
        let visit = Facts {
            path: visit.path.chars().take(4096).collect(),
            segments: Default::default(),
            query: String::new(),
            ..visit
        };
        let mut reply = self.page(state, claims, ip, h3, Some(visit), again);
        if reply.status == StatusCode::OK {
            reply.status = StatusCode::FORBIDDEN;
        }
        reply
    }

    fn complete(
        &self,
        state: &AppState,
        headers: &HeaderMap,
        body: &[u8],
        ip: IpAddr,
        authority: &str,
        now: u64,
    ) -> crate::h3_server::Reply {
        if headers
            .get(header::ORIGIN)
            .and_then(|h| h.to_str().ok())
            .and_then(|origin| origin.strip_prefix("https://"))
            != Some(authority)
        {
            return error(StatusCode::FORBIDDEN, "origin_rejected");
        }
        let Ok(c) = serde_json::from_slice::<Completion>(body) else {
            return error(StatusCode::BAD_REQUEST, "invalid_request");
        };
        let mut store = self.store();
        store.sweep(now);
        if store.codes.len() >= MAX_PENDING {
            return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        }
        let Some(p) = store.pending.get_mut(&c.hp_token) else {
            return error(StatusCode::GONE, "expired");
        };
        // In front of a site the last request may take another address family or
        // exit than the page did: weaker evidence, no reason to refuse. The
        // bridge's grant vouches for one peer.
        let moved = !p.from_here(state, ip);
        if p.spent
            || p.claims.nonce != c.nonce
            || (self.waf.is_some() && p.claims.audience != authority)
            || (self.waf.is_none() && moved)
            || p.claims.ua_sha256 != ua_hash(headers)
        {
            return error(StatusCode::FORBIDDEN, "transaction_rejected");
        }
        let (Some(me), Some(v21)) = (p.me.clone(), p.v21.clone()) else {
            return error(StatusCode::CONFLICT, "incomplete");
        };
        let visit = p.visit.clone();
        // One entry per refused visit, with what spoke against it.
        let refuse = |code: &str, why: &str| {
            if let (Some(waf), Some(visit)) = (&self.waf, &visit) {
                let mut findings = [&me.findings[..], &v21.findings].concat();
                findings.sort_unstable();
                findings.dedup();
                let score = me.score.max(v21.score);
                let detail = format!("{why}, score {score}: {}", findings.join(" "));
                waf.events.note(Kind::Refused, "", &detail, visit, now);
            }
            error(StatusCode::FORBIDDEN, code)
        };
        // First, so a verdict that turned to a block meanwhile ends the visit.
        let refused = |d: &Decision| crate::bot_score::action_rank(&d.action) >= 3;
        if refused(&me) || refused(&v21) {
            p.spent = true;
            return refuse("blocked", "automation");
        }
        let live = self.settings.live();
        let page_ip = p.ip;
        let mut network = p.network;
        if !(me.complete && v21.complete) || moved {
            network |= UNMEASURED;
        }
        // The rule that decides about this request once the check is passed.
        let rule = visit.as_ref().and_then(|visit| {
            let visit = Facts {
                measured: Some(network),
                now,
                ..visit.clone()
            };
            crate::rules::evaluate(&live.rules, &visit).decided
        });
        let challenged = rule.is_some_and(|rule| rule.action == Action::Challenge);
        // A copy: the page may be taken out while its solution is checked.
        let claims = p.claims.clone();
        let ask = |step: &Step| {
            let mut question = match step {
                Step::Pow(task) => json!({"pow": task}),
                Step::Turnstile => {
                    json!({"turnstile": self.turnstile.as_ref().map(|t| &t.site_key)})
                }
            };
            question["expires_in"] = json!(claims.expires_at.saturating_sub(now));
            json_reply(StatusCode::OK, question)
        };
        // A wrong answer to the second step, found outside the lock.
        let failed = |code: &str| {
            if let Some(waf) = &self.waf {
                waf.wrong_solution(ip, &self.settings, now);
            }
            refuse(code, "wrong answer to the second step")
        };
        let action = if let Some(step) = p.step.clone() {
            // One answer per page: it is spent before the answer is checked.
            match (&step, c.pow, c.turnstile, &self.turnstile) {
                (Step::Pow(task), Some(nonce), ..) => {
                    let Ok(_permit) = VERIFIERS.try_acquire() else {
                        return error(StatusCode::SERVICE_UNAVAILABLE, "busy");
                    };
                    p.spent = true;
                    drop(store);
                    if !task.solved_by(nonce) {
                        return failed("pow_failed");
                    }
                    self.settings.solved(now);
                    "pow"
                }
                (Step::Turnstile, _, Some(token), Some(turnstile)) => {
                    let Ok(_permit) = crate::turnstile::REQUESTS.try_acquire() else {
                        return error(StatusCode::SERVICE_UNAVAILABLE, "busy");
                    };
                    p.spent = true;
                    drop(store);
                    let host = authority
                        .parse::<http::uri::Authority>()
                        .map_or(String::new(), |a| a.host().to_owned());
                    // On a blocking thread (`route_off_thread`).
                    match tokio::runtime::Handle::current().block_on(turnstile.passed(
                        &token,
                        &host,
                        &claims.nonce,
                    )) {
                        Ok(true) => "turnstile",
                        Ok(false) => return failed("turnstile_failed"),
                        Err(()) => return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
                    }
                }
                _ => return ask(&step),
            }
        } else {
            let observe = self
                .config
                .as_ref()
                .is_some_and(|config| config.allow_observe);
            let me_allowed = me.action == "clean" || (observe && me.action == "observe");
            let v21_allowed = v21.action == "allow" || (observe && v21.action == "allow_log");
            let allowed = me_allowed && v21_allowed;
            let complete = me.complete && v21.complete && !moved;
            if !state.honeypot.valid_token_for_ip(&c.hp_token, p.ip) {
                return error(StatusCode::GONE, "expired");
            }
            let hp = state.honeypot.summary(&c.hp_token, p.ip, false);
            // Never accept the client's page_hidden claim as an image exemption.
            let rendered = hp.total >= 3
                && hp.loaded == hp.total
                && hp.in_view
                && !hp.trap
                && !hp.css_conflict
                && hp.css_pointer.is_some();
            if challenged
                || live.pow == Pow::Always
                || live.pow == Pow::StepUp && !(allowed && complete && rendered)
            {
                let known = if complete && rendered {
                    0
                } else {
                    INCOMPLETE_SCORE
                };
                let score = me.score.max(v21.score).max(known);
                let step = if self.turnstile.is_some() {
                    Step::Turnstile
                } else {
                    let Ok(salt) = random_hex() else {
                        return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
                    };
                    Step::Pow(Task {
                        salt: salt[..2 * connguard_pow::SALT_LEN].to_owned(),
                        memory_kib: live.memory_kib,
                        iterations: live.iterations,
                        difficulty: self.settings.next_difficulty(&live, score, p.ip, now),
                    })
                };
                let reply = ask(&step);
                p.step = Some(step);
                return reply;
            }
            if !complete || !allowed {
                p.spent = true;
                return match complete {
                    true => refuse("step_up_required", "suspicious"),
                    false => refuse("insufficient_evidence", "incomplete reports"),
                };
            }
            if !rendered {
                return error(StatusCode::CONFLICT, "incomplete_render");
            }
            p.spent = true;
            let observed = me.action == "observe" || v21.action == "allow_log";
            drop(store);
            if observed { "observe" } else { "clean" }
        };
        if let Some(waf) = &self.waf {
            waf.passed(ip, now);
            waf.events.count(Kind::Passed);
            let stepped = matches!(action, "pow" | "turnstile");
            let found = Found {
                bits: network | if stepped { STEPPED } else { 0 },
                network: crate::waf::place_of(state, page_ip),
            };
            return crate::h3_server::Reply {
                set_cookie: Some(waf.clearance(&live, authority, &ua_hash(headers), now, &found)),
                ..json_reply(StatusCode::OK, json!({"reload": true}))
            };
        }
        let (Some(config), Ok(code)) = (&self.config, random_hex()) else {
            return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        };
        let callback = &config.clients[&claims.audience].callback;
        let redirect_url = format!("{callback}?code={code}&state={}", claims.nonce);
        let grant = Grant {
            audience: claims.audience,
            nonce: claims.nonce,
            ua_sha256: claims.ua_sha256,
            expires_at: now + CLEARANCE_TTL,
            policy_version: crate::bot_score::POLICY_VERSION,
            action: action.into(),
            me_score: me.score,
            v21_score: v21.score,
        };
        self.store().codes.insert(
            code,
            Code {
                deadline: now + CODE_TTL,
                grant,
            },
        );
        json_reply(StatusCode::OK, json!({"redirect_url": redirect_url}))
    }

    fn redeem(&self, body: &[u8], now: u64) -> crate::h3_server::Reply {
        let Ok(envelope) = serde_json::from_slice::<Envelope>(body) else {
            return error(StatusCode::BAD_REQUEST, "invalid_request");
        };
        let Ok(claims) = self.decode::<Redeem>(&envelope.request, REDEEM_DOMAIN) else {
            return error(StatusCode::UNAUTHORIZED, "invalid_request");
        };
        if !is_hex(&claims.nonce)
            || !is_hex(&claims.code)
            || !window_ok(claims.issued_at, claims.expires_at, now, CODE_TTL)
        {
            return error(StatusCode::UNAUTHORIZED, "expired_or_invalid");
        }
        let mut store = self.store();
        store.sweep(now);
        let Some(code) = store.codes.get(&claims.code) else {
            return error(StatusCode::UNAUTHORIZED, "invalid_code");
        };
        if code.grant.audience != claims.audience || code.grant.nonce != claims.nonce {
            return error(StatusCode::UNAUTHORIZED, "invalid_code");
        }
        // Check and removal share one lock: concurrent redeems cannot both pass.
        let code = store.codes.remove(&claims.code).unwrap();
        json_reply(StatusCode::OK, json!(code.grant))
    }
}

/// The same request may work in a minute (`Retry-After`).
pub(crate) fn later(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
    )
}

pub(crate) fn error(status: StatusCode, code: &str) -> crate::h3_server::Reply {
    json_reply(status, json!({"error":code}))
}

/// What a visitor gets whom a rule blocks or limits. `reference` finds the event.
pub(crate) fn stopped(
    rule: &crate::rules::Rule,
    page: bool,
    reference: &str,
) -> crate::h3_server::Reply {
    let (status, code, title, message) = match rule.action {
        crate::rules::Action::Limit => (
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_requests",
            "Too many requests",
            "Please wait a minute, then load the page again.",
        ),
        _ => (
            StatusCode::FORBIDDEN,
            "blocked",
            "Access denied",
            "The operator of this site does not allow this connection.",
        ),
    };
    if !page {
        return json_reply(status, json!({"error": code, "reference": reference}));
    }
    let message = rule.message.as_deref().unwrap_or(message);
    let detail = match reference {
        "" => String::new(),
        id => format!(
            "Reference {id}. Give it to the operator of the site if you think this is a mistake."
        ),
    };
    let html = include_str!("guard_blocked.html")
        .replace("{{TITLE}}", title)
        .replace("{{REFERENCE}}", &detail)
        .replace("{{MESSAGE}}", &escape(message));
    html_reply(status, html.into_bytes())
}

/// The answer in place of a verdict, where only the check itself reports. Full
/// verdicts would tell a bot what to change until it passes. Has what the
/// probe script reads before it goes on.
pub(crate) fn sealed(
    state: &AppState,
    path: &str,
    extensions: &http::Extensions,
) -> Option<&'static str> {
    let guard = &state.guard;
    let nobody_reads = match guard.waf {
        Some(_) => extensions.get::<crate::waf::Public>().is_none(),
        None => guard.config.is_some() && state.public_check_path.is_none(),
    };
    match path {
        _ if !nobody_reads => None,
        "/me" => Some(
            r#"{"client_seen":true,"action":"received","server":{"tcp_sig":"-","p0f_label":"-","mss":0}}"#,
        ),
        "/api/fp/observation" => Some(r#"{"risk":{"final_action":"received"}}"#),
        "/api/fp/server-observed" => Some("{}"),
        _ => None,
    }
}

fn html_reply(status: StatusCode, html: Vec<u8>) -> crate::h3_server::Reply {
    crate::h3_server::Reply {
        content_type: "text/html; charset=utf-8".into(),
        body: html,
        ..json_reply(status, json!(null))
    }
}

fn json_reply(status: StatusCode, value: serde_json::Value) -> crate::h3_server::Reply {
    crate::h3_server::Reply {
        status,
        content_type: "application/json; charset=utf-8".into(),
        cache_control: "private, no-store, max-age=0",
        csp: Some(CSP),
        set_cookie: None,
        location: None,
        body: value.to_string().into_bytes(),
    }
}

/// `:authority` (HTTP/2, HTTP/3) or `Host`, port included. None unless it is a
/// host name or address, without user information. Open checks keep it, so it
/// must not be longer than a name can be: 253 characters and `:65535`. A port
/// that is no number would hide the name from the rules.
pub(crate) fn authority<'a>(uri: &'a Uri, headers: &'a HeaderMap) -> Option<&'a str> {
    uri.authority()
        .map(|a| a.as_str())
        .or_else(|| headers.get(header::HOST)?.to_str().ok())
        .filter(|host| host.len() <= 259 && !host.contains('@'))
        .filter(|host| {
            let parsed = host.parse::<http::uri::Authority>();
            parsed.is_ok_and(|a| a.as_str().len() == a.host().len() || a.port_u16().is_some())
        })
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// [`route`] off the async threads: checking a proof of work is pure CPU time.
pub(crate) async fn route_off_thread(
    state: AppState,
    parts: http::request::Parts,
    ip: IpAddr,
    h3: bool,
    body: bytes::Bytes,
) -> crate::h3_server::Reply {
    tokio::task::spawn_blocking(move || {
        route(
            &state,
            &parts.method,
            &parts.uri,
            &parts.headers,
            ip,
            h3,
            &body,
        )
    })
    .await
    .unwrap_or_else(|_| error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))
}

/// Shared TCP/H3 entry point: HTTP method, body size, authority and Origin
/// checks are the same on both transports. No client score is accepted here.
pub(crate) fn route(
    state: &AppState,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    ip: IpAddr,
    h3: bool,
    body: &[u8],
) -> crate::h3_server::Reply {
    let guard = &state.guard;
    let Some(authority) = authority(uri, headers) else {
        return error(StatusCode::BAD_REQUEST, "authority_rejected");
    };
    match &guard.config {
        Some(config) if authority != config.authority => {
            return error(StatusCode::BAD_REQUEST, "authority_rejected");
        }
        // Of the bridge the built-in proxy only needs the page's last step.
        None if guard.waf.is_none() || uri.path() != "/guard/complete" => {
            return error(StatusCode::NOT_FOUND, "disabled");
        }
        _ => {}
    }
    if body.len() > MAX_REQUEST {
        return error(StatusCode::PAYLOAD_TOO_LARGE, "invalid_request");
    }
    let now = now();
    match (method, uri.path()) {
        (&Method::GET, "/guard/check") => {
            let Some(query) = uri
                .query()
                .and_then(|q| q.strip_prefix("request="))
                .filter(|q| !q.contains('&'))
            else {
                return error(StatusCode::BAD_REQUEST, "invalid_request");
            };
            let Ok(claims) = guard.decode::<Authorize>(query, AUTHORIZE_DOMAIN) else {
                return error(StatusCode::UNAUTHORIZED, "invalid_request");
            };
            if !is_hex(&claims.nonce)
                || !is_hex(&claims.ua_sha256)
                || claims.ua_sha256 != ua_hash(headers)
                || !window_ok(claims.issued_at, claims.expires_at, now, REQUEST_TTL)
            {
                return error(StatusCode::UNAUTHORIZED, "expired_or_invalid");
            }
            let ip = crate::web_service::canonical_ip(ip);
            let nonce_key = format!("{}:{}", claims.audience, claims.nonce);
            let mut store = guard.store();
            store.sweep(now);
            if store.nonces.contains_key(&nonce_key) {
                return error(StatusCode::CONFLICT, "request_already_used");
            }
            // The site takes each of them once, whatever is forgotten here.
            if store.nonces.len() >= MAX_PENDING {
                let mut ends: Vec<u64> = store.nonces.values().copied().collect();
                let (_, &mut cut, _) = ends.select_nth_unstable(MAX_PENDING / 10);
                store.nonces.retain(|_, end| *end > cut);
            }
            store.nonces.insert(nonce_key, claims.expires_at);
            drop(store);
            guard.page(state, claims, ip, h3, None, false)
        }
        (&Method::POST, "/guard/complete") | (&Method::POST, "/guard/redeem") => {
            if headers
                .get(header::CONTENT_TYPE)
                .and_then(|h| h.to_str().ok())
                .and_then(|h| h.split(';').next())
                .map(str::trim)
                != Some("application/json")
            {
                return error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "json_required");
            }
            if uri.path() == "/guard/complete" {
                guard.complete(state, headers, body, ip, authority, now)
            } else {
                guard.redeem(body, now)
            }
        }
        _ => error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::facts_for_tests;
    use std::sync::Arc;

    fn guard() -> Guard {
        let guard = Guard::configured("https://verify.example", &json!([{"audience":"site.example", "secret_hex": "07".repeat(32), "callback":"https://site.example/__connguard/callback"}]).to_string(), false).unwrap();
        Guard {
            settings: with_pow(Pow::Off),
            ..guard
        }
    }

    /// As in `guard.json`, with a hash that costs a test nothing.
    fn with_pow(pow: Pow) -> Settings {
        Settings::of(crate::gate::Live {
            pow,
            memory_kib: 8,
            min_difficulty: 3,
            max_difficulty: 6,
            ..Default::default()
        })
    }

    fn sign<T: Serialize>(claims: &T, domain: &[u8]) -> String {
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let mut mac = Hmac::<Sha256>::new_from_slice(&[7; 32]).unwrap();
        mac.update(domain);
        mac.update(payload.as_bytes());
        format!(
            "{payload}.{}",
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        )
    }

    #[test]
    fn python_protocol_vectors_verify_without_reserializing_the_signed_payload() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/guard_protocol.json")).unwrap();
        let g = Guard::configured(
            "https://verify.example",
            &json!([{
                "audience":"site.example", "secret_hex":vector["key_hex"].as_str().unwrap(),
                "callback":"https://site.example/__connguard/callback"
            }])
            .to_string(),
            false,
        )
        .unwrap();
        let authorize = vector["authorize_token"].as_str().unwrap();
        let redeem = vector["redeem_token"].as_str().unwrap();
        let a: Authorize = g.decode(authorize, AUTHORIZE_DOMAIN).unwrap();
        let r: Redeem = g.decode(redeem, REDEEM_DOMAIN).unwrap();
        assert_eq!(serde_json::to_value(a).unwrap(), vector["authorize_claims"]);
        assert_eq!(serde_json::to_value(r).unwrap(), vector["redeem_claims"]);
        assert!(g.decode::<Redeem>(authorize, REDEEM_DOMAIN).is_err());
        assert!(g.decode::<Authorize>(redeem, AUTHORIZE_DOMAIN).is_err());
    }

    fn state() -> (AppState, HeaderMap, IpAddr) {
        let mut state = AppState::for_tests();
        state.guard = Arc::new(guard());
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "verify.example".parse().unwrap());
        headers.insert(header::ORIGIN, "https://verify.example".parse().unwrap());
        headers.insert(header::USER_AGENT, "test-browser".parse().unwrap());
        headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        (state, headers, "192.0.2.3".parse().unwrap())
    }

    fn begin(state: &AppState, headers: &HeaderMap, ip: IpAddr) -> (String, String, u64) {
        let now = now();
        let nonce = random_hex().unwrap();
        let claims = Authorize {
            audience: "site.example".into(),
            nonce: nonce.clone(),
            ua_sha256: ua_hash(headers),
            issued_at: now,
            expires_at: now + REQUEST_TTL,
        };
        let uri: Uri = format!("/guard/check?request={}", sign(&claims, AUTHORIZE_DOMAIN))
            .parse()
            .unwrap();
        assert_eq!(
            route(state, &Method::GET, &uri, headers, ip, false, &[]).status,
            StatusCode::OK
        );
        assert_eq!(
            route(state, &Method::GET, &uri, headers, ip, false, &[]).status,
            StatusCode::CONFLICT
        );
        let token = state
            .guard
            .store
            .lock()
            .unwrap()
            .pending
            .keys()
            .next()
            .unwrap()
            .clone();
        (token, nonce, now)
    }

    // Inject scored evidence to test the authorization state machine independently
    // of detector calibration. This helper does not claim a browser was verified.
    fn decisions(state: &AppState, token: &str, complete: bool, action: &str) {
        let mut store = state.guard.store.lock().unwrap();
        let p = store.pending.get_mut(token).unwrap();
        p.me = Some(Decision {
            score: 1,
            action: action.into(),
            complete,
            findings: Vec::new(),
        });
        p.v21 = Some(Decision {
            score: 0,
            action: "allow".into(),
            complete,
            findings: Vec::new(),
        });
    }

    fn deliver(state: &AppState, token: &str, ip: IpAddr) {
        use crate::honeypot::{DecoyFetch, Media, Role};
        for tile in state.honeypot.tiles_where(token, |r| {
            matches!(r, Role::Eager | Role::LazyInView | Role::Css(Media::Fine))
        }) {
            state
                .honeypot
                .record_request(token, tile, ip, DecoyFetch::Image);
            assert!(
                state
                    .honeypot
                    .record_fetch(token, tile, ip, false, DecoyFetch::Image)
            );
        }
    }

    fn completion(token: &str, nonce: &str) -> Vec<u8> {
        json!({"hp_token":token,"nonce":nonce})
            .to_string()
            .into_bytes()
    }

    #[test]
    fn scores_without_reports_or_rendering_never_issue_a_code() {
        let (state, headers, ip) = state();
        let (token, nonce, now) = begin(&state, &headers, ip);
        let body = completion(&token, &nonce);
        assert_eq!(
            state
                .guard
                .complete(&state, &headers, &body, ip, "verify.example", now)
                .status,
            StatusCode::CONFLICT
        );
        decisions(&state, &token, true, "clean");
        assert_eq!(
            state
                .guard
                .complete(&state, &headers, &body, ip, "verify.example", now)
                .status,
            StatusCode::CONFLICT
        );
        decisions(&state, &token, false, "clean");
        deliver(&state, &token, ip);
        assert_eq!(
            state
                .guard
                .complete(&state, &headers, &body, ip, "verify.example", now)
                .status,
            StatusCode::FORBIDDEN
        );
        decisions(&state, &token, true, "clean");
        assert_eq!(
            state
                .guard
                .complete(&state, &headers, &body, ip, "verify.example", now)
                .status,
            StatusCode::FORBIDDEN
        );
        assert!(state.guard.store.lock().unwrap().codes.is_empty());
    }

    #[test]
    fn sparse_me_payload_is_incomplete_even_if_client_seen_is_true() {
        let (state, headers, ip) = state();
        let (token, _, _) = begin(&state, &headers, ip);
        let client = ClientSignals {
            hp_token: Some(token.clone()),
            ..ClientSignals::default()
        };
        let server = crate::bot_score::collect_server_signals(
            &state.fp,
            &state.geo,
            &state.asn,
            std::net::SocketAddr::new(ip, 1234),
            http::Version::HTTP_2,
            None,
            Some("test-browser"),
            false,
            state.honeypot.summary(&token, ip, false),
            String::new(),
        );
        let verdict = crate::bot_score::merge(server, Some(&client), true);
        assert!(verdict.client_seen);
        state.guard.note_me(&state, Some(&client), &verdict, ip);
        let noted = || {
            let store = state.guard.store.lock().unwrap();
            store.pending[&token].me.clone().unwrap()
        };
        assert!(!noted().complete);
        assert_ne!(noted().action, "block");
        let mut declared = client;
        declared.js.webdriver = true;
        state.guard.note_me(&state, Some(&declared), &verdict, ip);
        assert_eq!(noted().action, "block", "it says so itself");
        // A page loaded over a VPN and reported from home is no home visit.
        let network = || state.guard.store.lock().unwrap().pending[&token].network;
        let before = network();
        assert_eq!(before & PROXY, 0);
        let elsewhere = "93.184.216.34".parse().unwrap();
        state.guard.note_me(&state, None, &verdict, elsewhere);
        assert_eq!(network(), before);
        let client = Some(&declared);
        state.guard.note_me(&state, client, &verdict, elsewhere);
        assert_eq!(network(), before | PROXY);
    }

    #[test]
    fn only_a_drivers_own_traces_refuse_a_browser() {
        let shows = |props: &[&str], devtools_client| {
            driven(&crate::bot_score::JsLeaks {
                automation_props: props.iter().map(|p| p.to_string()).collect(),
                devtools_client,
                ..Default::default()
            })
        };
        assert!(shows(&["cdc_win_prop"], false));
        assert!(shows(&["domAutomation", "__pwInitScripts"], false));
        assert!(shows(&["history_unthrottled"], true));
        // A start flag, open DevTools, an extension.
        assert!(!shows(&["history_unthrottled"], false));
        assert!(!shows(&[], true));
        assert!(!shows(&["_Selenium_IDE_Recorder", "cdp_binding"], true));
    }

    #[test]
    fn complete_binds_origin_peer_nonce_and_issues_only_one_code() {
        let (state, headers, ip) = state();
        let (token, nonce, now) = begin(&state, &headers, ip);
        decisions(&state, &token, true, "clean");
        deliver(&state, &token, ip);
        let body = completion(&token, &nonce);
        let mut foreign = headers.clone();
        foreign.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert_eq!(
            state
                .guard
                .complete(&state, &foreign, &body, ip, "verify.example", now)
                .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            state
                .guard
                .complete(
                    &state,
                    &headers,
                    &body,
                    "192.0.2.4".parse().unwrap(),
                    "verify.example",
                    now
                )
                .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            state
                .guard
                .complete(
                    &state,
                    &headers,
                    &completion(&token, &"0".repeat(64)),
                    ip,
                    "verify.example",
                    now
                )
                .status,
            StatusCode::FORBIDDEN
        );
        // A request that panicked with the store does not stop the others.
        let guard = state.guard.clone();
        let panicked = std::thread::spawn(move || {
            let _store = guard.store();
            panic!("as a request might");
        });
        assert!(panicked.join().is_err());
        let reply = state
            .guard
            .complete(&state, &headers, &body, ip, "verify.example", now);
        assert_eq!(reply.status, StatusCode::OK);
        let value: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
        assert!(
            value["redirect_url"]
                .as_str()
                .unwrap()
                .starts_with("https://site.example/__connguard/callback?code=")
        );
        assert_eq!(
            state
                .guard
                .complete(&state, &headers, &body, ip, "verify.example", now)
                .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(state.guard.store().codes.len(), 1);
    }

    #[test]
    fn challenge_is_never_converted_into_clearance() {
        let (state, headers, ip) = state();
        let (token, nonce, now) = begin(&state, &headers, ip);
        decisions(&state, &token, true, "challenge");
        deliver(&state, &token, ip);
        assert_eq!(
            state
                .guard
                .complete(
                    &state,
                    &headers,
                    &completion(&token, &nonce),
                    ip,
                    "verify.example",
                    now
                )
                .status,
            StatusCode::FORBIDDEN
        );
        assert!(state.guard.store.lock().unwrap().codes.is_empty());
    }

    fn answer(reply: crate::h3_server::Reply) -> (StatusCode, serde_json::Value) {
        (reply.status, serde_json::from_slice(&reply.body).unwrap())
    }

    /// A page load with these verdicts, and its answer to a completion.
    fn visit(
        pow: Pow,
        action: &str,
        complete: bool,
    ) -> (
        AppState,
        impl Fn(Option<u32>) -> (StatusCode, serde_json::Value),
    ) {
        let (mut state, headers, ip) = state();
        state.guard = Arc::new(Guard {
            settings: with_pow(pow),
            ..guard()
        });
        let (token, nonce, now) = begin(&state, &headers, ip);
        decisions(&state, &token, complete, action);
        deliver(&state, &token, ip);
        let guard = state.clone();
        (state, move |pow| {
            let body = json!({"hp_token": token, "nonce": nonce, "pow": pow}).to_string();
            answer(guard.guard.complete(
                &guard,
                &headers,
                body.as_bytes(),
                ip,
                "verify.example",
                now,
            ))
        })
    }

    fn search(task: &serde_json::Value, solves: bool) -> u32 {
        let task = Task {
            salt: task["salt"].as_str().unwrap().into(),
            memory_kib: task["memory_kib"].as_u64().unwrap() as u32,
            iterations: task["iterations"].as_u64().unwrap() as u32,
            difficulty: task["difficulty"].as_u64().unwrap() as u32,
        };
        (0..).find(|&n| task.solved_by(n) == solves).unwrap()
    }

    #[test]
    fn a_proof_of_work_lets_a_challenged_visitor_in_once() {
        for (pow, action, complete) in [
            (Pow::StepUp, "challenge", true),
            (Pow::StepUp, "observe", true),
            (Pow::StepUp, "clean", false),
            (Pow::Always, "clean", true),
        ] {
            let (state, finish) = visit(pow, action, complete);
            let (status, asked) = finish(None);
            assert_eq!(status, StatusCode::OK);
            // Asking again changes nothing, so it cannot shop for an easy one.
            assert_eq!(finish(None).1, asked, "{pow:?} {action}");
            let (status, done) = finish(Some(search(&asked["pow"], true)));
            assert_eq!(status, StatusCode::OK);
            assert!(done["redirect_url"].is_string(), "{done}");
            assert_eq!(finish(None).0, StatusCode::FORBIDDEN);
            let store = state.guard.store.lock().unwrap();
            let grants: Vec<_> = store.codes.values().map(|c| &c.grant.action).collect();
            assert_eq!(grants, ["pow"]);
        }
    }

    #[test]
    fn a_wrong_solution_ends_the_visit_and_a_block_never_gets_one() {
        let (state, finish) = visit(Pow::StepUp, "challenge", true);
        let task = finish(None).1;
        let wrong = search(&task["pow"], false);
        assert_eq!(finish(Some(wrong)).1["error"], "pow_failed");
        let right = search(&task["pow"], true);
        assert_eq!(finish(Some(right)).1["error"], "transaction_rejected");
        assert!(state.guard.store.lock().unwrap().codes.is_empty());

        for pow in [Pow::Off, Pow::StepUp, Pow::Always] {
            let (_, finish) = visit(pow, "block", true);
            assert_eq!(finish(None).1["error"], "blocked");
            let (state, finish) = visit(pow, "clean", true);
            for page in state.guard.store.lock().unwrap().pending.values_mut() {
                page.v21.as_mut().unwrap().action = "review_block".into();
            }
            assert_eq!(finish(None).1["error"], "blocked", "the second scorer's");
        }
        // Nor does a verdict that got worse while the browser was solving.
        let (state, finish) = visit(Pow::StepUp, "challenge", true);
        let right = search(&finish(None).1["pow"], true);
        let token = state
            .guard
            .store
            .lock()
            .unwrap()
            .pending
            .keys()
            .next()
            .cloned();
        decisions(&state, &token.unwrap(), true, "block");
        assert_eq!(finish(Some(right)).1["error"], "blocked");
        // A solution nobody asked for is no solution.
        let (_, finish) = visit(Pow::StepUp, "challenge", true);
        assert!(finish(Some(0)).1["pow"].is_object());
        let (_, finish) = visit(Pow::Off, "challenge", true);
        assert_eq!(finish(Some(0)).1["error"], "step_up_required");
    }

    #[tokio::test]
    async fn a_turnstile_token_counts_for_its_own_page_only() {
        // Stands in for Cloudflare: the answer is what the token says.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let siteverify = axum::routing::post(|body: axum::Json<serde_json::Value>| async move {
            assert_eq!(body["secret"], "secret");
            body["response"].as_str().unwrap().to_owned()
        });
        let app = axum::Router::new().route("/", siteverify);
        tokio::spawn(async move { axum::serve(listener, app).await });

        for (change, status, want) in [
            (json!({}), StatusCode::OK, "redirect_url"),
            (
                json!({"hostname": "VERIFY.example"}),
                StatusCode::OK,
                "redirect_url",
            ),
            (
                json!({"success": false}),
                StatusCode::FORBIDDEN,
                "turnstile_failed",
            ),
            (
                json!({"hostname": "site.example"}),
                StatusCode::FORBIDDEN,
                "turnstile_failed",
            ),
            (
                json!({"action": "login"}),
                StatusCode::FORBIDDEN,
                "turnstile_failed",
            ),
            (
                json!({"cdata": "0"}),
                StatusCode::FORBIDDEN,
                "turnstile_failed",
            ),
            (
                json!({"cdata": null}),
                StatusCode::FORBIDDEN,
                "turnstile_failed",
            ),
            (
                json!({"success": false, "error-codes": ["missing-input-response"]}),
                StatusCode::FORBIDDEN,
                "turnstile_failed",
            ),
            (
                json!({"success": false, "error-codes": ["timeout-or-duplicate"]}),
                StatusCode::FORBIDDEN,
                "turnstile_failed",
            ),
            (
                json!({"success": false, "error-codes": ["invalid-input-secret"]}),
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
            ),
            (
                json!({"success": null}),
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
            ),
        ] {
            let (mut state, headers, ip) = state();
            state.guard = Arc::new(Guard {
                settings: with_pow(Pow::StepUp),
                turnstile: Some(
                    Turnstile::new(url.clone(), "site-key".into(), "secret".into()).unwrap(),
                ),
                ..guard()
            });
            let (token, nonce, _) = begin(&state, &headers, ip);
            decisions(&state, &token, true, "challenge");
            deliver(&state, &token, ip);
            let finish = |answer: serde_json::Value| {
                let mut body = json!({"hp_token": token, "nonce": nonce});
                body.as_object_mut()
                    .unwrap()
                    .extend(answer.as_object().unwrap().clone());
                let mut request = http::Request::post("https://verify.example/guard/complete");
                *request.headers_mut().unwrap() = headers.clone();
                let (parts, ()) = request.body(()).unwrap().into_parts();
                let state = state.clone();
                async move {
                    self::answer(
                        route_off_thread(state, parts, ip, false, body.to_string().into()).await,
                    )
                }
            };
            let mut outcome = json!({"success": true, "hostname": "verify.example", "action": "connguard", "cdata": nonce});
            outcome
                .as_object_mut()
                .unwrap()
                .extend(change.as_object().unwrap().clone());
            // Neither an unasked token nor a proof of work is an answer.
            for early in [json!({"turnstile": outcome.to_string()}), json!({"pow": 0})] {
                assert_eq!(finish(early).await.1["turnstile"], "site-key");
            }
            let token = json!({"turnstile": outcome.to_string()});
            let (got, body) = finish(token.clone()).await;
            assert_eq!(got, status, "{change}");
            assert!(body.to_string().contains(want), "{change}: {body}");
            assert_eq!(finish(token).await.1["error"], "transaction_rejected");
            let store = state.guard.store.lock().unwrap();
            let grants: Vec<_> = store.codes.values().map(|c| &c.grant.action).collect();
            assert_eq!(grants, vec!["turnstile"; (status == StatusCode::OK).into()]);
        }

        // In front of a site the widget runs under the site's own name.
        for (hostname, passes) in [("verify.example", true), ("other.example", false)] {
            let (mut state, headers, ip) = state();
            let drops = crate::drops::Drops::default();
            let waf = crate::waf::Waf::new("http://127.0.0.1:1", b"key", drops).unwrap();
            state.guard = Arc::new(Guard {
                turnstile: Some(
                    Turnstile::new(url.clone(), "site-key".into(), "secret".into()).unwrap(),
                ),
                ..Guard::of(waf, Default::default())
            });
            let page = (state.guard).site_page(
                &state,
                "verify.example",
                &headers,
                ip,
                false,
                facts_for_tests(),
                false,
            );
            assert_eq!(page.csp, Some(TURNSTILE_CSP));
            let (token, nonce) = {
                let store = state.guard.store.lock().unwrap();
                let (token, page) = store.pending.iter().next().unwrap();
                (token.clone(), page.claims.nonce.clone())
            };
            decisions(&state, &token, true, "challenge");
            deliver(&state, &token, ip);
            let outcome = json!({"success": true, "hostname": hostname, "action": "connguard", "cdata": nonce});
            let mut replies = vec![];
            for turnstile in [None, Some(outcome.to_string())] {
                let body = json!({"hp_token": token, "nonce": nonce, "turnstile": turnstile});
                let mut request = http::Request::post("https://verify.example/guard/complete");
                *request.headers_mut().unwrap() = headers.clone();
                let (parts, ()) = request.body(()).unwrap().into_parts();
                let body = body.to_string().into();
                replies.push(route_off_thread(state.clone(), parts, ip, false, body).await);
            }
            assert_eq!(replies[1].set_cookie.is_some(), passes, "{hostname}");
            assert!(replies[0].set_cookie.is_none());
            assert_eq!(answer(replies.remove(0)).1["turnstile"], "site-key");
        }
    }

    #[test]
    fn in_front_of_a_site_a_passed_check_sets_the_cookie() {
        let (mut state, headers, ip) = state();
        let live = crate::gate::Live {
            memory_kib: 8,
            min_difficulty: 3,
            drop_after_per_minute: crate::drops::WRONG_SOLUTION - 1,
            ..Default::default()
        };
        let drops = crate::drops::Drops::default();
        let waf = crate::waf::Waf::new("http://127.0.0.1:1", b"key", drops).unwrap();
        state.guard = Arc::new(Guard::of(waf, live));
        let moved: IpAddr = "2a00:1:2:3::4".parse().unwrap();
        for (from, solves, want) in [
            (ip, None, "reload"),
            // Another address costs a proof of work, but does not refuse.
            (moved, Some(true), "reload"),
            (moved, Some(false), "pow_failed"),
        ] {
            state.guard.store.lock().unwrap().pending.clear();
            let page = state.guard.site_page(
                &state,
                "verify.example",
                &headers,
                ip,
                false,
                facts_for_tests(),
                false,
            );
            assert_eq!(page.status, StatusCode::FORBIDDEN);
            let (token, nonce) = {
                let store = state.guard.store.lock().unwrap();
                let (token, page) = store.pending.iter().next().unwrap();
                (token.clone(), page.claims.nonce.clone())
            };
            decisions(&state, &token, true, "clean");
            deliver(&state, &token, ip);
            let finish = |pow: Option<u32>| {
                let body = json!({"hp_token": token, "nonce": nonce, "pow": pow}).to_string();
                state.guard.complete(
                    &state,
                    &headers,
                    body.as_bytes(),
                    from,
                    "verify.example",
                    now(),
                )
            };
            let mut reply = finish(None);
            if let Some(solves) = solves {
                assert!(reply.set_cookie.is_none());
                let task = answer(reply).1;
                reply = finish(Some(search(&task["pow"], solves)));
            }
            assert_eq!(reply.set_cookie.is_some(), want == "reload");
            assert!(answer(reply).1.to_string().contains(want));
        }
        let waf = state.guard.waf.as_ref().unwrap();
        assert!(waf.blocks(moved) && !waf.blocks(ip));
    }

    #[test]
    fn rules_ask_for_a_second_step() {
        let rules = r#"[
            {"name": "login", "when": {"path": ["/login"]}, "action": "challenge"},
            {"name": "vpn", "when": {"network": ["vpn"], "path": ["/shop/"]}, "action": "block"}
        ]"#;
        for (path, network, steps) in [
            ("/", 0, false),
            ("/", PROXY, false),
            ("/login", 0, true),
            ("/shop/", VPN, false),
        ] {
            let (mut state, headers, ip) = state();
            let live = crate::gate::Live {
                memory_kib: 8,
                min_difficulty: 3,
                pow: Pow::Off,
                rules: crate::rules::rules(rules),
                ..Default::default()
            };
            let drops = crate::drops::Drops::default();
            let waf = crate::waf::Waf::new("http://127.0.0.1:1", b"key", drops).unwrap();
            state.guard = Arc::new(Guard::of(waf, live));
            let visit = Facts {
                path: path.into(),
                ..facts_for_tests()
            };
            (state.guard).site_page(&state, "verify.example", &headers, ip, false, visit, false);
            let (token, nonce) = {
                let mut store = state.guard.store.lock().unwrap();
                let (token, page) = store.pending.iter_mut().next().unwrap();
                page.network = network;
                (token.clone(), page.claims.nonce.clone())
            };
            decisions(&state, &token, true, "clean");
            deliver(&state, &token, ip);
            let finish = |pow: Option<u32>| {
                let body = json!({"hp_token": token, "nonce": nonce, "pow": pow}).to_string();
                let body = body.as_bytes();
                (state.guard).complete(&state, &headers, body, ip, "verify.example", now())
            };
            let mut reply = finish(None);
            assert_eq!(reply.set_cookie.is_none(), steps, "{path}");
            if steps {
                let task = answer(reply).1;
                reply = finish(Some(search(&task["pow"], true)));
            }
            let cookie = reply.set_cookie.unwrap();
            let bits = cookie.split('.').nth(1).unwrap().parse::<u8>().unwrap();
            assert_eq!(bits, network | if steps { STEPPED } else { 0 });
        }
    }

    #[test]
    fn a_refused_visit_leaves_an_event_with_its_findings() {
        let (mut state, headers, ip) = state();
        let drops = crate::drops::Drops::default();
        let waf = crate::waf::Waf::new("http://127.0.0.1:1", b"key", drops).unwrap();
        state.guard = Arc::new(Guard::of(waf, Default::default()));
        (state.guard).site_page(
            &state,
            "verify.example",
            &headers,
            ip,
            false,
            facts_for_tests(),
            false,
        );
        let (token, nonce) = {
            let store = state.guard.store.lock().unwrap();
            let (token, page) = store.pending.iter().next().unwrap();
            (token.clone(), page.claims.nonce.clone())
        };
        decisions(&state, &token, true, "block");
        let mut store = state.guard.store.lock().unwrap();
        let me = store.pending.get_mut(&token).unwrap().me.as_mut().unwrap();
        me.findings = vec!["automation.webdriver"];
        drop(store);
        let body = json!({"hp_token": token, "nonce": nonce}).to_string();
        let body = body.as_bytes();
        (state.guard).complete(&state, &headers, body, ip, "verify.example", now());
        let events = state.guard.waf.as_ref().unwrap().events.list();
        assert_eq!(events[0].kind, Kind::Refused);
        assert_eq!(
            events[0].detail,
            "automation, score 1: automation.webdriver"
        );
    }

    #[test]
    fn network_findings_by_what_a_rule_calls_them() {
        let finding = |code, message: &str| DetectionSignal {
            code,
            category: "network",
            axis: Axis::Anonymity,
            message: message.into(),
        };
        let rdns = "Reverse DNS names the address a VPN or proxy exit (vpn-1.example)";
        for (anonymity, flags, findings, bits) in [
            (0, &[][..], vec![], 0),
            (30, &["VPN"], vec![], VPN),
            (25, &["datacenter"], vec![], 0),
            (45, &["datacenter", "no QUIC"], vec![], VPN),
            (60, &["tunnel latency"], vec![], 0),
            (30, &[], vec![finding("network.rdns", rdns)], VPN),
            (
                20,
                &[],
                vec![finding(
                    "network.rdns",
                    "Reverse DNS names a server address (a)",
                )],
                0,
            ),
            (
                30,
                &["UDP leak"],
                vec![finding("network.udp_egress", "")],
                PROXY,
            ),
            (
                30,
                &["WebRTC address"],
                vec![finding("network.webrtc_split", WEBRTC_OWN_UDP_REASON)],
                0,
            ),
            (9, &["relay"], vec![finding("network.tcp_relay", "")], RELAY),
        ] {
            assert_eq!(network_bits(anonymity, flags, &findings), bits, "{flags:?}");
        }
    }

    #[test]
    fn a_flood_of_page_loads_pushes_out_the_oldest_and_the_unused() {
        let mut store = Store::default();
        let page = |n: usize| Pending {
            claims: Authorize {
                audience: String::new(),
                nonce: String::new(),
                ua_sha256: String::new(),
                issued_at: 0,
                expires_at: n as u64,
            },
            ip: IpAddr::from((n as u32 / MAX_PER_IP as u32).to_be_bytes()),
            me: None,
            v21: None,
            step: None,
            spent: false,
            asked: Arc::default(),
            opened: 0,
            visit: None,
            network: 0,
        };
        (0..MAX_PENDING).for_each(|n| store.admit(n.to_string(), page(n)));
        assert!(store.ended.is_empty());
        let reported = Decision {
            score: 0,
            action: "clean".into(),
            complete: true,
            findings: Vec::new(),
        };
        store.pending.get_mut("0").unwrap().me = Some(reported);
        store.pending.get_mut("9000").unwrap().spent = true;
        // A decoy image of theirs was asked for.
        let honeypot = crate::honeypot::Honeypot::default();
        for n in [2, MAX_PER_IP + 1] {
            let ip = IpAddr::from([9, 9, 9, 9]);
            let (token, _) = honeypot.issue_page(ip);
            let page = store.pending.get_mut(&n.to_string()).unwrap();
            page.asked = honeypot.hold(&token);
            honeypot.record_request(&token, 1, ip, crate::honeypot::DecoyFetch::Image);
        }
        // Its first request is still on its way.
        let new = store.pending.get_mut(&(MAX_PER_IP + 2).to_string());
        new.unwrap().opened = now();
        // All the others have expired.
        let live = store.pending.get_mut(&(MAX_PER_IP + 3).to_string());
        live.unwrap().claims.expires_at = u64::MAX;
        let has = |store: &Store, n: usize| store.pending.contains_key(&n.to_string());
        // The first MAX_PER_IP share an address, and it has no room left.
        store.admit("same address".into(), page(1));
        assert_eq!(store.pending.len(), MAX_PENDING + 1 - MAX_PER_IP / 8);
        assert!(has(&store, 0), "it reported, so it is somebody's");
        assert!(!has(&store, 1) && has(&store, MAX_PER_IP) && has(&store, 9000));
        assert!(has(&store, 2), "a browser is at work on it");
        // Then the whole store has none.
        (0..MAX_PER_IP).for_each(|n| store.admit(format!("late {n}"), page(MAX_PENDING + n)));
        assert!(store.pending.len() <= MAX_PENDING);
        assert!(has(&store, 0) && !has(&store, MAX_PER_IP) && !has(&store, 9000));
        assert!((1..4).all(|n| has(&store, MAX_PER_IP + n)) && has(&store, 2));
        assert!(
            store
                .pending
                .contains_key(&format!("late {}", MAX_PER_IP - 1))
        );
        store.sweep(5000);
        assert!(!has(&store, 0) && has(&store, 5001));
        let open: usize = store.open.values().sum();
        assert_eq!(open, store.pending.len());
        // Each of the others is reported once.
        assert_eq!(store.ended.len() + open, MAX_PENDING + 1 + MAX_PER_IP);
        assert!(
            store
                .ended
                .iter()
                .all(|token| !store.pending.contains_key(token))
        );
    }

    #[test]
    fn equivalent_mapped_ipv4_peer_can_complete_after_tcp_to_quic_upgrade() {
        let (state, headers, ip) = state();
        let mapped: IpAddr = "::ffff:192.0.2.3".parse().unwrap();
        let (token, nonce, now) = begin(&state, &headers, mapped);
        decisions(&state, &token, true, "clean");
        deliver(&state, &token, ip);
        assert_eq!(
            state
                .guard
                .complete(
                    &state,
                    &headers,
                    &completion(&token, &nonce),
                    mapped,
                    "verify.example",
                    now
                )
                .status,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn tcp_and_h3_routes_enforce_the_same_signed_request_contract() {
        use axum::{body::Body, extract::ConnectInfo};
        let (tcp, headers, ip) = state();
        let (h3, _, _) = state();
        let now = now();
        let claims = Authorize {
            audience: "site.example".into(),
            nonce: "d".repeat(64),
            ua_sha256: ua_hash(&headers),
            issued_at: now,
            expires_at: now + REQUEST_TTL,
        };
        let uri = format!("/guard/check?request={}", sign(&claims, AUTHORIZE_DOMAIN));
        let peer = std::net::SocketAddr::new(ip, 1234);
        let mut request = http::Request::builder()
            .uri(uri.as_str())
            .extension(ConnectInfo(peer))
            .body(Body::empty())
            .unwrap();
        *request.headers_mut() = headers.clone();
        let mut app = crate::web_service::build_app(tcp.clone());
        let response = tower::Service::call(&mut app, request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["referrer-policy"], "no-referrer");
        let mut request = http::Request::builder().uri(uri.as_str()).body(()).unwrap();
        *request.headers_mut() = headers;
        let response = crate::h3_server::route(&h3, &request, peer, &[]).await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.cache_control, "private, no-store, max-age=0");
        assert_eq!(tcp.guard.store.lock().unwrap().pending.len(), 1);
        assert_eq!(h3.guard.store.lock().unwrap().pending.len(), 1);
        request
            .headers_mut()
            .insert(header::HOST, "evil.example".parse().unwrap());
        assert_eq!(
            crate::h3_server::route(&h3, &request, peer, &[])
                .await
                .status,
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn signatures_bind_domain_payload_audience_and_ttl() {
        let g = guard();
        let mut claims = Authorize {
            audience: "site.example".into(),
            nonce: "a".repeat(64),
            ua_sha256: "b".repeat(64),
            issued_at: 100,
            expires_at: 220,
        };
        let signed = sign(&claims, AUTHORIZE_DOMAIN);
        assert!(g.decode::<Authorize>(&signed, AUTHORIZE_DOMAIN).is_ok());
        assert!(g.decode::<Authorize>(&signed, REDEEM_DOMAIN).is_err());
        claims.audience = "another.example".into();
        assert!(
            g.decode::<Authorize>(&sign(&claims, AUTHORIZE_DOMAIN), AUTHORIZE_DOMAIN)
                .is_err()
        );
        assert!(window_ok(100, 220, 101, REQUEST_TTL));
        assert!(!window_ok(100, 220, 220, REQUEST_TTL));
        assert!(!window_ok(100, 221, 101, REQUEST_TTL));
        assert!(!window_ok(110, 220, 100, REQUEST_TTL));
    }

    #[test]
    fn malformed_or_weaker_reports_never_restore_clearance_eligibility() {
        let mut slot = None;
        keep_strongest(
            &mut slot,
            Decision {
                score: 90,
                action: "block".into(),
                complete: true,
                findings: Vec::new(),
            },
        );
        keep_strongest(
            &mut slot,
            Decision {
                score: 1,
                action: "clean".into(),
                complete: false,
                findings: Vec::new(),
            },
        );
        keep_strongest(
            &mut slot,
            Decision {
                score: 1,
                action: "clean".into(),
                complete: true,
                findings: Vec::new(),
            },
        );
        let verdict = slot.unwrap();
        assert_eq!(verdict.action, "block");
        assert!(!verdict.complete);
    }

    #[test]
    fn concurrent_redemption_spends_exactly_once() {
        let g = Arc::new(guard());
        let code = "c".repeat(64);
        let nonce = "a".repeat(64);
        g.store.lock().unwrap().codes.insert(
            code.clone(),
            Code {
                deadline: 130,
                grant: Grant {
                    audience: "site.example".into(),
                    nonce: nonce.clone(),
                    ua_sha256: "b".repeat(64),
                    expires_at: 400,
                    policy_version: crate::bot_score::POLICY_VERSION,
                    action: "clean".into(),
                    me_score: 1,
                    v21_score: 0,
                },
            },
        );
        let body = json!({"request":sign(&Redeem { audience:"site.example".into(), nonce, code, issued_at:100, expires_at:130 }, REDEEM_DOMAIN)}).to_string().into_bytes();
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let g = g.clone();
                let body = body.clone();
                std::thread::spawn(move || g.redeem(&body, 100).status == StatusCode::OK)
            })
            .collect();
        assert_eq!(
            threads
                .into_iter()
                .map(|t| t.join().unwrap())
                .filter(|ok| *ok)
                .count(),
            1
        );
    }

    #[test]
    fn wrong_transaction_does_not_spend_another_transactions_code() {
        let g = guard();
        let code = "c".repeat(64);
        let nonce = "a".repeat(64);
        g.store.lock().unwrap().codes.insert(
            code.clone(),
            Code {
                deadline: 130,
                grant: Grant {
                    audience: "site.example".into(),
                    nonce: nonce.clone(),
                    ua_sha256: "b".repeat(64),
                    expires_at: 400,
                    policy_version: crate::bot_score::POLICY_VERSION,
                    action: "clean".into(),
                    me_score: 1,
                    v21_score: 0,
                },
            },
        );
        let wrong = Redeem {
            audience: "site.example".into(),
            nonce: "b".repeat(64),
            code: code.clone(),
            issued_at: 100,
            expires_at: 130,
        };
        let body = json!({"request":sign(&wrong, REDEEM_DOMAIN)}).to_string();
        assert_eq!(
            g.redeem(body.as_bytes(), 100).status,
            StatusCode::UNAUTHORIZED
        );
        assert!(g.store.lock().unwrap().codes.contains_key(&code));
        let correct = Redeem {
            audience: "site.example".into(),
            nonce,
            code,
            issued_at: 100,
            expires_at: 130,
        };
        let body = json!({"request":sign(&correct, REDEEM_DOMAIN)}).to_string();
        assert_eq!(g.redeem(body.as_bytes(), 100).status, StatusCode::OK);
        assert_eq!(
            g.redeem(br#"{"request":"forged"}"#, 100).status,
            StatusCode::UNAUTHORIZED
        );
        assert!(Guard::configured("http://verify.example", "[]", false).is_err());
    }
}
