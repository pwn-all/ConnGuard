//! The operators' web interface of the built-in proxy (`CONNGUARD_ADMIN_ADDR`):
//! settings, rules, events and their history. It listens on loopback only, to
//! be reached through SSH or the operator's own proxy, and never on the site's
//! listener. Every request brings its token itself: a cookie would go to every
//! port of the host, the site included.
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

use axum::{
    Json, Router,
    extract::{Path as Param, Query, Request, State},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    events::KINDS,
    gate::{Live, Unsaved, replace_file},
    rules::{self, Network, Rule},
    waf::Waf,
    web_service::AppState,
};

const USERS: &str = "admin-users.json";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Role {
    Admin,
    /// Sees everything and changes nothing.
    Viewer,
    /// For a monitoring system: `/metrics` only.
    Metrics,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct User {
    name: String,
    role: Role,
    token_sha256: String,
    /// Unix seconds; None: until the user is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    until: Option<u64>,
}

fn digest(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn users(path: &Path) -> Result<Vec<User>, String> {
    match std::fs::read(path) {
        Ok(json) => serde_json::from_slice(&json).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Of a user there already is.
pub(crate) fn role_of(name: &str) -> Result<Option<Role>, String> {
    let all = users(Path::new(USERS))?;
    Ok(all
        .into_iter()
        .find(|user| user.name == name)
        .map(|user| user.role))
}

/// `--admin-user NAME [admin|viewer|metrics] [DAYS]` and `--admin-user-remove
/// NAME`. A new token replaces the user's old one; a running service takes both
/// over at once.
pub(crate) fn change_user(
    name: &str,
    role: Option<Role>,
    days: Option<u32>,
) -> Result<String, String> {
    if !Path::new("static-web").is_dir() {
        return Err("run this in ConnGuard's working directory".into());
    }
    let real = |path: &str| std::fs::canonicalize(path).ok();
    let pages = real("/var/lib/connguard/static-web");
    if pages.is_some() && pages == real("static-web") && real(".") != real("/var/lib/connguard") {
        // Where the program lies, a list from before 2027 may be left.
        return Err("the service keeps its users in /var/lib/connguard: run this there".into());
    }
    let owner = std::fs::metadata(".").map_err(|e| e.to_string())?.uid();
    // SAFETY: geteuid has no arguments and cannot fail.
    if owner != unsafe { libc::geteuid() } {
        // The service could not read a file of another user's.
        return Err("run this as the user ConnGuard runs as: sudo -u connguard …".into());
    }
    let until = days.map(|days| crate::guard::now() + u64::from(days) * 86_400);
    change_user_in(Path::new(USERS), name, role, until)
}

fn change_user_in(
    path: &Path,
    name: &str,
    role: Option<Role>,
    until: Option<u64>,
) -> Result<String, String> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"._@-".contains(&b);
    if name.is_empty() || name.len() > 64 || !name.bytes().all(plain) {
        return Err("a user name has up to 64 letters, digits and . _ @ -".into());
    }
    let mut all = users(path)?;
    let known = all.len();
    let old = all.iter().find(|user| user.name == name);
    let until = until.or(old.and_then(|user| user.until));
    if role.is_some() && until.is_some_and(|until| until <= crate::guard::now()) {
        return Err(format!(
            "the access of {name} has ended: name a role and days"
        ));
    }
    all.retain(|user| user.name != name);
    let answer = match role {
        Some(role) => {
            let mut secret = [0; 32];
            getrandom::fill(&mut secret).map_err(|e| e.to_string())?;
            let token = URL_SAFE_NO_PAD.encode(secret);
            all.push(User {
                name: name.to_owned(),
                role,
                token_sha256: digest(&token),
                until,
            });
            token
        }
        None if all.len() == known => return Err(format!("no user {name}")),
        None => format!("{name} removed"),
    };
    let json = serde_json::to_vec_pretty(&all).map_err(|e| e.to_string())?;
    replace_file(path, &json, 0o600).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(answer)
}

/// The address from `CONNGUARD_ADMIN_ADDR`; None: no web interface.
pub(crate) fn address(value: &str, in_front: bool) -> Result<Option<SocketAddr>, String> {
    if matches!(value, "" | "off") {
        return Ok(None);
    }
    let address: SocketAddr = value
        .parse()
        .map_err(|_| "CONNGUARD_ADMIN_ADDR must be off or like 127.0.0.1:944")?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err("CONNGUARD_ADMIN_ADDR must be a loopback address with a port".into());
    }
    if crate::drops::taken(address) {
        return Err("CONNGUARD_ADMIN_ADDR is the site's own".into());
    }
    // An own drop-in may still name it when WAF mode is turned off.
    Ok(in_front.then_some(address))
}

pub(crate) fn address_from_env(in_front: bool) -> Result<Option<SocketAddr>, String> {
    let value = std::env::var("CONNGUARD_ADMIN_ADDR").unwrap_or_default();
    address(&value, in_front)
}

#[derive(Clone)]
struct Admin {
    state: AppState,
    users: std::path::PathBuf,
    /// When each user was here last.
    seen: Arc<Mutex<HashMap<String, u64>>>,
}

/// Who did what, for the system's log.
fn log(user: &str, what: &str) {
    println!("web interface: {user}: {what}");
}

pub(crate) async fn serve(state: AppState, address: SocketAddr) {
    let listener = match tokio::net::TcpListener::bind(address).await {
        Ok(listener) => listener,
        Err(e) => return eprintln!("web interface: {address}: {e}"),
    };
    println!("🛠  web interface on http://{address}");
    let app = app(state, USERS.into());
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("web interface exited: {e}");
    }
}

fn app(state: AppState, users: std::path::PathBuf) -> Router {
    let admin = Admin {
        state,
        users,
        seen: Arc::default(),
    };
    let file = |kind, text: &'static str| get(async move || ([(header::CONTENT_TYPE, kind)], text));
    let api = Router::new()
        .route("/api/state", get(overview))
        .route("/api/events", get(events))
        .route("/api/try", post(try_rules))
        .route("/api/settings", put(save))
        .route("/api/history", get(history))
        .route("/api/history/{name}", get(version))
        .route("/metrics", get(metrics))
        .layer(middleware::from_fn_with_state(admin.clone(), signed_in))
        .with_state(admin);
    Router::new()
        .route(
            "/",
            file("text/html; charset=utf-8", include_str!("admin/index.html")),
        )
        .route(
            "/admin.js",
            file(
                "text/javascript; charset=utf-8",
                include_str!("admin/admin.js"),
            ),
        )
        .route(
            "/admin.css",
            file("text/css; charset=utf-8", include_str!("admin/admin.css")),
        )
        .merge(api)
        .layer(middleware::from_fn(own_name_only))
}

fn refused(status: StatusCode, error: impl Into<String>) -> Response {
    (status, Json(json!({"error": error.into()}))).into_response()
}

/// Also keeps out a web page whose host name was pointed at this address.
async fn own_name_only(req: Request, next: Next) -> Response {
    let host = crate::guard::authority(req.uri(), req.headers()).map(rules::host_name);
    let own = host.is_some_and(|host| {
        let ip = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>();
        host == "localhost" || ip.is_ok_and(|ip| ip.is_loopback())
    });
    if !own {
        return refused(
            StatusCode::MISDIRECTED_REQUEST,
            "open this page as http://localhost",
        );
    }
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    for (name, value) in [
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

async fn signed_in(State(admin): State<Admin>, mut req: Request, next: Next) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "));
    let Some(token) = token.map(|token| digest(token.trim())) else {
        return refused(StatusCode::UNAUTHORIZED, "sign in");
    };
    // Read each time, so that a removed user is out at once.
    let all = match users(&admin.users) {
        Ok(all) => all,
        Err(e) => return refused(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let now = crate::guard::now();
    let known = |user: &User| user.token_sha256 == token && user.until.is_none_or(|end| end > now);
    let Some(user) = all.into_iter().find(known) else {
        log("nobody", "refused: unknown or expired token");
        return refused(StatusCode::UNAUTHORIZED, "unknown token");
    };
    if user.role == Role::Metrics && req.uri().path() != "/metrics" {
        log(&user.name, "refused: may read /metrics only");
        return refused(StatusCode::FORBIDDEN, "this token is for /metrics only");
    }
    let before = {
        let mut seen = admin.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.insert(user.name.clone(), now)
    };
    if before.is_none_or(|at| at + 1800 < now) {
        log(&user.name, "signed in");
    }
    req.extensions_mut().insert(user);
    next.run(req).await
}

type Who = axum::Extension<User>;

impl Admin {
    fn waf(&self) -> &Waf {
        let waf = self.state.guard.waf.as_ref();
        waf.expect("started in front of a site only")
    }

    /// What rules rely on: when each was built, and whether a rule in use
    /// needs it.
    fn sources(&self, live: &Live) -> Vec<Value> {
        let needs = |network| rules::uses(&live.rules, |c| c.network.contains(&network));
        let source = |name: &str, at: Option<u64>, needed: bool| json!({"name": name, "at": at, "needed": needed});
        let (exits, fetched) = self.waf().tor.state();
        vec![
            source(
                "Countries",
                self.state.geo.built(),
                rules::uses(&live.rules, |c| !c.country.is_empty()),
            ),
            source(
                "Networks",
                self.state.asn.built(),
                rules::uses(&live.rules, |c| !c.asn.is_empty()) || needs(Network::Hosting),
            ),
            source(
                "Tor exits",
                (exits > 0).then_some(fetched),
                needs(Network::Tor),
            ),
        ]
    }

    fn overview(&self, user: &User) -> Value {
        let settings = &self.state.guard.settings;
        let live = settings.live();
        let events = &self.waf().events;
        events.sweep(crate::guard::now()); // counts up to this second
        let named = |counts: [u64; KINDS.len()]| -> Value {
            KINDS
                .iter()
                .zip(counts)
                .map(|((_, name), count)| (name.to_string(), count.into()))
                .collect::<serde_json::Map<_, _>>()
                .into()
        };
        let hours: Vec<Value> = events
            .hours()
            .into_iter()
            .map(|(hour, counts)| json!({"at": hour * 3600, "counts": named(counts)}))
            .collect();
        let hits: serde_json::Map<String, Value> = live
            .rules
            .iter()
            .map(|rule| (rule.name.clone(), json!(events.hits(&rule.name))))
            .collect();
        json!({
            "user": user.name,
            "role": user.role,
            "now": crate::guard::now(),
            "version": settings.version(&live),
            "settings": *live,
            "defaults": Live::default(),
            "countries": rules::COUNTRIES.split(' ').collect::<Vec<_>>(),
            "error": settings.error(),
            "unrecorded": settings.unrecorded(),
            "hours": hours,
            "hits": hits,
            "sources": self.sources(&live),
        })
    }
}

async fn overview(State(admin): State<Admin>, who: Who) -> Response {
    Json(admin.overview(&who)).into_response()
}

async fn events(
    State(admin): State<Admin>,
    who: Who,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let wanted = |name: &str| query.get(name).map(String::as_str).unwrap_or_default();
    let (text, kind) = (wanted("q").to_lowercase(), wanted("kind"));
    let found = admin.waf().events.list().into_iter().filter_map(|event| {
        let event = json!(event);
        let fits = |value: &Value| match value {
            Value::String(value) => value.to_lowercase().contains(&text),
            _ => false,
        };
        let fields = event.as_object()?;
        let all = kind.is_empty() || fields["kind"] == kind;
        // The list shows a network as AS64496.
        let network = text.strip_prefix("as").unwrap_or(&text) == fields["asn"].to_string();
        (all && (text.is_empty() || network || fields.values().any(fits))).then_some(event)
    });
    if wanted("format") == "jsonl" {
        log(&who.name, "exported the events");
        let lines: String = found.map(|event| format!("{event}\n")).collect();
        return ([(header::CONTENT_TYPE, "application/x-ndjson")], lines).into_response();
    }
    Json(found.take(500).collect::<Vec<_>>()).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Try {
    /// Not saved yet.
    settings: Live,
    ip: IpAddr,
    url: String,
    method: String,
    user_agent: String,
    /// Opens a page, unlike a script's or an app's request.
    navigation: bool,
    /// None: before the check.
    measured: Option<Vec<Network>>,
    /// In place of what the databases say.
    country: Option<String>,
}

/// What would happen to a request, without letting it happen. One at a time and
/// off the site's threads: many rules with many values take their time.
async fn try_rules(State(admin): State<Admin>, Json(asked): Json<Try>) -> Response {
    static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let one = ONE.lock().await;
    let runtime = tokio::runtime::Handle::current();
    let work = move || {
        let _one = one;
        runtime.block_on(tried(&admin, asked))
    };
    let done = tokio::task::spawn_blocking(work).await;
    done.unwrap_or_else(|e| refused(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn tried(admin: &Admin, asked: Try) -> Response {
    let invalid = |error: String| refused(StatusCode::UNPROCESSABLE_ENTITY, error);
    let live = asked.settings;
    if let Err(e) = rules::check(&live.rules) {
        return invalid(e);
    }
    let uri = asked.url.parse::<Uri>().ok();
    let Some((uri, host)) = uri.and_then(|uri| {
        let host = uri.host()?.to_owned();
        Some((uri, host))
    }) else {
        return invalid("the address needs a host, like https://shop.example/cart".into());
    };
    let mut headers = HeaderMap::new();
    let (Ok(ua), Ok(method)) = (
        HeaderValue::from_str(&asked.user_agent),
        Method::from_bytes(asked.method.as_bytes()),
    ) else {
        return invalid("no such User-Agent or method".into());
    };
    headers.insert(header::USER_AGENT, ua);
    let mode = if asked.navigation { "navigate" } else { "cors" };
    headers.insert("sec-fetch-mode", HeaderValue::from_static(mode));
    let ip = crate::web_service::canonical_ip(asked.ip);
    let now = crate::guard::now();
    let mut facts = admin
        .waf()
        .facts(
            &admin.state,
            &live,
            &method,
            &uri,
            &headers,
            &host,
            ip,
            None,
            now,
        )
        .await;
    let open_path = live.allows(&method, &uri);
    let measured = asked.measured.map(|found| rules::bits(&found));
    facts.measured = if open_path { Some(0) } else { measured }; // as `admit` does
    if let Some(country) = asked.country.filter(|country| !country.is_empty()) {
        if !rules::COUNTRIES.split(' ').any(|code| code == country) {
            return invalid(format!("{country:?} is no country code like GB"));
        }
        facts.country = country;
    }
    let trusted = live.allows_ip(ip);
    let outcome = match trusted {
        true => rules::Outcome::default(),
        false => rules::evaluate(&live.rules, &facts),
    };
    facts.measured = measured;
    let names = |rules: &[&Rule]| rules.iter().map(|r| r.name.clone()).collect::<Vec<_>>();
    Json(json!({
        "trusted": trusted,
        "open_path": open_path,
        "passed": names(&outcome.passed),
        "rule": outcome.decided.map(|rule| &rule.name),
        "action": outcome.decided.map(|rule| rule.action),
        "to": outcome.decided.and_then(|rule| rule.target(&facts)),
        "open": outcome.open,
        "networks": facts.networks(),
        "facts": facts,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Save {
    /// Of the settings the operator started from.
    version: String,
    note: String,
    settings: Value,
}

async fn save(State(admin): State<Admin>, who: Who, Json(asked): Json<Save>) -> Response {
    if who.role != Role::Admin {
        log(&who.name, "refused: viewers cannot change settings");
        return refused(StatusCode::FORBIDDEN, "viewers cannot change settings");
    }
    let guard = &admin.state.guard;
    let json = asked.settings.to_string();
    let note: String = asked.note.chars().take(500).collect();
    let saved = guard.settings.save(&json, &asked.version, &who.name, &note);
    // Also when it found a change of the file instead.
    guard.applied();
    match saved {
        Ok(()) => {
            log(&who.name, "changed the settings");
            Json(admin.overview(&who)).into_response()
        }
        Err(Unsaved::Outdated) => refused(
            StatusCode::CONFLICT,
            "the settings changed in the meantime: load them again",
        ),
        Err(Unsaved::Invalid(e)) => refused(StatusCode::UNPROCESSABLE_ENTITY, e),
        Err(Unsaved::Failed(e)) => refused(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn history(State(admin): State<Admin>) -> Response {
    let versions = admin.state.guard.settings.versions();
    let live = json!(*admin.state.guard.settings.live());
    let older = versions.iter().skip(1).map(|(_, v)| Some(&v.settings));
    let list: Vec<Value> = versions
        .iter()
        .zip(older.chain([None]))
        .map(|((name, version), before)| {
            let changes = before.map(|before| crate::gate::changes(before, &version.settings));
            json!({
                "name": name,
                "at": version.at,
                "by": version.by,
                "note": version.note,
                "changes": changes,
                "in_force": json!(version.settings) == live,
            })
        })
        .collect();
    Json(list).into_response()
}

async fn version(State(admin): State<Admin>, Param(name): Param<String>) -> Response {
    let versions = admin.state.guard.settings.versions();
    match versions.into_iter().find(|(known, _)| *known == name) {
        Some((_, version)) => Json(version.settings).into_response(),
        None => refused(StatusCode::NOT_FOUND, "no such version"),
    }
}

/// For Prometheus, with a viewer's token as its bearer token.
async fn metrics(State(admin): State<Admin>) -> Response {
    let events = &admin.waf().events;
    let settings = &admin.state.guard.settings;
    let live = settings.live();
    let quoted = |text: &str| {
        text.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    };
    let mut out = String::from("# TYPE connguard_requests_total counter\n");
    for ((_, name), count) in KINDS.iter().zip(events.totals()) {
        out += &format!("connguard_requests_total{{outcome=\"{name}\"}} {count}\n");
    }
    out += "# TYPE connguard_rule_hits_total counter\n";
    for rule in &live.rules {
        let (name, hits) = (quoted(&rule.name), events.hits(&rule.name).0);
        out += &format!("connguard_rule_hits_total{{rule=\"{name}\"}} {hits}\n");
    }
    out += "# TYPE connguard_source_timestamp_seconds gauge\n";
    for source in admin.sources(&live) {
        if let (Some(name), Some(at)) = (source["name"].as_str(), source["at"].as_u64()) {
            out += &format!("connguard_source_timestamp_seconds{{source=\"{name}\"}} {at}\n");
        }
    }
    let servers = || admin.waf().servers.state();
    out += "# TYPE connguard_upstream_up gauge\n";
    for (address, up, _) in servers() {
        let up = u8::from(up);
        out += &format!("connguard_upstream_up{{address=\"{address}\"}} {up}\n");
    }
    out += "# TYPE connguard_upstream_open_requests gauge\n";
    for (address, _, open) in servers() {
        out += &format!("connguard_upstream_open_requests{{address=\"{address}\"}} {open}\n");
    }
    for (name, kind, value) in [
        (
            "settings_refused",
            "gauge",
            settings.error().is_some().into(),
        ),
        (
            "settings_unrecorded",
            "gauge",
            settings.unrecorded().is_some().into(),
        ),
        ("events_lost_total", "counter", events.lost()),
    ] {
        out += &format!("# TYPE connguard_{name} {kind}\nconnguard_{name} {value}\n");
    }
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], out).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{drops::Drops, events::Kind, gate::Settings, guard::Guard};
    use axum::body::Body;
    use http_body_util::BodyExt;
    use std::sync::Arc;
    use tower::ServiceExt;

    struct Panel {
        app: Router,
        state: AppState,
        folder: std::path::PathBuf,
    }

    impl Drop for Panel {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }

    fn panel(name: &str) -> Panel {
        let folder = std::env::temp_dir().join(format!("admin-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("guard.json"), "{}").unwrap();
        let waf = Waf::new("http://127.0.0.1:1", b"key", Drops::default()).unwrap();
        let mut state = AppState::for_tests();
        let mut guard = Guard::of(waf, Live::default());
        guard.settings = Settings::open(folder.join("guard.json"));
        state.guard = Arc::new(guard);
        let app = app(state.clone(), folder.join(USERS));
        Panel { app, state, folder }
    }

    impl Panel {
        fn user(&self, name: &str, role: Option<Role>) -> String {
            change_user_in(&self.folder.join(USERS), name, role, None).unwrap()
        }

        async fn ask(
            &self,
            token: &str,
            method: &str,
            path: &str,
            body: Value,
        ) -> (StatusCode, Value) {
            let (status, text) = self.text(token, method, path, body, "localhost:944").await;
            (
                status,
                serde_json::from_str(&text).unwrap_or(Value::String(text)),
            )
        }

        async fn text(
            &self,
            token: &str,
            method: &str,
            path: &str,
            body: Value,
            host: &str,
        ) -> (StatusCode, String) {
            let req = Request::builder()
                .method(method)
                .uri(path)
                .header("host", host)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = self.app.clone().oneshot(req).await.unwrap();
            assert!(
                response.headers().contains_key("content-security-policy")
                    || response.status() == 421
            );
            assert!(!response.headers().contains_key("set-cookie"));
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8(body.to_vec()).unwrap())
        }
    }

    #[tokio::test]
    async fn only_a_user_gets_in_and_only_under_the_hosts_own_name() {
        let panel = panel("users");
        let get = |token: String, host: &'static str| {
            let panel = &panel;
            async move {
                panel
                    .text(&token, "GET", "/api/state", json!(null), host)
                    .await
                    .0
            }
        };
        assert_eq!(get(String::new(), "localhost").await, 401);
        let old = panel.user("anna", Some(Role::Admin));
        let new = panel.user("anna", Some(Role::Admin));
        assert_eq!(get(old, "localhost").await, 401, "replaced");
        assert_eq!(get(new.clone(), "127.0.0.1:944").await, 200);
        assert_eq!(get(new.clone(), "[::1]:944").await, 200);
        assert_eq!(get(new.clone(), "evil.example").await, 421);
        for path in ["/api/events", "/api/history", "/metrics"] {
            let (status, _) = panel.ask("x", "GET", path, json!(null)).await;
            assert_eq!(status, 401, "{path}");
        }
        for path in ["/", "/admin.js", "/admin.css"] {
            let (status, text) = panel.text("", "GET", path, json!(null), "localhost").await;
            assert!(status == 200 && !text.is_empty(), "{path}");
        }
        panel.user("anna", None);
        assert_eq!(get(new, "localhost").await, 401, "removed");
        let users = panel.folder.join(USERS);
        assert!(change_user_in(&users, "anna", None, None).is_err());
        assert!(change_user_in(&users, "a b", Some(Role::Viewer), None).is_err());
        let eve = |until| change_user_in(&users, "eve", Some(Role::Viewer), until);
        let until = crate::guard::now() + 60;
        let token = eve(Some(until)).unwrap();
        assert_eq!(get(token, "localhost").await, 200);
        // A new token does not outlive the old one, and an ended access stays so.
        let token = eve(None).unwrap();
        assert_eq!(get(token.clone(), "localhost").await, 200);
        let json = std::fs::read_to_string(&users).unwrap();
        assert!(json.contains(&until.to_string()));
        std::fs::write(&users, json.replace(&until.to_string(), "1")).unwrap();
        assert_eq!(get(token, "localhost").await, 401);
        assert!(eve(None).is_err());
        let scraper = panel.user("prometheus", Some(Role::Metrics));
        for (path, status) in [("/metrics", 200), ("/api/state", 403), ("/api/events", 403)] {
            assert_eq!(
                panel.ask(&scraper, "GET", path, json!(null)).await.0,
                status,
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn settings_are_changed_by_admins_and_every_change_is_kept() {
        let panel = panel("save");
        let admin = panel.user("anna", Some(Role::Admin));
        let viewer = panel.user("ben", Some(Role::Viewer));
        let (_, state) = panel.ask(&viewer, "GET", "/api/state", json!(null)).await;
        assert_eq!(state["role"], "viewer");
        assert_eq!(state["settings"]["rules"][0]["name"], "Search engines");
        let mut settings = state["settings"].clone();
        settings["pow"] = json!("always");
        settings["rules"] =
            json!([{"name": "geo", "when": {"country": ["KP"]}, "action": "block"}]);
        let body = |settings: &Value| json!({"version": state["version"], "note": "ticket 7", "settings": settings});
        let put = async |token: &str, settings: &Value| {
            panel
                .ask(token, "PUT", "/api/settings", body(settings))
                .await
        };
        assert_eq!(put(&viewer, &settings).await.0, 403);
        let (status, error) = put(
            &admin,
            &json!({"rules": [{"name": "x", "action": "allow"}]}),
        )
        .await;
        assert_eq!(status, 422);
        assert!(error["error"].as_str().unwrap().contains("allow needs"));
        let (status, saved) = put(&admin, &settings).await;
        assert_eq!(status, 200, "{saved}");
        assert_eq!(saved["settings"]["pow"], "always");
        assert_eq!(
            panel.state.guard.settings.live().rules[0].name,
            "geo",
            "at once"
        );
        assert_eq!(put(&admin, &settings).await.0, 409, "seen by nobody");

        let (_, history) = panel.ask(&viewer, "GET", "/api/history", json!(null)).await;
        assert_eq!(history[0]["by"], "anna");
        assert_eq!(history[0]["note"], "ticket 7");
        assert_eq!(
            history[0]["changes"],
            json!([
                "rule \"geo\" added",
                "rule \"Search engines\" removed",
                "pow: \"step-up\" → \"always\""
            ])
        );
        let first = format!("/api/history/{}", history[1]["name"].as_str().unwrap());
        let (_, old) = panel.ask(&viewer, "GET", &first, json!(null)).await;
        assert_eq!(old["pow"], "step-up");
        assert_eq!(
            panel
                .ask(&viewer, "GET", "/api/history/..", json!(null))
                .await
                .0,
            404
        );
        // A change of the file that a save finds has all its effects too.
        let guard = &panel.state.guard;
        let waf = guard.waf.as_ref().unwrap();
        waf.events.hit("gone", 1);
        std::fs::write(panel.folder.join("guard.json"), r#"{"pow": "off"}"#).unwrap();
        assert_eq!(put(&admin, &settings).await.0, 409);
        assert_eq!(guard.settings.live().pow, crate::gate::Pow::Off);
        assert!(guard.settings.changes().is_empty());
        assert_eq!(waf.events.hits("gone"), (0, 0));
    }

    #[tokio::test]
    async fn rules_can_be_tried_and_events_found() {
        let panel = panel("try");
        let token = panel.user("ben", Some(Role::Viewer));
        let ask = async |measured: Value, ip: &str| {
            let body = json!({
                "settings": {"allow_paths": ["/b"], "allow_nets": ["198.51.100.0/24"], "rules": [
                    {"name": "slow", "action": "limit", "per_minute": 1},
                    {"name": "vpn", "when": {"network": ["vpn"], "os": ["windows"]}, "action": "redirect", "to": "/no-vpn"}
                ]},
                "ip": ip, "url": "https://shop.example/a?b=1", "method": "GET", "navigation": true,
                "user_agent": "Mozilla/5.0 (Windows NT 10.0)", "measured": measured, "country": "FR"
            });
            panel.ask(&token, "POST", "/api/try", body).await
        };
        let (_, before) = ask(json!(null), "192.0.2.7").await;
        assert_eq!(
            (&before["open"], &before["rule"]),
            (&json!(true), &json!(null))
        );
        assert_eq!(before["passed"], json!(["slow"]));
        let (_, after) = ask(json!(["vpn"]), "192.0.2.7").await;
        assert_eq!(
            (&after["rule"], &after["to"]),
            (&json!("vpn"), &json!("/no-vpn"))
        );
        assert_eq!(after["facts"]["country"], "FR");
        assert_eq!(after["open_path"], false);
        let (_, trusted) = ask(json!(null), "198.51.100.7").await;
        assert_eq!(trusted["trusted"], true);
        assert_eq!(ask(json!(null), "nonsense").await.0, 422);

        let waf = panel.state.guard.waf.as_ref().unwrap();
        assert!(waf.events.list().is_empty(), "a try leaves nothing");
        let facts = crate::rules::facts_for_tests();
        let id = waf
            .events
            .note(Kind::Blocked, "geo \"a\"", "", &facts, crate::guard::now());
        waf.events
            .note(Kind::Limited, "slow", "", &facts, crate::guard::now());
        for (query, count) in [
            ("", 2),
            ("?kind=blocked", 1),
            ("?kind=blocked&q=slow", 0),
            ("?q=64496", 2),
            ("?q=AS64496", 2),
            ("?q=AS1", 0),
            ("?q=192.0.2", 2),
        ] {
            let (_, found) = panel
                .ask(&token, "GET", &format!("/api/events{query}"), json!(null))
                .await;
            assert_eq!(found.as_array().unwrap().len(), count, "{query}");
        }
        let (_, one) = panel
            .ask(
                &token,
                "GET",
                &format!("/api/events?q={id}&format=jsonl"),
                json!(null),
            )
            .await;
        assert_eq!(one["id"], json!(id));
        let (_, metrics) = panel.ask(&token, "GET", "/metrics", json!(null)).await;
        assert!(
            metrics
                .as_str()
                .unwrap()
                .contains("connguard_requests_total{outcome=\"blocked\"} 1\n")
        );
    }

    #[test]
    fn it_listens_on_loopback_and_in_front_of_a_site_only() {
        assert_eq!(address("", false), Ok(None));
        assert_eq!(address("off", true), Ok(None));
        assert!(address("127.0.0.1:944", true).unwrap().is_some());
        assert!(address("[::1]:944", true).unwrap().is_some());
        for taken in ["127.0.0.1:443", "127.0.0.2:80", "[::1]:8443", "127.0.0.1:0"] {
            assert!(address(taken, true).is_err(), "{taken}");
        }
        for value in ["0.0.0.0:944", "203.0.113.7:944", "944"] {
            assert!(address(value, true).is_err(), "{value}");
        }
        assert_eq!(address("127.0.0.1:944", false), Ok(None));
    }
}
