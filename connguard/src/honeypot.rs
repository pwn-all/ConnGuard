//! Server-verified decoy images ("honeypot tiles") on the `/` page.
//!
//! Each page load gets a random token and its own random set of decoys, all
//! served as tiny generated noise BMPs (2–3 KB) at `/h/<token>/<n>.bmp`. The
//! tile number `n` is shuffled across roles, so a URL says nothing about what
//! its tile is for; only the page's layout does:
//!
//! * **eager** `<img>`: every browser fetches it while parsing the HTML;
//! * **lazy, in view** (two or three): `loading="lazy"` in a fixed 1 px box
//!   that is always inside the viewport, fetched only after the engine laid
//!   the page out;
//! * **lazy trap** (one): `loading="lazy"`, clipped tens of thousands of
//!   pixels away inside an absolute 1 px `overflow:hidden` box. No scrolling
//!   and no viewport size brings it into view, so a browser running scripts
//!   never requests it. A client that does fetched the HTML's image list
//!   without rendering it, or forced every lazy image to load;
//! * **CSS beacons**: `background-image` behind `@media (pointer: …)` and a
//!   phone-sized `device-width` query. The CSS engine itself tells the server
//!   the primary input type and the screen class; a script cannot override
//!   that the way it can override `navigator.maxTouchPoints` or `screen.width`.
//!
//! Every lazy image has the same tag in the same kind of wrapper. Its box's
//! `position` and its own `margin-top` each come from two competing rules,
//! one with the in-view value and one with the trap's, and the cascade picks
//! the winner: by source order, by specificity, or by `!important`, chosen per
//! tile and shuffled with the other rules. Reading the rules in any one fixed
//! way misplaces a lazy image on most pages: placing them takes a CSS engine.
//!
//! Fetches are recorded here against the token, bound to the client IP, and
//! read back by `/me` as an [`HpSummary`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

/// Images per page, one of them the lazy trap.
const MIN_IMAGES: u64 = 4;
const MAX_IMAGES: u64 = 6;
/// Every decoy URL a page can carry: the images plus one beacon per [`Media`].
pub(crate) const MAX_TILES: u8 = MAX_IMAGES as u8 + Media::ALL.len() as u8;

pub(crate) const MAX_HP_ENTRIES: usize = 40_000;
/// A page this young may not have asked for its first decoy yet.
const FIRST_REQUEST: Duration = Duration::from_secs(10);
/// A page token stays readable this long after its last use: live re-scoring
/// keeps an open page's token alive...
const TOKEN_TTL_SECS: u64 = 600;
/// ...but never longer than this after the page was served.
const TOKEN_MAX_LIFETIME_SECS: u64 = 1800;
/// Verdict requests (`/me`, `/api/fp/observation`) one page token may make:
/// the first scan, the v21 observation, up to six live updates, and retries.
pub(crate) const MAX_POSTS_PER_TOKEN: u16 = 12;
/// A page with no report this long after it was served gets a server-only
/// verdict. A visible page's probe asks for its verdict within seconds on
/// most paths, but on a slow one its `/ws` rounds alone may take up to 24 s
/// after each connection opens: such a report comes late and is counted
/// (`capture_stats` `pages_late`).
pub(crate) const REPORT_DEADLINE: Duration = Duration::from_secs(30);
/// Pages waiting for their report at once: past it a page is not watched.
const MAX_WATCHED: usize = 4_096;

/// What a tile is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Eager,
    LazyInView,
    LazyTrap,
    Css(Media),
}

/// The media query that makes a CSS beacon fetch its background image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Media {
    Coarse,
    Fine,
    NoPointer,
    SmallScreen,
}

impl Media {
    const ALL: [Media; 4] = [
        Media::Coarse,
        Media::Fine,
        Media::NoPointer,
        Media::SmallScreen,
    ];

    fn query(self) -> &'static str {
        match self {
            Media::Coarse => "(pointer: coarse)",
            Media::Fine => "(pointer: fine)",
            Media::NoPointer => "(pointer: none)",
            // The short side of a phone in either orientation (iPhones are
            // 320–440 CSS px, tablets start at 600).
            Media::SmallScreen => "(max-device-width: 500px), (max-device-height: 500px)",
        }
    }

    fn pointer(self) -> Option<&'static str> {
        match self {
            Media::Coarse => Some("coarse"),
            Media::Fine => Some("fine"),
            Media::NoPointer => Some("none"),
            Media::SmallScreen => None,
        }
    }
}

impl Role {
    /// One-letter tag for the request-order telemetry.
    fn tag(self) -> char {
        match self {
            Role::Eager => 'e',
            Role::LazyInView => 'l',
            Role::LazyTrap => 't',
            Role::Css(Media::Coarse) => 'c',
            Role::Css(Media::Fine) => 'f',
            Role::Css(Media::NoPointer) => 'n',
            Role::Css(Media::SmallScreen) => 's',
        }
    }
}

/// SplitMix64: enough to shuffle decoys and paint noise; the token itself
/// comes from the OS CSPRNG. Its output step inverts, so a seed whose outputs
/// a client receives whole (a tile's noise) must not also plan the decoys.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The page's decoys in tile order (`roles[n - 1]` is tile `n`): 4–6 images
/// (one trap, two or three lazy-in-view, one or two eager) and the four
/// beacons. With three or four lazy images, guessing which one is the trap
/// fails on two pages in three or more.
fn plan(seed: u64) -> Vec<Role> {
    let mut rng = Rng(seed);
    let images = MIN_IMAGES + rng.below(MAX_IMAGES - MIN_IMAGES + 1);
    // Only five images leave a choice: 3 in view + 1 eager, or 2 + 2.
    let eager = match images {
        4 => 1,
        5 => 1 + rng.below(2),
        _ => 2,
    };
    let mut roles = vec![Role::LazyTrap];
    roles.extend((0..images - 1 - eager).map(|_| Role::LazyInView));
    roles.extend((0..eager).map(|_| Role::Eager));
    roles.extend(Media::ALL.map(Role::Css));
    for i in (1..roles.len()).rev() {
        roles.swap(i, rng.below(i as u64 + 1) as usize);
    }
    roles
}

/// A 24-bit noise BMP of 2–3 KB, regenerated from the page's noise seed on
/// each request rather than stored.
fn tile_bmp(noise: u64, n: u8) -> Vec<u8> {
    let mut rng = Rng(noise ^ u64::from(n).wrapping_mul(0xA24B_AED4_963E_E407));
    let width = 16 + rng.below(17) as u32;
    let stride = (width * 3).div_ceil(4) * 4;
    let min_h = (2048 - 54_u32).div_ceil(stride);
    let max_h = (3072 - 54) / stride;
    let height = min_h + rng.below(u64::from(max_h - min_h + 1)) as u32;
    let pixels = stride * height;
    let size = 54 + pixels;

    let mut out = Vec::with_capacity(size as usize + 8);
    out.extend_from_slice(b"BM");
    for v in [size, 0, 54, 40, width, height] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&1u16.to_le_bytes()); // planes
    out.extend_from_slice(&24u16.to_le_bytes()); // bits per pixel
    for v in [0, pixels, 2835, 2835, 0, 0] {
        out.extend_from_slice(&v.to_le_bytes()); // BI_RGB, 72 dpi, no palette
    }
    while out.len() < size as usize {
        out.extend_from_slice(&rng.next().to_le_bytes());
    }
    out.truncate(size as usize);
    out
}

/// The decoys' markup, placed inside `#cg-assets`: a `<style>` with per-page
/// class names, then the tiles in tile order. The CSS cascade, not the markup,
/// decides which lazy image can ever be seen.
fn markup(token: &str, seed: u64, roles: &[Role]) -> String {
    let mut rng = Rng(!seed);
    let lazy = roles
        .iter()
        .filter(|r| matches!(r, Role::LazyInView | Role::LazyTrap))
        .count();
    let mut names: Vec<String> = Vec::new();
    while names.len() < 2 + Media::ALL.len() + lazy {
        let name = format!(
            "{}{:04x}",
            char::from(b'a' + rng.below(26) as u8),
            rng.below(0x1_0000)
        );
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let (hide, lazy_box) = (&names[0], &names[1]);
    let offset = 40_000 + rng.below(20_000);
    // Rules in groups whose order must hold: a single rule, or a pair as
    // `cascade_pairs` orders it.
    let mut rules: Vec<Vec<String>> = vec![
        vec![format!(
            ".{hide}{{position:absolute;left:-9999px;top:0;width:1px;height:1px;opacity:0;pointer-events:none}}"
        )],
        vec![format!(
            ".{lazy_box}{{left:0;top:0;width:1px;height:1px;overflow:hidden;opacity:0;pointer-events:none;z-index:-1}}"
        )],
        vec![format!(".{lazy_box} img{{display:block}}")],
    ];
    let mut body = String::new();
    let mut tile_classes = names[2 + Media::ALL.len()..].iter();
    for (i, role) in roles.iter().enumerate() {
        let url = format!("/h/{token}/{}.bmp", i + 1);
        match role {
            Role::Eager => body += &format!("<i class=\"{hide}\"><img alt=\"\" src=\"{url}\"></i>"),
            Role::LazyInView | Role::LazyTrap => {
                let tile = tile_classes.next().expect("a class per lazy tile");
                let far_margin = format!("margin-top:{offset}px");
                let in_view = ["position:fixed", "margin-top:0"];
                let far = ["position:absolute", far_margin.as_str()];
                let (win, lose) = if *role == Role::LazyInView {
                    (in_view, far)
                } else {
                    (far, in_view)
                };
                rules.extend(cascade_pairs(&mut rng, lazy_box, tile, win, lose));
                body += &format!(
                    "<i class=\"{lazy_box} {tile}\"><img alt=\"\" loading=\"lazy\" width=\"16\" height=\"16\" src=\"{url}\"></i>"
                );
            }
            Role::Css(media) => {
                let beacon = &names[2 + Media::ALL.iter().position(|m| m == media).unwrap_or(0)];
                rules.push(vec![format!(
                    "@media {}{{.{beacon}{{background-image:url({url})}}}}",
                    media.query()
                )]);
                body += &format!("<i class=\"{hide} {beacon}\"></i>");
            }
        }
    }
    // A uniformly random interleaving that keeps each group's order.
    let mut css = String::new();
    while let left @ 1.. = rules.iter().map(Vec::len).sum::<usize>() {
        let mut pick = rng.below(left as u64) as usize;
        let group = rules
            .iter_mut()
            .find(|g| {
                let here = pick < g.len();
                pick = pick.saturating_sub(g.len());
                here
            })
            .expect("pick < rules left");
        css += &group.remove(0);
    }
    format!("<style>{css}</style>{body}")
}

/// The two rule pairs that place one lazy tile: `position` on its box and
/// `margin-top` on its image, `win` holding the role's values and `lose` the
/// other role's. One way of winning per tile, the same for both pairs.
fn cascade_pairs(
    rng: &mut Rng,
    lazy_box: &str,
    tile: &str,
    win: [&str; 2],
    lose: [&str; 2],
) -> [Vec<String>; 2] {
    let way = rng.below(3);
    let mut pairs = [Vec::new(), Vec::new()];
    for (i, pair) in pairs.iter_mut().enumerate() {
        // The element's own box, or its image through either combinator.
        let [img1, img2] = match (i, rng.below(2)) {
            (0, _) => ["", ""],
            (_, 0) => [" img", ">img"],
            _ => [">img", " img"],
        };
        *pair = match way {
            // Source order: equal specificity, the loser first.
            0 => vec![
                format!(".{tile}{img1}{{{}}}", lose[i]),
                format!(".{tile}{img2}{{{}}}", win[i]),
            ],
            // Specificity: the winner first, with a more specific selector.
            1 => {
                let strong = [
                    format!("i.{tile}"),
                    format!(".{lazy_box}.{tile}"),
                    format!("i.{lazy_box}.{tile}"),
                ];
                vec![
                    format!("{}{img1}{{{}}}", strong[rng.below(3) as usize], win[i]),
                    format!(".{tile}{img2}{{{}}}", lose[i]),
                ]
            }
            // `!important`: the winner first, the loser more specific.
            _ => vec![
                format!(".{tile}{img1}{{{}!important}}", win[i]),
                format!("i.{lazy_box}.{tile}{img2}{{{}}}", lose[i]),
            ],
        };
    }
    pairs
}

/// Whether a verdict request may use its page token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admission {
    Admitted,
    /// The token spent its request budget.
    OverBudget,
    /// Unknown, expired, or minted for another address.
    Unknown,
}

/// What one page load's client fetched, in the form `/me` scores it.
#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct HpSummary {
    /// Delivered tiles a rendering browser must fetch: the eager ones, plus
    /// the lazy-in-view ones unless the page loaded while hidden.
    pub loaded: u8,
    pub total: u8,
    /// The never-visible lazy image was requested.
    pub trap: bool,
    /// Every lazy-in-view image was requested, the page hidden or not: the
    /// client resolved the decoy CSS as a layout engine does. Requested, not
    /// delivered, so one still in flight when `/me` leaves counts.
    pub in_view: bool,
    /// More than one of the mutually exclusive `pointer` beacons was requested.
    pub css_conflict: bool,
    /// ...and each of them by a request without `Sec-Fetch-Dest`, as an
    /// extension's fetches arrive where the UA sends no Fetch Metadata.
    pub css_conflict_unlabelled: bool,
    /// `"coarse" | "fine" | "none"`, when exactly one pointer beacon fired.
    pub css_pointer: Option<&'static str>,
    /// The phone-sized screen beacon fired. `None` unless a single pointer
    /// beacon shows the CSS engine evaluated the page's media queries.
    pub css_small_screen: Option<bool>,
    /// Request order as `<role>@<ms after the page was issued>`, e.g.
    /// `e@41 e@42 f@60 l@150`. Telemetry only, not scored.
    pub order: String,
    /// `/me` verdicts admitted for this page token, the current one included
    /// (`Honeypot::admit_verdict`). Decision log only.
    pub verdicts: u8,
    /// Where the page's WebRTC traffic left from over each IP version, as the
    /// TURN endpoint saw it (see [`crate::turn`]).
    pub udp_egress_v4: Option<Ipv4Addr>,
    pub udp_egress_v6: Option<Ipv6Addr>,
}

impl HpSummary {
    /// No page load on record for this request (unknown, foreign or expired
    /// token, or no page at all): scored like a page none of whose images
    /// arrived, so a forged token can't opt out of the image check.
    fn unseen() -> Self {
        HpSummary {
            total: 1,
            ..HpSummary::default()
        }
    }
}

/// One scorer's verdict on a page load, kept until the other scorer's arrives
/// and both are logged as one `verdict_pair` line: static codes and integers.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct VerdictBrief {
    pub score: u32,
    pub action: &'static str,
    pub anonymity: u32,
    pub protocol: &'static str,
    pub codes: Vec<&'static str>,
    /// The scorer's own `key=value` parts.
    pub detail: String,
    /// Scored for a request from the address the page was served to.
    pub page_ip: bool,
}

/// Which scorer a [`VerdictBrief`] came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scorer {
    Me,
    V21,
}

struct HpRec {
    ts: u64,
    /// Last admitted verdict request (epoch secs); 0 before the first.
    touched: u64,
    posts: u16,
    /// Admitted `/me` requests, the share of `posts` that were verdicts.
    me_posts: u8,
    issued: Instant,
    ip: IpAddr,
    h3_seen: bool,
    /// Paints the tiles: its own CSPRNG draw, not the seed that planned the
    /// roles (see [`Rng`]).
    noise: u64,
    roles: Vec<Role>,
    /// Bitmask of tiles an image load delivered: bit `n-1` ⇒ tile `n` was sent
    /// in full. A per-tile mask, not a counter, so refetching one tile N times
    /// can't fake N distinct tiles.
    mask: u16,
    /// When an image load first requested each tile, in ms after the page was
    /// issued.
    requested_ms: Vec<Option<u32>>,
    /// The same two for a script's fetches ([`DecoyFetch::Script`]).
    script_mask: u16,
    script_ms: Vec<Option<u32>>,
    /// Tiles an image load without `Sec-Fetch-Dest` requested.
    unlabelled: u16,
    /// First address per IP version an authenticated WebRTC Allocate for this
    /// page came from.
    udp_egress_v4: Option<Ipv4Addr>,
    udp_egress_v6: Option<Ipv6Addr>,
    /// The first `/me` and v21 verdicts on this page, until both are logged.
    verdicts: [Option<Box<VerdictBrief>>; 2],
    paired: bool,
    /// The page's server-only verdict was logged and no report came since.
    unreported: bool,
    /// A decoy request or a report named this page, from any address: the
    /// page's own decoys and scan may leave from another one than the page
    /// (Firefox fetches the page over TCP and the rest over QUIC, which a
    /// dual-stack or carrier-NAT path may send from elsewhere). No address is
    /// kept. Shared with the check that waits for the page ([`Honeypot::hold`]).
    asked: Arc<AtomicBool>,
    /// Kept until [`Honeypot::forget`] or its age ends it.
    held: bool,
    /// A navigation to `/me` was judged against this page
    /// ([`Honeypot::judge_navigation`]).
    navigation_judged: bool,
}

impl HpRec {
    fn fresh(&self, ip: IpAddr) -> bool {
        let now = now_epoch_secs();
        crate::web_service::canonical_ip(self.ip) == crate::web_service::canonical_ip(ip)
            && !self.expired(now)
    }

    fn expired(&self, now: u64) -> bool {
        now.saturating_sub(self.ts.max(self.touched)) > TOKEN_TTL_SECS
            || now.saturating_sub(self.ts) > TOKEN_MAX_LIFETIME_SECS
    }

    fn summarize(&self, page_hidden: bool) -> HpSummary {
        let mut s = HpSummary {
            udp_egress_v4: self.udp_egress_v4,
            udp_egress_v6: self.udp_egress_v6,
            verdicts: self.me_posts,
            in_view: true,
            ..HpSummary::default()
        };
        let mut pointers = Vec::new();
        let mut unlabelled = true;
        let mut small = false;
        let mut seen = Vec::new();
        // Beside the page's image loads a script's fetch is no decoy hit (Dark
        // Reader's of every beacon), except of the trap: no known extension
        // fetches it, and a client fetching every `<img>` by script has not
        // picked it out of the cascade. On a page with no image load at all no
        // browser stands beside the script: every fetch counts, as a scanner's
        // that sends the `fetch()` tuple on every request.
        let images = self.mask != 0 || self.requested_ms.iter().any(Option::is_some);
        for (i, role) in self.roles.iter().enumerate() {
            let script = !images || *role == Role::LazyTrap;
            let mask = if script {
                self.mask | self.script_mask
            } else {
                self.mask
            };
            let delivered = mask & (1 << i) != 0;
            let required = match role {
                Role::Eager => true,
                // Chrome 133+ defers lazy images in a hidden page until it is
                // shown.
                Role::LazyInView => !page_hidden,
                _ => false,
            };
            if required {
                s.total += 1;
                s.loaded += u8::from(delivered);
            }
            let first = [self.requested_ms[i], self.script_ms[i].filter(|_| script)]
                .into_iter()
                .flatten()
                .min();
            let requested = delivered || first.is_some();
            match role {
                Role::LazyTrap => s.trap |= requested,
                Role::LazyInView => s.in_view &= requested,
                Role::Css(Media::SmallScreen) => small |= requested,
                Role::Css(media) if requested => {
                    pointers.extend(media.pointer());
                    unlabelled &= self.unlabelled & (1 << i) != 0;
                }
                _ => {}
            }
            if let Some(ms) = first {
                seen.push((ms, role.tag()));
            }
        }
        s.css_conflict = pointers.len() > 1;
        s.css_conflict_unlabelled = s.css_conflict && unlabelled;
        if let [pointer] = pointers[..] {
            s.css_pointer = Some(pointer);
            s.css_small_screen = Some(small);
        }
        seen.sort_unstable();
        s.order = seen
            .iter()
            .map(|(ms, tag)| format!("{tag}@{ms}"))
            .collect::<Vec<_>>()
            .join(" ");
        s
    }
}

/// A served page waiting for its probe's report: the page request's server
/// signals, until the report comes or [`REPORT_DEADLINE`] passes.
struct Watched {
    issued: Instant,
    ip: IpAddr,
    server: Box<crate::bot_score::ServerSignals>,
    prefetch: bool,
}

/// A page whose probe did not report in time ([`Honeypot::take_unreported`]).
pub(crate) struct Unreported {
    pub token: String,
    pub server: crate::bot_score::ServerSignals,
    pub prefetch: bool,
    /// What the page fetched by the deadline.
    pub decoys: HpSummary,
}

/// Decoy tracking for every live page token. Kept **server-side**, so a client
/// can't fake it by lying in its `/me` payload.
#[derive(Default)]
pub(crate) struct Honeypot {
    by_token: dashmap::DashMap<String, HpRec>,
    by_ip: dashmap::DashMap<IpAddr, String>,
    watched: dashmap::DashMap<String, Watched>,
    evicting: std::sync::Mutex<()>,
}

impl Honeypot {
    /// [`Honeypot::issue_page`] without the markup.
    #[cfg(test)]
    pub(crate) fn issue(&self, ip: IpAddr) -> String {
        self.issue_page(ip).0
    }

    /// Mint a fresh page token, plan its decoys and bind it to the client IP.
    /// Returns the token and the decoy markup for that page.
    pub(crate) fn issue_page(&self, ip: IpAddr) -> (String, String) {
        // A dual-stack TCP listener may report ::ffff:a.b.c.d while QUIC
        // reports a.b.c.d. They are the same peer and must share token state.
        let ip = crate::web_service::canonical_ip(ip);
        self.make_room();
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).expect("OS CSPRNG unavailable for honeypot token");
        let token = hex::encode(&random[..16]);
        let word = |at: usize| {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&random[at..at + 8]);
            u64::from_le_bytes(bytes)
        };
        let (seed, noise) = (word(16), word(24));
        let roles = plan(seed);
        let html = markup(&token, seed, &roles);
        self.by_token.insert(
            token.clone(),
            HpRec {
                ts: now_epoch_secs(),
                touched: 0,
                posts: 0,
                me_posts: 0,
                issued: Instant::now(),
                ip,
                h3_seen: false,
                noise,
                requested_ms: vec![None; roles.len()],
                script_ms: vec![None; roles.len()],
                roles,
                mask: 0,
                script_mask: 0,
                unlabelled: 0,
                udp_egress_v4: None,
                udp_egress_v6: None,
                verdicts: [None, None],
                paired: false,
                unreported: false,
                asked: Arc::default(),
                held: false,
                navigation_judged: false,
            },
        );
        self.by_ip.insert(ip, token.clone());
        (token, html)
    }

    /// Keeps the cap even if all entries are active by evicting a tenth of the
    /// page tokens, those nothing was asked for and the oldest first, held ones
    /// last: one scan pays for that many page loads. Loads racing a scan do not
    /// start another.
    fn make_room(&self) {
        let full = || self.by_token.len() >= MAX_HP_ENTRIES;
        if !full() {
            return;
        }
        let Ok(_scan) = self.evicting.try_lock() else {
            return;
        };
        if full() {
            self.sweep();
        }
        if !full() {
            return;
        }
        let mut pages: Vec<_> = self
            .by_token
            .iter()
            .map(|page| {
                let in_use =
                    page.asked.load(Ordering::Relaxed) || page.issued.elapsed() < FIRST_REQUEST;
                (page.held, in_use, page.issued, page.key().clone())
            })
            .collect();
        pages.sort_unstable();
        for (.., token) in pages.iter().take(MAX_HP_ENTRIES / 10) {
            self.by_token.remove(token);
        }
        self.by_ip
            .retain(|_, token| self.by_token.contains_key(token.as_str()));
    }

    /// The page of `token` waits for its check: others make room before it does.
    /// Returns whether anything was asked for in its name, which it keeps up.
    pub(crate) fn hold(&self, token: &str) -> Arc<AtomicBool> {
        self.by_token
            .get_mut(token)
            .map(|mut page| {
                page.held = true;
                page.asked.clone()
            })
            .unwrap_or_default()
    }

    /// Drop the record of a page that can no longer be completed.
    pub(crate) fn forget(&self, token: &str) {
        if let Some((_, page)) = self.by_token.remove(token) {
            self.by_ip.remove_if(&page.ip, |_, last| last == token);
        }
    }

    /// The page of `token` was served over HTTP/3: a report that echoes the
    /// token read it there, whichever transport the report took.
    pub(crate) fn served_over_h3(&self, token: &str) {
        if let Some(mut r) = self.by_token.get_mut(token) {
            r.h3_seen = true;
        }
    }

    /// Keep the page request's server signals until `token`'s probe reports.
    /// False when [`MAX_WATCHED`] pages are waiting already.
    pub(crate) fn watch(
        &self,
        token: &str,
        ip: IpAddr,
        server: crate::bot_score::ServerSignals,
        prefetch: bool,
    ) -> bool {
        // Page loads racing this check may pass it together: a few over the
        // cap, still bounded.
        if self.watched.len() >= MAX_WATCHED {
            return false;
        }
        self.watched.insert(
            token.to_owned(),
            Watched {
                issued: Instant::now(),
                ip,
                server: Box::new(server),
                prefetch,
            },
        );
        true
    }

    /// A report (`/me` or the v21 observation) named `token`, from any
    /// address: the page needs no server-only verdict. True for the first
    /// report after its server-only verdict was logged.
    pub(crate) fn note_report(&self, token: &str) -> bool {
        if self.watched.remove(token).is_some() {
            return false;
        }
        self.by_token
            .get_mut(token)
            .is_some_and(|mut r| std::mem::take(&mut r.unreported))
    }

    /// The watched pages served [`REPORT_DEADLINE`] or longer before `now`
    /// without a report, each taken once, with what each fetched by then.
    pub(crate) fn take_unreported(&self, now: Instant) -> Vec<Unreported> {
        let due: Vec<String> = self
            .watched
            .iter()
            .filter(|w| now.saturating_duration_since(w.issued) >= REPORT_DEADLINE)
            .map(|w| w.key().clone())
            .collect();
        due.into_iter()
            .filter_map(|token| {
                // Marked while the watched entry is still held, so a report
                // racing the sweep either drops the entry first or finds the
                // mark and counts as late (`note_report` never holds both).
                let mut decoys = HpSummary::unseen();
                let (token, w) = self.watched.remove_if(&token, |key, w| {
                    if let Some(mut r) = self.by_token.get_mut(key)
                        && r.fresh(w.ip)
                    {
                        r.unreported = true;
                        decoys = r.summarize(false);
                    }
                    true
                })?;
                Some(Unreported {
                    token,
                    server: *w.server,
                    prefetch: w.prefetch,
                    decoys,
                })
            })
            .collect()
    }

    /// Drop expired page records, and both indexes together, so by_ip can't
    /// grow forever under public traffic. Runs every minute (and at the cap),
    /// so a record lives no longer than its TTL says, traffic or not.
    pub(crate) fn sweep(&self) {
        let now = now_epoch_secs();
        self.by_token.retain(|_, r| !r.expired(now));
        self.by_ip
            .retain(|_, token| self.by_token.contains_key(token.as_str()));
    }

    /// Keep `scorer`'s verdict on `token`'s page, the first one only, and
    /// once both scorers answered return the page's address and both
    /// verdicts, once per page. Keyed by the token alone, so a request from
    /// another address (the visitor's network changed) still pairs and is
    /// marked `page_ip: false`.
    pub(crate) fn pair_verdict(
        &self,
        token: &str,
        ip: IpAddr,
        scorer: Scorer,
        brief: VerdictBrief,
    ) -> Option<(IpAddr, VerdictBrief, VerdictBrief)> {
        let mut r = self.by_token.get_mut(token)?;
        if r.paired || r.expired(now_epoch_secs()) {
            return None;
        }
        let page_ip =
            crate::web_service::canonical_ip(ip) == crate::web_service::canonical_ip(r.ip);
        r.verdicts[scorer as usize]
            .get_or_insert_with(|| Box::new(VerdictBrief { page_ip, ..brief }));
        if r.verdicts.iter().any(Option::is_none) {
            return None;
        }
        r.paired = true;
        let [me, v21] = std::mem::take(&mut r.verdicts);
        Some((r.ip, *me?, *v21?))
    }

    /// Both verdict slots of `token`'s page and whether it was paired.
    #[cfg(test)]
    pub(crate) fn verdict_slots(
        &self,
        token: &str,
    ) -> Option<(Option<VerdictBrief>, Option<VerdictBrief>, bool)> {
        self.by_token.get(token).map(|r| {
            let [me, v21] = r.verdicts.clone();
            (me.map(|b| *b), v21.map(|b| *b), r.paired)
        })
    }

    /// The bytes of tile `n` behind `token`, or `None` for an unknown token or
    /// tile. Served to any address: only the page's own IP is recorded.
    pub(crate) fn tile(&self, token: &str, n: u8) -> Option<Vec<u8>> {
        let r = self.by_token.get(token)?;
        (1..=r.roles.len())
            .contains(&usize::from(n))
            .then(|| tile_bmp(r.noise, n))
    }

    /// Note when tile `n` was first requested, delivered in full or not, by
    /// an image load or by a script ([`DecoyFetch`]). The trap and the CSS
    /// beacons count from the request: asking for them at all is the evidence.
    pub(crate) fn record_request(&self, token: &str, n: u8, ip: IpAddr, fetch: DecoyFetch) {
        if let Some(mut r) = self.by_token.get_mut(token)
            && !r.expired(now_epoch_secs())
        {
            r.asked.store(true, Ordering::Relaxed);
            if !r.fresh(ip) || !(1..=r.roles.len()).contains(&usize::from(n)) {
                return;
            }
            let r = &mut *r;
            let ms = r.issued.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
            let first = match fetch {
                DecoyFetch::Script => &mut r.script_ms,
                DecoyFetch::Image | DecoyFetch::Unlabelled => &mut r.requested_ms,
            };
            first[usize::from(n) - 1].get_or_insert(ms);
            if fetch == DecoyFetch::Unlabelled {
                r.unlabelled |= 1 << (n - 1);
            }
        }
    }

    /// Record that tile `n` behind `token` was delivered in full. Sets that
    /// tile's bit for an image load or for a script ([`DecoyFetch`]), so
    /// refetching one tile repeatedly still counts once. Returns whether the
    /// delivery was the page's own (its address, one of its tiles), refetches
    /// included: only those join the page's request-timing series.
    pub(crate) fn record_fetch(
        &self,
        token: &str,
        n: u8,
        ip: IpAddr,
        via_h3: bool,
        fetch: DecoyFetch,
    ) -> bool {
        if let Some(mut r) = self.by_token.get_mut(token)
            && r.fresh(ip)
            && (1..=r.roles.len()).contains(&usize::from(n))
        {
            if fetch == DecoyFetch::Script {
                r.script_mask |= 1 << (n - 1);
            } else {
                r.mask |= 1 << (n - 1);
            }
            r.h3_seen |= via_h3;
            return true;
        }
        false
    }

    /// Record where the page's WebRTC traffic left from. Not bound to the page's
    /// IP: a different address is exactly what this measures. One slot per IP
    /// version, as the page asks the endpoint over both, and the first address
    /// in each sticks, so a later request cannot overwrite it. The dual-stack
    /// socket reports IPv4 as `::ffff:a.b.c.d`.
    pub(crate) fn record_udp_egress(&self, token: &str, ip: IpAddr) {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        if let Some(mut r) = self.by_token.get_mut(token)
            && !r.expired(now_epoch_secs())
        {
            match ip {
                IpAddr::V4(v4) => {
                    r.udp_egress_v4.get_or_insert(v4);
                }
                IpAddr::V6(v6) => {
                    r.udp_egress_v6.get_or_insert(v6);
                }
            }
        }
    }

    /// Admit one verdict request for `token`, keeping an open page's token
    /// alive for live re-scoring and capping how many requests it may make.
    pub(crate) fn admit_post(&self, token: &str, ip: IpAddr) -> Admission {
        self.admit(token, ip, false)
    }

    /// [`Honeypot::admit_post`] for a `/me` request, which also counts it, so
    /// the decision log tells a page's first verdict from its re-POSTs by the
    /// server's count, not the client's `live` flag.
    pub(crate) fn admit_verdict(&self, token: &str, ip: IpAddr) -> Admission {
        self.admit(token, ip, true)
    }

    fn admit(&self, token: &str, ip: IpAddr, me: bool) -> Admission {
        match self.by_token.get_mut(token) {
            Some(mut r) if !r.expired(now_epoch_secs()) => {
                // Refused or not, a report named the page.
                r.asked.store(true, Ordering::Relaxed);
                if !r.fresh(ip) {
                    return Admission::Unknown;
                }
                if r.posts >= MAX_POSTS_PER_TOKEN {
                    return Admission::OverBudget;
                }
                r.posts += 1;
                r.me_posts = r.me_posts.saturating_add(u8::from(me));
                r.touched = now_epoch_secs();
                Admission::Admitted
            }
            _ => Admission::Unknown,
        }
    }

    /// How many distinct tiles the page load identified by `token` received.
    #[cfg(test)]
    pub(crate) fn fetched_for_token(&self, token: &str, ip: IpAddr) -> u8 {
        self.by_token
            .get(token)
            .filter(|r| r.fresh(ip))
            .map(|r| r.mask.count_ones() as u8)
            .unwrap_or(0)
    }

    /// What the page load identified by `token` fetched. Token-keyed (the probe
    /// echoes its page's token), so it is correct even when several tabs or
    /// NATed clients share one IP.
    pub(crate) fn summary(&self, token: &str, ip: IpAddr, page_hidden: bool) -> HpSummary {
        self.by_token
            .get(token)
            .filter(|r| r.fresh(ip))
            .map(|r| r.summarize(page_hidden))
            .unwrap_or_else(HpSummary::unseen)
    }

    /// Image counts for this IP's latest page load, for requests that carry no
    /// token. `by_ip` is last-writer-wins, so under NAT the page may be a
    /// neighbour's: only the counts are kept, never the trap or the beacons.
    pub(crate) fn summary_for_ip(&self, ip: IpAddr) -> HpSummary {
        let ip = crate::web_service::canonical_ip(ip);
        let Some(token) = self.by_ip.get(&ip).map(|t| t.value().clone()) else {
            return HpSummary::unseen();
        };
        let full = self.summary(&token, ip, false);
        HpSummary {
            loaded: full.loaded,
            total: full.total,
            ..HpSummary::default()
        }
    }

    /// Judges a navigation to `/me` on the connection the page load `token` was
    /// served on: whether nothing of that page was asked for yet, from any
    /// address: no decoy, by an image load or a script, and no report, admitted
    /// or not. Once per page, so a client polling `/me` counts as one page
    /// load: `None` for its later navigations, and when the token is not this
    /// address's or has expired.
    pub(crate) fn judge_navigation(&self, token: &str, ip: IpAddr) -> Option<bool> {
        let mut r = self.by_token.get_mut(token)?;
        if !r.fresh(ip) || std::mem::replace(&mut r.navigation_judged, true) {
            return None;
        }
        Some(!r.asked.load(Ordering::Relaxed))
    }

    pub(crate) fn h3_for_token(&self, token: &str, ip: IpAddr) -> bool {
        self.by_token
            .get(token)
            .is_some_and(|r| r.fresh(ip) && r.h3_seen)
    }

    /// Validate that a short-lived page token belongs to this peer. WebSocket
    /// measurements use this before upgrading so a client cannot overwrite a
    /// different page load's RTT record, including behind shared NAT.
    pub(crate) fn valid_token_for_ip(&self, token: &str, ip: IpAddr) -> bool {
        self.by_token.get(token).is_some_and(|r| r.fresh(ip))
    }

    /// Tile numbers of `token`'s page whose role matches `pick`, for tests that
    /// play a browser.
    #[cfg(test)]
    pub(crate) fn tiles_where(&self, token: &str, pick: impl Fn(Role) -> bool) -> Vec<u8> {
        self.by_token
            .get(token)
            .map(|r| {
                (1..=r.roles.len() as u8)
                    .filter(|n| pick(r.roles[usize::from(*n) - 1]))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// How a decoy request was made, as its `Sec-Fetch-Dest` says. Dark Reader
/// 4.9.133 (Chrome and Firefox) fetches every `background-image` URL in the
/// page's styles with `fetch()`, all four beacons with it, which would read as
/// a beacon conflict; [`HpRec::summarize`] decides where a script's fetch
/// counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecoyFetch {
    /// `image`, a browser's own image load, or any other destination but a
    /// script's: a navigation's `document`, which curl_cffi's profiles send
    /// on every request, is no script's.
    Image,
    /// No `Sec-Fetch-Dest`: a UA that sends no Fetch Metadata, or a client
    /// that leaves it out. An image load as far as the server can tell.
    Unlabelled,
    /// `empty`: a script's `fetch()` or XHR.
    Script,
}

impl DecoyFetch {
    pub(crate) fn of(headers: &http::HeaderMap) -> Self {
        match headers.get("sec-fetch-dest") {
            None => DecoyFetch::Unlabelled,
            Some(dest) if dest.as_bytes() == b"empty" => DecoyFetch::Script,
            Some(_) => DecoyFetch::Image,
        }
    }
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_mapped_tcp_and_native_quic_addresses_share_page_evidence() {
        let hp = Honeypot::default();
        let v4: IpAddr = "192.0.2.9".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.9".parse().unwrap();
        let (token, _) = hp.issue_page(mapped);
        assert!(hp.valid_token_for_ip(&token, v4));
        assert!(hp.valid_token_for_ip(&token, mapped));
        assert_eq!(hp.admit_post(&token, v4), Admission::Admitted);
        assert_eq!(hp.admit_post(&token, mapped), Admission::Admitted);
        for tile in hp.tiles_where(&token, |r| matches!(r, Role::Eager | Role::LazyInView)) {
            hp.record_request(&token, tile, mapped, DecoyFetch::Image);
            assert!(hp.record_fetch(&token, tile, v4, true, DecoyFetch::Image));
        }
        let native = hp.summary(&token, v4, false);
        assert_eq!(native.loaded, native.total);
        assert_eq!(native, hp.summary(&token, mapped, false));
        assert_eq!(hp.summary_for_ip(v4), hp.summary_for_ip(mapped));
        assert!(!hp.valid_token_for_ip(&token, "192.0.2.10".parse().unwrap()));
    }

    /// The decoys the real-browser test (`tests/browser/test_decoys.py`) loads
    /// in Chrome. Regenerate with `UPDATE_DECOY_FIXTURE=1 cargo test decoy_fixture`.
    const FIXTURE: &str = "tests/browser/decoys.json";
    const FIXTURE_TOKEN: &str = "0123456789abcdef0123456789abcdef";
    /// Six images, three of them lazy in view, one placed before every eager
    /// one. Its lazy tiles use all three ways of winning, the trap
    /// `!important`.
    const FIXTURE_SEED: u64 = 0x5EED_0000_0000_002D;

    #[test]
    fn every_page_has_a_trap_lazy_and_eager_images_and_all_beacons() {
        for seed in 0..2_000 {
            let roles = plan(seed);
            let count = |want: Role| roles.iter().filter(|r| **r == want).count();
            let images = roles.len() - Media::ALL.len();
            assert!((4..=6).contains(&images), "seed {seed}: {roles:?}");
            assert_eq!(count(Role::LazyTrap), 1);
            assert!((2..=3).contains(&count(Role::LazyInView)), "seed {seed}");
            assert!((1..=2).contains(&count(Role::Eager)), "seed {seed}");
            for media in Media::ALL {
                assert_eq!(count(Role::Css(media)), 1);
            }
            assert!(roles.len() <= usize::from(MAX_TILES));
        }
    }

    #[test]
    fn tiles_are_small_valid_bitmaps() {
        for noise in [0, 1, u64::MAX, 0xDEAD_BEEF] {
            for n in 1..=MAX_TILES {
                let bmp = tile_bmp(noise, n);
                assert!((2048..=3072).contains(&bmp.len()), "{} bytes", bmp.len());
                assert_eq!(&bmp[..2], b"BM");
                let le32 = |at: usize| u32::from_le_bytes(bmp[at..at + 4].try_into().unwrap());
                assert_eq!(le32(2) as usize, bmp.len());
                let (w, h) = (le32(18), le32(22));
                assert_eq!(54 + (w * 3).div_ceil(4) * 4 * h, le32(2));
                assert_eq!(tile_bmp(noise, n), bmp, "regenerates identically");
            }
        }
        assert_ne!(tile_bmp(1, 1), tile_bmp(2, 1));
    }

    #[test]
    fn tile_bytes_do_not_give_away_the_decoy_roles() {
        // SplitMix64's output step inverts: the first noise word of a tile,
        // its generator's third output, gives the state that painted it.
        const GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
        // The inverse of an odd multiplier mod 2^64 (Newton: 3 bits, then 6...).
        let inverse = |a: u64| {
            (0..5).fold(a, |x, _| {
                x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)))
            })
        };
        let unmix = |mut z: u64| {
            z ^= (z >> 31) ^ (z >> 62);
            z = z.wrapping_mul(inverse(0x94D0_49BB_1331_11EB));
            z ^= (z >> 27) ^ (z >> 54);
            z = z.wrapping_mul(inverse(0xBF58_476D_1CE4_E5B9));
            z ^ (z >> 30) ^ (z >> 60)
        };
        for start in [0, 7, u64::MAX] {
            assert_eq!(unmix(Rng(start).next()), start.wrapping_add(GAMMA));
        }
        let hp = Honeypot::default();
        for i in 0..64u8 {
            let (token, html) = hp.issue_page(IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)));
            let (noise, tiles) = {
                let r = hp.by_token.get(&token).unwrap();
                (r.noise, r.roles.len() as u8)
            };
            for n in 1..=tiles {
                let bmp = hp.tile(&token, n).unwrap();
                let word = u64::from_le_bytes(bmp[54..62].try_into().unwrap());
                let painted = unmix(word).wrapping_sub(GAMMA.wrapping_mul(3))
                    ^ u64::from(n).wrapping_mul(0xA24B_AED4_963E_E407);
                assert_eq!(painted, noise, "tile {n}: the inversion finds the painter");
                assert_ne!(
                    markup(&token, painted, &plan(painted)),
                    html,
                    "tile {n} gives away the page's seed"
                );
            }
        }
    }

    #[test]
    fn markup_hides_roles_behind_per_page_classes() {
        for seed in 0..500 {
            let roles = plan(seed);
            let html = markup("tok", seed, &roles);
            assert_eq!(html.matches("<img").count(), roles.len() - Media::ALL.len());
            assert_eq!(html.matches("background-image").count(), Media::ALL.len());
            for n in 1..=roles.len() {
                assert_eq!(html.matches(&format!("/h/tok/{n}.bmp")).count(), 1);
            }
            assert!(!html.contains("width=\"64\"") && !html.contains("{{"));
            // Every lazy image: one tag, one kind of wrapper with a class of its own.
            let lazy = lazy_tiles(&html);
            assert_eq!(
                lazy.len(),
                1 + roles.iter().filter(|r| **r == Role::LazyInView).count()
            );
            let tags: Vec<String> = html
                .split("<img ")
                .skip(1)
                .filter(|t| t.contains("loading"))
                .map(|t| t[..t.find("src=").unwrap()].to_owned())
                .collect();
            assert!(tags.iter().all(|t| *t == tags[0]), "seed {seed}: {tags:?}");
            let lazy_box = &lazy[0].0[0];
            assert!(
                lazy.iter()
                    .all(|(classes, _)| classes.len() == 2 && classes[0] == *lazy_box)
            );
            let own: std::collections::HashSet<&String> =
                lazy.iter().map(|(classes, _)| &classes[1]).collect();
            assert_eq!(
                own.len(),
                lazy.len(),
                "seed {seed}: a class shared by two tiles"
            );
        }
        let roles = plan(7);
        assert_ne!(markup("tok", 8, &roles), markup("tok", 7, &roles));
    }

    /// One way to settle two rules for the same property.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Reading {
        /// `!important`, then specificity, then source order, as CSS does.
        Cascade,
        LastWins,
        FirstWins,
        SpecificityIgnoringImportant,
        ImportantElseLast,
    }

    /// One rule of the decoy `<style>`, `@media` blocks left out.
    struct Rule {
        /// Compound selectors from the subject leftwards, each with the
        /// combinator to the next one: `(type, classes, child)`.
        selector: Vec<(Option<String>, Vec<String>, bool)>,
        decls: Vec<(String, String, bool)>,
    }

    impl Rule {
        fn specificity(&self) -> (usize, usize) {
            let classes = self.selector.iter().map(|c| c.1.len()).sum();
            let types = self.selector.iter().filter(|c| c.0.is_some()).count();
            (classes, types)
        }

        /// Whether the selector matches `chain[0]`, `chain[1..]` its ancestors
        /// as `(tag, classes)`.
        fn matches(&self, chain: &[(&str, Vec<&str>)]) -> bool {
            fn from(
                sel: &[(Option<String>, Vec<String>, bool)],
                chain: &[(&str, Vec<&str>)],
            ) -> bool {
                let Some(((tag, classes, child), rest)) = sel.split_first() else {
                    return true;
                };
                let Some(((el_tag, el_classes), up)) = chain.split_first() else {
                    return false;
                };
                if tag.as_deref().is_some_and(|t| t != *el_tag)
                    || !classes.iter().all(|c| el_classes.contains(&c.as_str()))
                {
                    return false;
                }
                match rest.first() {
                    None => true,
                    Some(_) if *child => from(rest, up),
                    Some(_) => (0..up.len()).any(|k| from(rest, &up[k..])),
                }
            }
            from(&self.selector, chain)
        }
    }

    fn css_rules(html: &str) -> Vec<Rule> {
        let css = &html["<style>".len()..html.find("</style>").unwrap()];
        let mut rules = Vec::new();
        let mut rest = css;
        while !rest.is_empty() {
            let open = rest.find('{').unwrap();
            let head = &rest[..open];
            if head.starts_with("@media") {
                let end = rest.find("}}").unwrap() + 2;
                rest = &rest[end..];
                continue;
            }
            let close = open + rest[open..].find('}').unwrap();
            let decls = rest[open + 1..close]
                .split(';')
                .map(|d| {
                    let (prop, value) = d.split_once(':').unwrap();
                    let (value, important) = match value.strip_suffix("!important") {
                        Some(v) => (v, true),
                        None => (value, false),
                    };
                    (prop.to_owned(), value.to_owned(), important)
                })
                .collect();
            let spaced = head.replace('>', " > ");
            let mut selector = Vec::new();
            let mut child = false;
            for token in spaced.split_whitespace().rev() {
                if token == ">" {
                    child = true;
                    continue;
                }
                let mut parts = token.split('.');
                let tag = Some(parts.next().unwrap()).filter(|t| !t.is_empty());
                assert!(
                    !token.contains('#') && !token.contains(':'),
                    "CSS2.1 classes and types only: {head}"
                );
                selector.push((
                    tag.map(str::to_owned),
                    parts.map(str::to_owned).collect(),
                    false,
                ));
                if let Some(prev) = selector.len().checked_sub(2) {
                    selector[prev].2 = child;
                }
                child = false;
            }
            rules.push(Rule { selector, decls });
            rest = &rest[close + 1..];
        }
        rules
    }

    /// The value `reading` gives `prop` on `chain[0]`.
    fn resolve(
        rules: &[Rule],
        chain: &[(&str, Vec<&str>)],
        prop: &str,
        reading: Reading,
    ) -> Option<String> {
        let mut best: Option<((bool, (usize, usize), i64), &str)> = None;
        for (i, rule) in rules.iter().enumerate().filter(|(_, r)| r.matches(chain)) {
            for (p, value, important) in &rule.decls {
                if p != prop {
                    continue;
                }
                let (i, spec) = (i as i64, rule.specificity());
                let key = match reading {
                    Reading::Cascade => (*important, spec, i),
                    Reading::LastWins => (false, (0, 0), i),
                    Reading::FirstWins => (false, (0, 0), -i),
                    Reading::SpecificityIgnoringImportant => (false, spec, i),
                    Reading::ImportantElseLast => (*important, (0, 0), i),
                };
                if best.is_none_or(|(k, _)| key > k) {
                    best = Some((key, value));
                }
            }
        }
        best.map(|(_, v)| v.to_owned())
    }

    /// Each lazy image's wrapper classes and tile number, in document order.
    fn lazy_tiles(html: &str) -> Vec<(Vec<String>, usize)> {
        html.split("<i class=\"")
            .skip(1)
            .filter(|t| t.contains("loading=\"lazy\""))
            .map(|t| {
                let classes = t[..t.find('"').unwrap()]
                    .split(' ')
                    .map(str::to_owned)
                    .collect();
                let src = t.split("src=\"").nth(1).unwrap();
                let n = src[..src.find(".bmp").unwrap()].rsplit('/').next().unwrap();
                (classes, n.parse().unwrap())
            })
            .collect()
    }

    /// The role `reading` places each lazy tile in, by its box's `position`
    /// and its image's `margin-top`; `None` for anything else.
    fn lazy_placements(html: &str, reading: Reading) -> Vec<(usize, Option<Role>)> {
        let rules = css_rules(html);
        let assets = ("div", vec!["vh"]);
        lazy_tiles(html)
            .into_iter()
            .map(|(classes, n)| {
                let wrapper = ("i", classes.iter().map(String::as_str).collect());
                let position = resolve(
                    &rules,
                    &[wrapper.clone(), assets.clone()],
                    "position",
                    reading,
                );
                let margin = resolve(
                    &rules,
                    &[("img", vec![]), wrapper, assets.clone()],
                    "margin-top",
                    reading,
                );
                let far = margin
                    .as_deref()
                    .and_then(|m| m.strip_suffix("px")?.parse::<u32>().ok())
                    .is_some_and(|px| (40_000..60_000).contains(&px));
                let role = match (position.as_deref(), margin.as_deref()) {
                    (Some("fixed"), Some("0")) => Some(Role::LazyInView),
                    (Some("absolute"), _) if far => Some(Role::LazyTrap),
                    _ => None,
                };
                (n, role)
            })
            .collect()
    }

    /// How each lazy tile's box rules settle: 0 source order, 1 specificity,
    /// 2 `!important`.
    fn ways(html: &str) -> Vec<u8> {
        let rules = css_rules(html);
        lazy_tiles(html)
            .into_iter()
            .map(|(classes, _)| {
                let wrapper = [
                    ("i", classes.iter().map(String::as_str).collect()),
                    ("div", vec!["vh"]),
                ];
                let pair: Vec<&Rule> = rules
                    .iter()
                    .filter(|r| r.matches(&wrapper) && r.decls.iter().any(|d| d.0 == "position"))
                    .collect();
                assert_eq!(pair.len(), 2);
                if pair.iter().any(|r| r.decls.iter().any(|d| d.2)) {
                    2
                } else if pair[0].specificity() == pair[1].specificity() {
                    0
                } else {
                    1
                }
            })
            .collect()
    }

    #[test]
    fn cascade_decides_lazy_roles() {
        let mut ways_seen = [0usize; 3];
        for seed in 0..2_000 {
            let roles = plan(seed);
            let html = markup("tok", seed, &roles);
            for (n, role) in lazy_placements(&html, Reading::Cascade) {
                assert_eq!(role, Some(roles[n - 1]), "seed {seed}, tile {n}: {html}");
            }
            for way in ways(&html) {
                ways_seen[usize::from(way)] += 1;
            }
        }
        // Each way of winning is common.
        assert!(ways_seen.iter().all(|&n| n > 1_500), "{ways_seen:?}");
    }

    #[test]
    fn naive_css_readings_misplace_the_trap() {
        for reading in [
            Reading::LastWins,
            Reading::FirstWins,
            Reading::SpecificityIgnoringImportant,
            Reading::ImportantElseLast,
        ] {
            let misread = (0..2_000)
                .filter(|&seed| {
                    let roles = plan(seed);
                    let html = markup("tok", seed, &roles);
                    lazy_placements(&html, reading)
                        .iter()
                        .any(|&(n, role)| role != Some(roles[n - 1]))
                })
                .count();
            assert!(
                misread > 1_200,
                "{reading:?} reads {} of 2000 pages right",
                2_000 - misread
            );
        }
    }

    #[test]
    fn a_script_s_fetch_counts_beside_image_loads_only_for_the_trap() {
        let mut headers = http::HeaderMap::new();
        assert_eq!(DecoyFetch::of(&headers), DecoyFetch::Unlabelled);
        for (dest, fetch) in [
            ("image", DecoyFetch::Image),
            ("document", DecoyFetch::Image),
            ("empty", DecoyFetch::Script),
        ] {
            headers.insert("sec-fetch-dest", dest.parse().unwrap());
            assert_eq!(DecoyFetch::of(&headers), fetch, "{dest}");
        }
        let hp = Honeypot::default();
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let script = |token: &str, tiles: &[u8]| {
            for &n in tiles {
                hp.record_request(token, n, ip, DecoyFetch::Script);
                assert!(hp.record_fetch(token, n, ip, false, DecoyFetch::Script));
            }
        };
        let required =
            |token: &str| hp.tiles_where(token, |r| matches!(r, Role::Eager | Role::LazyInView));
        let beacons = |token: &str| hp.tiles_where(token, |r| matches!(r, Role::Css(_)));

        // Dark Reader beside the browser's own loads: its fetches of every
        // beacon (and of the images, had it made them) are no decoy hit.
        let token = hp.issue(ip);
        let fine = hp.tiles_where(&token, |r| r == Role::Css(Media::Fine))[0];
        hp.record_request(&token, fine, ip, DecoyFetch::Image);
        script(&token, &required(&token));
        script(&token, &beacons(&token));
        let s = hp.summary(&token, ip, false);
        assert_eq!((s.loaded, s.css_pointer, s.trap), (0, Some("fine"), false));
        assert!(!s.css_conflict && !s.in_view);
        assert_eq!(s.order.split(' ').count(), 1, "{}", s.order);
        // Its fetch of the trap is one: a client fetching every `<img>` by
        // script has not picked the trap out.
        let trap = hp.tiles_where(&token, |r| r == Role::LazyTrap)[0];
        script(&token, &[trap]);
        let s = hp.summary(&token, ip, false);
        assert!(s.trap && s.order.contains("t@"), "{}", s.order);

        // A page with no image load at all: every script's fetch counts.
        let token = hp.issue(ip);
        script(&token, &required(&token));
        script(&token, &beacons(&token));
        let s = hp.summary(&token, ip, false);
        assert_eq!(s.loaded, s.total);
        assert!(s.in_view && s.css_conflict && !s.css_conflict_unlabelled);

        // The conflict of requests without `Sec-Fetch-Dest` is named, as an
        // extension's under a UA that sends no Fetch Metadata, unless one of
        // its beacons came labelled.
        let token = hp.issue(ip);
        let css = |media| hp.tiles_where(&token, |r| r == Role::Css(media))[0];
        for media in [Media::Coarse, Media::Fine, Media::SmallScreen] {
            hp.record_request(&token, css(media), ip, DecoyFetch::Unlabelled);
        }
        let s = hp.summary(&token, ip, false);
        assert!(s.css_conflict && s.css_conflict_unlabelled);
        hp.record_request(&token, css(Media::NoPointer), ip, DecoyFetch::Image);
        let s = hp.summary(&token, ip, false);
        assert!(s.css_conflict && !s.css_conflict_unlabelled);
    }

    #[test]
    fn summary_scores_what_a_browser_would_fetch() {
        let hp = Honeypot::default();
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let token = hp.issue(ip);
        let pick = |want: fn(Role) -> bool| hp.tiles_where(&token, want);
        let eager = pick(|r| r == Role::Eager);
        let lazy = pick(|r| r == Role::LazyInView);
        let fine = pick(|r| r == Role::Css(Media::Fine))[0];
        let coarse = pick(|r| r == Role::Css(Media::Coarse))[0];
        let trap = pick(|r| r == Role::LazyTrap)[0];
        for &n in eager.iter().chain(&lazy).chain([&fine]) {
            hp.record_request(&token, n, ip, DecoyFetch::Image);
            hp.record_fetch(&token, n, ip, false, DecoyFetch::Image);
        }
        let s = hp.summary(&token, ip, false);
        assert_eq!(
            (s.loaded, s.total),
            (
                eager.len() as u8 + lazy.len() as u8,
                eager.len() as u8 + lazy.len() as u8
            )
        );
        assert!(!s.trap && !s.css_conflict);
        assert_eq!(
            (s.css_pointer, s.css_small_screen),
            (Some("fine"), Some(false))
        );
        assert_eq!(s.order.split(' ').count(), eager.len() + lazy.len() + 1);

        // A hidden page owes only its eager images.
        let hidden = hp.summary(&token, ip, true);
        assert_eq!(
            (hidden.loaded, hidden.total),
            (eager.len() as u8, eager.len() as u8)
        );

        // Fetching everything in the HTML trips both the trap and the beacons.
        hp.record_request(&token, trap, ip, DecoyFetch::Image);
        hp.record_request(&token, coarse, ip, DecoyFetch::Image);
        let s = hp.summary(&token, ip, false);
        assert!(s.trap && s.css_conflict);
        assert_eq!((s.css_pointer, s.css_small_screen), (None, None));

        // Another address can neither record for nor read this page.
        let other: IpAddr = "203.0.113.6".parse().unwrap();
        assert_eq!(hp.summary(&token, other, false), HpSummary::unseen());
        assert_eq!(hp.summary("forged", ip, false), HpSummary::unseen());
        assert_eq!(hp.summary_for_ip(other), HpSummary::unseen());
        assert!(hp.tile(&token, 1).is_some());
        assert!(hp.tile(&token, MAX_TILES + 1).is_none());
        assert!(hp.tile("unknown", 1).is_none());
    }

    #[test]
    fn in_view_needs_every_lazy_in_view_tile_hidden_or_not() {
        let hp = Honeypot::default();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let token = hp.issue(ip);
        let eager = hp.tiles_where(&token, |r| r == Role::Eager);
        let lazy = hp.tiles_where(&token, |r| r == Role::LazyInView);
        let fine = hp.tiles_where(&token, |r| r == Role::Css(Media::Fine));
        let deliver = |tiles: &[u8]| {
            for &n in tiles {
                hp.record_request(&token, n, ip, DecoyFetch::Image);
                hp.record_fetch(&token, n, ip, false, DecoyFetch::Image);
            }
        };
        // A hidden page: the eager images and the beacon, no lazy image yet.
        deliver(&eager);
        deliver(&fine);
        let hidden = hp.summary(&token, ip, true);
        assert_eq!(
            (hidden.loaded, hidden.total),
            (eager.len() as u8, eager.len() as u8)
        );
        assert!(!hidden.in_view && !hp.summary(&token, ip, false).in_view);
        // All but one in-view tile.
        let (last, first) = lazy.split_last().unwrap();
        deliver(first);
        assert!(!hp.summary(&token, ip, false).in_view);
        assert!(!hp.summary(&token, ip, true).in_view);
        // The last one asked for, its bytes still on the way: a late image
        // is page timing, not a missed layout.
        hp.record_request(&token, *last, ip, DecoyFetch::Image);
        let late = hp.summary(&token, ip, false);
        assert!(late.in_view && late.loaded < late.total);
        // All delivered, hidden or not; the token-less fallback never says so.
        deliver(&[*last]);
        assert!(hp.summary(&token, ip, false).in_view);
        assert!(hp.summary(&token, ip, true).in_view);
        assert!(!hp.summary_for_ip(ip).in_view);
        assert!(!hp.summary("forged", ip, false).in_view);
    }

    #[test]
    fn a_real_page_load_stays_below_the_cadence_floor() {
        // A page's series holds its tile deliveries and its non-live POSTs. At
        // most: every image (the trap too), one pointer beacon plus every other
        // beacon a browser's CSS can match beside it, and the first POST /me.
        let images = (0..1000)
            .map(|seed| {
                plan(seed)
                    .iter()
                    .filter(|r| !matches!(r, Role::Css(_)))
                    .count()
            })
            .max()
            .unwrap();
        assert_eq!(images as u64, MAX_IMAGES);
        let beacons = 1 + Media::ALL.iter().filter(|m| m.pointer().is_none()).count();
        assert!(((images + beacons + 1) as u32) < crate::bot_score::CADENCE_MIN_SAMPLES);
    }

    #[test]
    fn verdict_requests_are_budgeted_per_token_and_keep_it_alive() {
        let hp = Honeypot::default();
        let ip: IpAddr = "203.0.113.20".parse().unwrap();
        let token = hp.issue(ip);
        for _ in 0..MAX_POSTS_PER_TOKEN {
            assert_eq!(hp.admit_post(&token, ip), Admission::Admitted);
        }
        assert_eq!(hp.admit_post(&token, ip), Admission::OverBudget);
        assert_eq!(
            hp.admit_post(&token, "203.0.113.21".parse().unwrap()),
            Admission::Unknown
        );
        assert_eq!(hp.admit_post("forged", ip), Admission::Unknown);

        // Live use extends the token past the idle TTL, up to the lifetime cap.
        let now = now_epoch_secs();
        let mut r = hp.by_token.get_mut(&token).unwrap();
        r.ts = now - TOKEN_TTL_SECS - 60;
        r.touched = now - 30;
        assert!(r.fresh(ip));
        r.touched = 0;
        assert!(!r.fresh(ip));
        r.ts = now - TOKEN_MAX_LIFETIME_SECS - 1;
        r.touched = now;
        assert!(!r.fresh(ip));
    }

    #[test]
    fn verdicts_count_only_admitted_me_requests() {
        let hp = Honeypot::default();
        let ip: IpAddr = "203.0.113.22".parse().unwrap();
        let token = hp.issue(ip);
        let verdicts = || hp.summary(&token, ip, false).verdicts;
        assert_eq!(verdicts(), 0);
        assert_eq!(hp.admit_verdict(&token, ip), Admission::Admitted);
        assert_eq!(hp.admit_verdict(&token, ip), Admission::Admitted);
        assert_eq!(verdicts(), 2);
        // An observation spends the budget but is not a `/me` verdict.
        assert_eq!(hp.admit_post(&token, ip), Admission::Admitted);
        assert_eq!(verdicts(), 2);
        let foreign: IpAddr = "203.0.113.23".parse().unwrap();
        assert_eq!(hp.admit_verdict(&token, foreign), Admission::Unknown);
        assert_eq!(verdicts(), 2);
        while hp.admit_post(&token, ip) == Admission::Admitted {}
        assert_eq!(hp.admit_verdict(&token, ip), Admission::OverBudget);
        assert_eq!(verdicts(), 2);
        assert_eq!(hp.summary_for_ip(ip).verdicts, 0);
        assert_eq!(hp.summary("forged", ip, false).verdicts, 0);
    }

    #[test]
    fn a_navigation_is_judged_once_against_what_its_page_saw_from_any_address() {
        let hp = Honeypot::default();
        let ip: IpAddr = "203.0.113.24".parse().unwrap();
        let elsewhere: IpAddr = "2001:db8::24".parse().unwrap();
        // The first navigation's answer after a decoy request or a report
        // from `from`.
        let judged = |fetch: Option<DecoyFetch>, report: bool, from: IpAddr| {
            let (token, _) = hp.issue_page(ip);
            if let Some(fetch) = fetch {
                hp.record_request(&token, 1, from, fetch);
            }
            if report {
                hp.admit_post(&token, from);
            }
            hp.judge_navigation(&token, ip)
        };
        assert_eq!(judged(None, false, ip), Some(true));
        // Requested is enough: a decoy still on its way counts.
        for from in [ip, elsewhere] {
            for fetch in [
                DecoyFetch::Image,
                DecoyFetch::Script,
                DecoyFetch::Unlabelled,
            ] {
                assert_eq!(judged(Some(fetch), false, from), Some(false));
            }
            assert_eq!(judged(None, true, from), Some(false));
        }
        // From another address, recorded nowhere else: no tile, no post.
        let (token, _) = hp.issue_page(ip);
        hp.record_request(&token, 1, elsewhere, DecoyFetch::Image);
        assert_eq!(hp.admit_verdict(&token, elsewhere), Admission::Unknown);
        let summary = hp.summary(&token, ip, false);
        assert_eq!((summary.order.as_str(), summary.verdicts), ("", 0));
        // A refused report names the page too.
        let (token, _) = hp.issue_page(ip);
        while hp.admit_post(&token, ip) == Admission::Admitted {}
        hp.by_token.get_mut(&token).unwrap().asked = Arc::default();
        assert_eq!(hp.admit_post(&token, ip), Admission::OverBudget);
        assert_eq!(hp.judge_navigation(&token, ip), Some(false));
        // Once per page: a client polling `/me` is one page load.
        let (token, _) = hp.issue_page(ip);
        assert_eq!(hp.judge_navigation(&token, ip), Some(true));
        assert_eq!(hp.judge_navigation(&token, ip), None);
        // Another address's or an expired page is not judged, nor spent.
        let (token, _) = hp.issue_page(ip);
        assert_eq!(hp.judge_navigation(&token, elsewhere), None);
        assert_eq!(hp.judge_navigation("forged", ip), None);
        hp.by_token.get_mut(&token).unwrap().ts = now_epoch_secs() - TOKEN_TTL_SECS - 1;
        assert_eq!(hp.judge_navigation(&token, ip), None);
        hp.record_request(&token, 1, ip, DecoyFetch::Image);
        let asked = hp.by_token.get(&token).unwrap().asked.clone();
        assert!(!asked.load(Ordering::Relaxed));
    }

    #[test]
    fn sweep_drops_expired_pages() {
        let hp = Honeypot::default();
        let ip: IpAddr = "203.0.113.40".parse().unwrap();
        let old = hp.issue(ip);
        let fresh = hp.issue("203.0.113.41".parse().unwrap());
        hp.by_token.get_mut(&old).unwrap().ts = now_epoch_secs() - TOKEN_TTL_SECS - 1;
        hp.sweep();
        assert!(!hp.by_token.contains_key(&old));
        assert!(!hp.by_ip.contains_key(&ip));
        assert!(hp.valid_token_for_ip(&fresh, "203.0.113.41".parse().unwrap()));
        assert_eq!(hp.by_ip.len(), 1);
    }

    #[test]
    fn a_flood_of_unused_pages_leaves_a_held_page() {
        let hp = Honeypot::default();
        let ip: IpAddr = "203.0.113.42".parse().unwrap();
        let (used, unused) = (hp.issue(ip), hp.issue(ip));
        hp.hold(&used);
        hp.record_request(&used, 1, ip, DecoyFetch::Image);
        for token in [&used, &unused] {
            hp.by_token.get_mut(token).unwrap().issued -= 2 * FIRST_REQUEST;
        }
        (2..MAX_HP_ENTRIES).for_each(|_| drop(hp.issue(ip)));
        // Both are older than all the others.
        hp.issue(ip);
        assert_eq!(hp.by_token.len(), MAX_HP_ENTRIES - MAX_HP_ENTRIES / 10 + 1);
        assert!(hp.by_token.contains_key(&used) && !hp.by_token.contains_key(&unused));
        // The address keeps its latest page when an earlier one is forgotten.
        let last = hp.issue(ip);
        hp.forget(&used);
        assert!(!hp.by_token.contains_key(&used) && hp.by_ip.contains_key(&ip));
        hp.forget(&last);
        assert!(!hp.by_ip.contains_key(&ip));
    }

    /// Pages waiting for their report: taken once past the deadline with what
    /// they fetched by then, never after a report from any address; a report
    /// after that counts once as late; at most [`MAX_WATCHED`] at once.
    #[test]
    fn watched_pages_are_taken_once_past_the_deadline() {
        let hp = Honeypot::default();
        let ip: IpAddr = "203.0.113.45".parse().unwrap();
        let signals = crate::bot_score::collect_server_signals(
            &crate::p0f_fp::P0fFp::detached(90),
            &crate::geo_rtt::GeoDb::disabled(),
            &crate::asn::AsnDb::disabled(),
            std::net::SocketAddr::new(ip, 50_045),
            http::Version::HTTP_2,
            None,
            None,
            false,
            HpSummary::default(),
            String::new(),
        );
        let reported = hp.issue(ip);
        let silent = hp.issue(ip);
        assert!(hp.watch(&reported, ip, signals.clone(), false));
        assert!(hp.watch(&silent, ip, signals.clone(), true));
        let eager = hp.tiles_where(&silent, |r| r == Role::Eager)[0];
        assert!(hp.record_fetch(&silent, eager, ip, false, DecoyFetch::Image));
        assert!(!hp.note_report(&reported), "in time");
        let now = Instant::now();
        assert!(hp.take_unreported(now).is_empty());
        let due = hp.take_unreported(now + REPORT_DEADLINE);
        assert_eq!(due.len(), 1);
        assert_eq!(
            (due[0].token.as_str(), due[0].prefetch),
            (silent.as_str(), true)
        );
        assert_eq!((due[0].decoys.loaded, due[0].decoys.verdicts), (1, 0));
        assert!(hp.take_unreported(now + 2 * REPORT_DEADLINE).is_empty());
        assert!(hp.note_report(&silent), "late");
        assert!(!hp.note_report(&silent), "counted once");
        assert!(!hp.note_report("forged"));
        for n in 0..MAX_WATCHED {
            assert!(hp.watch(&format!("page{n}"), ip, signals.clone(), false));
        }
        assert!(!hp.watch("one more", ip, signals, false));
        assert_eq!(hp.watched.len(), MAX_WATCHED);
    }

    #[test]
    fn pair_verdict_pairs_once_by_token() {
        let hp = Honeypot::default();
        let page: IpAddr = "203.0.113.50".parse().unwrap();
        let brief = |score, action| VerdictBrief {
            score,
            action,
            anonymity: 0,
            protocol: "h2",
            codes: vec!["behavior.asset_honeypot"],
            detail: String::new(),
            page_ip: false,
        };
        let token = hp.issue(page);
        assert_eq!(
            hp.pair_verdict(&token, page, Scorer::Me, brief(40, "observe")),
            None
        );
        // The first brief per scorer wins.
        assert_eq!(
            hp.pair_verdict(&token, page, Scorer::Me, brief(90, "block")),
            None
        );
        let (ip, me, v21) = hp
            .pair_verdict(&token, page, Scorer::V21, brief(30, "allow_log"))
            .unwrap();
        assert_eq!(ip, page);
        assert_eq!((me.score, me.action, me.page_ip), (40, "observe", true));
        assert_eq!(
            (v21.score, v21.action, v21.page_ip),
            (30, "allow_log", true)
        );
        // Logged once: the slots are emptied and stay empty.
        assert_eq!(hp.verdict_slots(&token), Some((None, None, true)));
        assert_eq!(
            hp.pair_verdict(&token, page, Scorer::V21, brief(30, "allow_log")),
            None
        );
        assert_eq!(
            hp.pair_verdict(&token, page, Scorer::Me, brief(40, "observe")),
            None
        );
        assert_eq!(hp.verdict_slots(&token), Some((None, None, true)));

        // Unknown and expired tokens keep nothing.
        assert_eq!(
            hp.pair_verdict("forged", page, Scorer::Me, brief(1, "clean")),
            None
        );
        let expired = hp.issue(page);
        hp.by_token.get_mut(&expired).unwrap().ts = now_epoch_secs() - TOKEN_MAX_LIFETIME_SECS - 1;
        assert_eq!(
            hp.pair_verdict(&expired, page, Scorer::Me, brief(1, "clean")),
            None
        );
        assert_eq!(hp.verdict_slots(&expired), Some((None, None, false)));

        // Another address pairs by the token and is marked; IPv4-mapped is the
        // same address.
        let moved = hp.issue(page);
        let other: IpAddr = "198.51.100.50".parse().unwrap();
        assert_eq!(
            hp.pair_verdict(&moved, other, Scorer::Me, brief(61, "challenge")),
            None
        );
        let (me, v21, paired) = hp.verdict_slots(&moved).unwrap();
        assert_eq!((me.unwrap().page_ip, v21, paired), (false, None, false));
        let mapped: IpAddr = "::ffff:203.0.113.50".parse().unwrap();
        let (ip, me, v21) = hp
            .pair_verdict(&moved, mapped, Scorer::V21, brief(30, "allow_log"))
            .unwrap();
        assert_eq!((ip, me.page_ip, v21.page_ip), (page, false, true));
    }

    #[test]
    fn udp_egress_is_recorded_once_from_any_address_but_never_by_ip() {
        let hp = Honeypot::default();
        let page: IpAddr = "203.0.113.30".parse().unwrap();
        let v4: Ipv4Addr = "198.51.100.30".parse().unwrap();
        let v6: Ipv6Addr = "2a00:1450:4001:80b::2004".parse().unwrap();
        let token = hp.issue(page);
        // IPv6 first, then IPv4: both kept, one slot each.
        hp.record_udp_egress(&token, IpAddr::V6(v6));
        hp.record_udp_egress(&token, IpAddr::V4(v4));
        // The first address per version sticks; mapped IPv4 is IPv4.
        hp.record_udp_egress(&token, "::ffff:192.0.2.1".parse().unwrap());
        hp.record_udp_egress(&token, "192.0.2.1".parse().unwrap());
        hp.record_udp_egress(&token, "2001:db8::1".parse().unwrap());
        hp.record_udp_egress("forged", "192.0.2.9".parse().unwrap());
        let s = hp.summary(&token, page, false);
        assert_eq!((s.udp_egress_v4, s.udp_egress_v6), (Some(v4), Some(v6)));
        let s = hp.summary_for_ip(page);
        assert_eq!(
            (s.udp_egress_v4, s.udp_egress_v6),
            (None, None),
            "token-bound only"
        );
        assert_eq!(hp.summary("forged", page, false), HpSummary::unseen());

        // `::ffff:1.2.3.4` lands in the IPv4 slot as 1.2.3.4.
        let token = hp.issue(page);
        hp.record_udp_egress(&token, "::ffff:1.2.3.4".parse().unwrap());
        let s = hp.summary(&token, page, false);
        assert_eq!(s.udp_egress_v4, Some(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(s.udp_egress_v6, None);

        // An expired record takes nothing and gives nothing.
        let token = hp.issue(page);
        hp.by_token.get_mut(&token).unwrap().ts = now_epoch_secs() - TOKEN_MAX_LIFETIME_SECS - 1;
        hp.record_udp_egress(&token, IpAddr::V4(v4));
        assert!(hp.by_token.get(&token).unwrap().udp_egress_v4.is_none());
        let s = hp.summary(&token, page, false);
        assert_eq!((s.udp_egress_v4, s.udp_egress_v6), (None, None));
    }

    #[test]
    fn token_less_fallback_never_carries_trap_or_beacons() {
        let hp = Honeypot::default();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let token = hp.issue(ip);
        for n in 1..=hp.tiles_where(&token, |_| true).len() as u8 {
            hp.record_request(&token, n, ip, DecoyFetch::Image);
        }
        let s = hp.summary_for_ip(ip);
        assert!(!s.trap && !s.css_conflict && s.css_pointer.is_none() && s.order.is_empty());
        assert!(s.total > 0);
    }

    #[test]
    fn decoy_fixture_matches_the_generator() {
        let roles = plan(FIXTURE_SEED);
        let html = markup(FIXTURE_TOKEN, FIXTURE_SEED, &roles);
        let mut ways = ways(&html);
        ways.sort_unstable();
        ways.dedup();
        assert_eq!(ways, [0, 1, 2]);
        for (n, role) in lazy_placements(&html, Reading::Cascade) {
            assert_eq!(role, Some(roles[n - 1]), "tile {n}");
        }
        let tags: serde_json::Map<String, serde_json::Value> = roles
            .iter()
            .enumerate()
            .map(|(i, r)| ((i + 1).to_string(), r.tag().to_string().into()))
            .collect();
        let fixture = serde_json::to_string_pretty(&serde_json::json!({
            "token": FIXTURE_TOKEN,
            "markup": html,
            "roles": tags,
        }))
        .unwrap()
            + "\n";
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
        if std::env::var_os("UPDATE_DECOY_FIXTURE").is_some() {
            std::fs::write(&path, &fixture).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(&path).unwrap_or_default(),
            fixture,
            "{FIXTURE} is stale: rerun with UPDATE_DECOY_FIXTURE=1"
        );
    }
}
