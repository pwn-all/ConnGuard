//! What a User-Agent says it is. A search engine is believed only when the
//! names of its address in DNS, reverse and forward, are that engine's: every
//! engine here documents this as the way to tell its crawler from a fake one.
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use dashmap::DashMap;
use tokio::sync::{OnceCell, Semaphore};

use crate::{
    drops::{Key, key_of},
    rules::{Client, Os},
};

/// The operating system a lower-case User-Agent names. An iPad asking for
/// desktop pages says it is a Mac.
pub(crate) fn os_of(ua: &str) -> Os {
    let has = |part| ua.contains(part);
    if has("windows phone") {
        Os::Other
    } else if has("iphone") || has("ipad") || has("ipod") {
        Os::Ios
    } else if has("android") {
        Os::Android
    } else if has("windows nt") {
        Os::Windows
    } else if has("macintosh") || has("mac os x") {
        Os::Macos
    } else if has("cros ") {
        Os::Chromeos
    } else if has("linux") || has("x11") {
        Os::Linux
    } else {
        Os::Other
    }
}

/// How an engine's crawlers call themselves, and the names of their addresses.
struct Engine {
    agents: &'static [&'static str],
    domains: &'static [&'static str],
}

const ENGINES: &[Engine] = &[
    Engine {
        agents: &[
            "googlebot",
            "google-inspectiontool",
            "adsbot-google",
            "mediapartners-google",
            "storebot-google",
        ],
        // Not all of google.com: people browse through some of its proxies.
        domains: &["googlebot.com", GOOGLE_SPECIAL],
    },
    Engine {
        agents: &["bingbot", "adidxbot", "bingpreview", "msnbot"],
        domains: &["search.msn.com"],
    },
    Engine {
        agents: &["yandex.com/bots"],
        domains: &["yandex.com", "yandex.net", "yandex.ru"],
    },
    Engine {
        agents: &["applebot/"],
        domains: &["applebot.apple.com"],
    },
    Engine {
        agents: &["baiduspider"],
        domains: &["baidu.com", "baidu.jp"],
    },
    Engine {
        agents: &["seznambot"],
        domains: &["seznam.cz"],
    },
    Engine {
        agents: &["petalbot"],
        domains: &["petalsearch.com"],
    },
];

/// `rate-limited-proxy-66-249-90-77.google.com`.
const GOOGLE_SPECIAL: &str = "rate-limited-proxy-*.google.com";

const AI_CRAWLERS: &[&str] = &[
    "gptbot",
    "chatgpt-user",
    "oai-searchbot",
    "claudebot",
    "claude-web",
    "claude-user",
    "claude-searchbot",
    "anthropic-ai",
    "perplexitybot",
    "perplexity-user",
    "google-cloudvertexbot",
    "googleother",
    "ccbot",
    "bytespider",
    "amazonbot",
    "meta-externalagent",
    "meta-externalfetcher",
    "facebookbot",
    "cohere-ai",
    "diffbot",
    "duckassistbot",
    "mistralai-user",
    "ai2bot",
    "youbot",
    "timpibot",
    "imagesiftbot",
    "omgili",
];

const TOOLS: &[&str] = &[
    "headlesschrome",
    "phantomjs",
    "puppeteer",
    "playwright",
    "curl/",
    "wget/",
    "python",
    "okhttp",
    "httpclient",
    "go-http",
    "node-fetch",
    "axios",
    "scrapy",
];

pub(crate) enum Claim {
    /// To be confirmed: the domains its address has to be named in.
    Engine(&'static [&'static str]),
    Is(Client),
}

pub(crate) fn claim(ua: &str) -> Claim {
    let has = |list: &[&str]| list.iter().any(|part| ua.contains(part));
    if let Some(engine) = ENGINES.iter().find(|engine| has(engine.agents)) {
        return Claim::Engine(engine.domains);
    }
    Claim::Is(if has(AI_CRAWLERS) {
        Client::AiCrawler
    } else if names_a_bot(ua) || has(&["crawl", "spider", "slurp", "facebookexternalhit"]) {
        Client::Crawler
    } else if has(TOOLS) || !(ua.starts_with("mozilla/") || ua.starts_with("opera/")) {
        Client::Tool
    } else {
        Client::Browser
    })
}

/// "bot" at the end of a word, but for the phones of Cubot.
fn names_a_bot(ua: &str) -> bool {
    ua.match_indices("bot").any(|(at, _)| {
        !ua[..at].ends_with("cu")
            && !ua[at + 3..].starts_with(|next: char| next.is_ascii_alphabetic())
    })
}

fn named_in(name: &str, domains: &[&str]) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    domains.iter().any(|domain| match domain.split_once('*') {
        Some((start, end)) => name
            .strip_prefix(start)
            .and_then(|rest| rest.strip_suffix(end))
            .is_some_and(|middle| !middle.contains('.')),
        None => name
            .strip_suffix(domain)
            .is_some_and(|rest| rest.ends_with('.')),
    })
}

/// Lookups go on for at most this long, reverse and forward.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_KNOWN: usize = 50_000;

/// Until when, and what DNS answered: the name if forward and reverse agree.
/// Requests of one address share a lookup, and its silence counts for a while
/// too: else one address could hold every lookup there is.
#[derive(Default)]
struct Lookup {
    answer: OnceCell<(u64, Option<Option<String>>)>,
    /// The name confirmed before, which holds while DNS is silent: slow zones of
    /// fake engines can keep the lookups busy.
    before: Option<String>,
}
type Known = Arc<Lookup>;

impl Lookup {
    /// The name DNS confirmed, now or before.
    fn name(&self) -> Option<&String> {
        let answer = self.answer.get().and_then(|(_, name)| name.as_ref());
        answer.map_or(self.before.as_ref(), Option::as_ref)
    }
}

/// Confirmed names of addresses that claim to be a search engine. Only those
/// are looked up, so no visitor's address leaves the server for this.
pub(crate) struct Names {
    resolver: Option<SocketAddr>,
    /// By /64 for IPv6, as one host can own thousands of addresses.
    known: DashMap<Key, Known>,
    lookups: Semaphore,
}

impl Default for Names {
    fn default() -> Self {
        Self {
            resolver: None,
            known: DashMap::new(),
            lookups: Semaphore::new(64),
        }
    }
}

impl Names {
    /// The system's first name server.
    pub(crate) fn system() -> Self {
        let conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        let resolver = conf
            .lines()
            .filter_map(|line| line.trim().strip_prefix("nameserver"))
            .find_map(|ip| ip.trim().parse().ok())
            .map(|ip: IpAddr| SocketAddr::new(ip, 53));
        Self {
            resolver,
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn know(&self, ip: IpAddr, name: Option<&str>, until: u64) {
        let name = Some(name.map(ToOwned::to_owned));
        let known = Lookup {
            answer: OnceCell::new_with(Some((until, name))),
            before: None,
        };
        self.known.insert(key_of(ip), Arc::new(known));
    }

    /// Forgets addresses whose answer is too old, engines a day later, and those
    /// nobody waits for.
    pub(crate) fn sweep(&self, now: u64) {
        let fresh = |known: &Known| match known.answer.get() {
            Some((until, Some(Some(_)))) => *until > now.saturating_sub(86_400),
            Some((until, _)) => *until > now,
            None => Arc::strong_count(known) > 1,
        };
        self.known.retain(|_, known| fresh(known));
    }

    /// Whether `ip` is named in one of `domains`. None: DNS does not answer.
    pub(crate) async fn confirm(&self, ip: IpAddr, domains: &[&str], now: u64) -> Option<bool> {
        let key = key_of(ip);
        if self.known.len() >= MAX_KNOWN && !self.known.contains_key(&key) {
            self.sweep(now);
            if self.known.len() >= MAX_KNOWN {
                // The engines' own names no flood can make.
                self.known.retain(|_, known| known.name().is_some());
            }
        }
        let known = {
            let mut entry = self.known.entry(key).or_default();
            if let Some((_, name)) = entry.answer.get().filter(|(until, _)| *until <= now) {
                let before = name.clone().flatten();
                *entry = Arc::new(Lookup {
                    before,
                    ..Lookup::default()
                });
            }
            entry.clone()
        };
        let ask = || async {
            let answer = tokio::time::timeout(LOOKUP_TIMEOUT, async {
                // More at a time would let a flood of fake ones keep DNS busy.
                let _permit = self.lookups.acquire().await.ok()?;
                self.look_up(ip).await
            });
            let name = answer.await.ok().flatten();
            let keep = match &name {
                Some(Some(_)) => 86_400,
                Some(None) => 3600,
                None => 60,
            };
            (now + keep, name.or_else(|| known.before.clone().map(Some)))
        };
        let (_, name) = known.answer.get_or_init(ask).await;
        let name = name.as_ref()?.as_ref();
        Some(name.is_some_and(|name| named_in(name, domains)))
    }

    async fn look_up(&self, ip: IpAddr) -> Option<Option<String>> {
        let Some(name) = crate::rdns::query_ptr(self.resolver?, ip).await? else {
            return Some(None);
        };
        // Anybody can name an own address like an engine's; the engine's zone
        // then does not name that address.
        if !ENGINES.iter().any(|engine| named_in(&name, engine.domains)) {
            return Some(None);
        }
        let own = tokio::net::lookup_host((name.as_str(), 0))
            .await
            .ok()?
            .any(|found| crate::web_service::canonical_ip(found.ip()) == ip);
        Some(own.then_some(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(ua: &str) -> Option<Client> {
        match claim(&ua.to_ascii_lowercase()) {
            Claim::Engine(_) => None,
            Claim::Is(client) => Some(client),
        }
    }

    #[test]
    fn user_agents_by_system_and_kind() {
        use Client::*;
        for (ua, os, kind) in [
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
                Os::Windows,
                Some(Browser),
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/26.0 Safari/605.1.15",
                Os::Macos,
                Some(Browser),
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
                Os::Ios,
                Some(Browser),
            ),
            (
                "Mozilla/5.0 (Linux; Android 15; CUBOT KINGKONG) AppleWebKit/537.36 Chrome/155.0.0.0 Mobile Safari/537.36",
                Os::Android,
                Some(Browser),
            ),
            (
                "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 Chrome/155.0.0.0 Safari/537.36",
                Os::Chromeos,
                Some(Browser),
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0",
                Os::Linux,
                Some(Browser),
            ),
            (
                "Opera/9.80 (J2ME/MIDP; Opera Mini/7.1; U; en) Presto/2.12",
                Os::Other,
                Some(Browser),
            ),
            (
                "Mozilla/5.0 (Linux; Android 6.0.1) AppleWebKit/537.36 Chrome/155.0.0.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                Os::Android,
                None,
            ),
            (
                "Mozilla/5.0 (compatible; YandexImages/3.0; +http://yandex.com/bots)",
                Os::Other,
                None,
            ),
            (
                "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
                Os::Other,
                Some(AiCrawler),
            ),
            (
                "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
                Os::Other,
                Some(Crawler),
            ),
            (
                "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
                Os::Other,
                Some(Crawler),
            ),
            ("curl/8.17.0", Os::Other, Some(Tool)),
            ("", Os::Other, Some(Tool)),
            (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/155.0.0.0 Safari/537.36",
                Os::Linux,
                Some(Tool),
            ),
        ] {
            assert_eq!(os_of(&ua.to_ascii_lowercase()), os, "{ua}");
            assert_eq!(client(ua), kind, "{ua}");
        }
    }

    #[test]
    fn only_the_engines_own_names_count() {
        let google = ENGINES[0].domains;
        for (name, theirs) in [
            ("crawl-66-249-66-1.googlebot.com", true),
            ("crawl-66-249-66-1.googlebot.com.", true),
            ("geo-crawl-1.geo.googlebot.com", true),
            ("rate-limited-proxy-66-249-90-77.google.com", true),
            ("google-proxy-66-249-81-1.google.com", false),
            ("rate-limited-proxy-1.evil.google.com", false),
            ("1.2.3.4.bc.googleusercontent.com", false),
            ("fakegooglebot.com", false),
            ("googlebot.com.evil.example", false),
            ("googlebot.com", false),
        ] {
            assert_eq!(named_in(name, google), theirs, "{name}");
        }
    }

    #[tokio::test]
    async fn a_known_name_answers_and_silence_is_no_answer() {
        let names = Names::default();
        let ip = "66.249.66.1".parse().unwrap();
        assert_eq!(names.confirm(ip, &["googlebot.com"], 0).await, None);
        names.know(ip, Some("crawl-66-249-66-1.googlebot.com"), 86_400);
        assert_eq!(names.confirm(ip, &["googlebot.com"], 0).await, Some(true));
        assert_eq!(names.confirm(ip, &["search.msn.com"], 0).await, Some(false));
        // No name server answers here: once confirmed holds, once denied does not.
        for now in [86_400, 86_460] {
            names.sweep(now);
            assert_eq!(names.confirm(ip, &["googlebot.com"], now).await, Some(true));
        }
        // Nor do fake ones push it out.
        for n in 0..MAX_KNOWN as u32 {
            names.know(IpAddr::from(n.to_be_bytes()), None, u64::MAX);
        }
        let other = "192.0.2.7".parse().unwrap();
        assert_eq!(names.confirm(other, &["googlebot.com"], 86_460).await, None);
        assert_eq!(names.known.len(), 2);
        assert_eq!(
            names.confirm(ip, &["googlebot.com"], 86_520).await,
            Some(true)
        );
        names.sweep(3 * 86_400);
        assert!(names.known.is_empty());
        names.know(ip, None, 86_400);
        assert_eq!(names.confirm(ip, &["googlebot.com"], 0).await, Some(false));
        assert_eq!(names.confirm(ip, &["googlebot.com"], 86_400).await, None);
    }

    #[tokio::test]
    async fn an_address_holds_one_lookup_and_its_silence_counts_for_a_minute() {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut names = Names {
            resolver: silent.local_addr().ok(),
            ..Names::default()
        };
        let ip = "192.0.2.7".parse().unwrap();
        let of = &["googlebot.com"];
        {
            let both = async { tokio::join!(names.confirm(ip, of, 0), names.confirm(ip, of, 0)) };
            let mut both = std::pin::pin!(both);
            let soon = Duration::from_millis(50);
            assert!(tokio::time::timeout(soon, &mut both).await.is_err());
            assert_eq!(names.lookups.available_permits(), 63);
            names.sweep(0);
            assert_eq!(names.known.len(), 1);
        }
        names.sweep(0);
        assert!(names.known.is_empty(), "both went away");
        names.resolver = None;
        assert_eq!(names.confirm(ip, of, 0).await, None);
        names.lookups.close();
        assert_eq!(names.confirm(ip, of, 59).await, None);
        let until = || {
            names
                .known
                .get(&key_of(ip))
                .unwrap()
                .answer
                .get()
                .unwrap()
                .0
        };
        assert_eq!(until(), 60);
        names.confirm(ip, of, 60).await;
        assert_eq!(until(), 120);
    }
}
