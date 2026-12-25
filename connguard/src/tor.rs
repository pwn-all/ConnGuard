//! Addresses Tor exits use, from the Tor project's own directory. Fetched only
//! while a rule names Tor, and kept in a file for the next start.
use std::{
    collections::HashSet,
    net::IpAddr,
    path::PathBuf,
    sync::{Mutex, PoisonError, RwLock},
    time::{Duration, UNIX_EPOCH},
};

use serde::Deserialize;

use crate::drops::{Key, key_of};

/// With the relays' own addresses: an exit is mostly seen under its IPv6 one,
/// which the list of measured exit addresses lacks.
const URL: &str = "https://onionoo.torproject.org/details?flag=exit&running=true&fields=or_addresses,exit_addresses";
const EVERY: u64 = 6 * 3600;
const RETRY: u64 = 600;
/// Fewer is an outage of the directory, not of Tor.
const MIN_EXITS: usize = 100;
/// The list has less than one megabyte.
const MAX_SIZE: usize = 32 << 20;

#[derive(Deserialize)]
struct Directory {
    relays: Vec<Relay>,
}

#[derive(Deserialize)]
struct Relay {
    #[serde(default)]
    or_addresses: Vec<String>,
    #[serde(default)]
    exit_addresses: Vec<String>,
}

#[derive(Default)]
pub(crate) struct Tor {
    path: PathBuf,
    exits: RwLock<HashSet<Key>>,
    /// When the list was fetched, and when it was last tried.
    times: Mutex<(u64, u64)>,
}

fn parse(json: &[u8]) -> Result<HashSet<IpAddr>, String> {
    let directory: Directory = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    let exits: HashSet<IpAddr> = directory
        .relays
        .iter()
        .flat_map(|relay| {
            let own = relay
                .or_addresses
                .iter()
                .filter_map(|address| Some(address.parse::<std::net::SocketAddr>().ok()?.ip()));
            own.chain(relay.exit_addresses.iter().filter_map(|ip| ip.parse().ok()))
        })
        .collect();
    match exits.len() {
        few if few < MIN_EXITS => Err(format!("only {few} addresses")),
        _ => Ok(exits),
    }
}

impl Tor {
    pub(crate) fn open(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let saved = std::fs::read_to_string(&path).unwrap_or_default();
        let fetched = std::fs::metadata(&path)
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|at| at.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |at| at.as_secs());
        let exits = saved.lines().filter_map(|ip| ip.parse().ok()).map(key_of);
        let mut exits: HashSet<Key> = exits.collect();
        // Half a list is none, and is fetched at once.
        let whole = exits.len() >= MIN_EXITS;
        if !whole {
            exits.clear();
        }
        Self {
            path,
            exits: RwLock::new(exits),
            times: Mutex::new((if whole { fetched } else { 0 }, 0)),
        }
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        let exits = self.exits.read().unwrap_or_else(PoisonError::into_inner);
        exits.contains(&key_of(ip))
    }

    #[cfg(test)]
    pub(crate) fn add(&self, ip: IpAddr) {
        self.exits.write().unwrap().insert(key_of(ip));
    }

    /// How many addresses, and when they were fetched (0: never).
    pub(crate) fn state(&self) -> (usize, u64) {
        let exits = self.exits.read().unwrap_or_else(PoisonError::into_inner);
        let times = self.times.lock().unwrap_or_else(PoisonError::into_inner);
        (exits.len(), times.0)
    }

    /// Whether to fetch now; counts as a try.
    pub(crate) fn due(&self, now: u64) -> bool {
        let mut times = self.times.lock().unwrap_or_else(PoisonError::into_inner);
        let due = now >= times.0.saturating_add(EVERY) && now >= times.1.saturating_add(RETRY);
        if due {
            times.1 = now;
        }
        due
    }

    pub(crate) async fn fetch(&self, now: u64) {
        let answer = async {
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(60))
                .build()?;
            let mut answer = client.get(URL).send().await?.error_for_status()?;
            let mut json = Vec::new();
            while let Some(part) = answer.chunk().await? {
                json.extend_from_slice(&part);
                if json.len() > MAX_SIZE {
                    break; // cut off, it is no JSON
                }
            }
            Ok::<_, reqwest::Error>(json)
        };
        let exits = match answer.await {
            Ok(json) => parse(&json),
            Err(e) => Err(format!("{e:?}")),
        };
        let exits = match exits {
            Ok(exits) => exits,
            Err(e) => return eprintln!("Tor exits: not updated: {e}"),
        };
        let lines: String = exits.iter().map(|ip| format!("{ip}\n")).collect();
        let count = exits.len();
        *self.exits.write().unwrap_or_else(PoisonError::into_inner) =
            exits.into_iter().map(key_of).collect();
        self.times.lock().unwrap_or_else(PoisonError::into_inner).0 = now;
        println!("Tor exits: {count} addresses");
        let path = self.path.clone();
        let save = move || crate::gate::replace_file(&path, lines.as_bytes(), 0o644);
        if let Ok(Err(e)) = tokio::task::spawn_blocking(save).await {
            eprintln!("Tor exits: not saved: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_names_the_exits_of_both_families() {
        let relay = |n: usize| {
            format!(
                r#"{{"or_addresses":["10.0.{}.{}:443","[2001:db8:0:{n:x}::1]:9001"],"exit_addresses":["10.1.{}.{}"]}}"#,
                n / 250,
                n % 250,
                n / 250,
                n % 250
            )
        };
        let list = |n| (0..n).map(relay).collect::<Vec<_>>().join(",");
        let json = |n| format!(r#"{{"version":"8.0","relays":[{}]}}"#, list(n));
        assert_eq!(parse(json(300).as_bytes()).unwrap().len(), 900);
        assert!(parse(json(10).as_bytes()).is_err(), "an outage");
        assert!(parse(b"<html>").is_err());

        let path = std::env::temp_dir().join(format!("tor-{}.txt", std::process::id()));
        std::fs::write(&path, "10.1.0.7\n").unwrap();
        let half = Tor::open(&path);
        assert!(
            half.state() == (0, 0) && half.due(1_800_000_000),
            "half a list"
        );
        let lines: String = (0..200)
            .map(|n| format!("10.1.0.{n}\n2001:db8:0:{n:x}::1\n"))
            .collect();
        std::fs::write(&path, lines).unwrap();
        let tor = Tor::open(&path);
        std::fs::remove_file(&path).unwrap();
        assert!(tor.contains("::ffff:10.1.0.7".parse().unwrap()));
        // An exit may take any address of its /64.
        assert!(tor.contains("2001:db8:0:7::99".parse().unwrap()));
        assert!(!tor.contains("10.1.1.8".parse().unwrap()));
        let (count, at) = tor.state();
        assert!(count == 400 && !tor.due(at + 60) && tor.due(at + EVERY));
        assert!(!tor.due(at + EVERY + 60) && tor.due(at + EVERY + RETRY));
    }
}
