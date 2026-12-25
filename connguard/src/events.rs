//! What the built-in proxy did: counters for monitoring, and the requests it
//! stopped for the operators. Repeats of one address count up one entry, so a
//! flood fills neither the list nor the log.
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::IpAddr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{SyncSender, TrySendError},
    },
    thread::JoinHandle,
};

use serde::Serialize;

use crate::{
    drops::{Key, key_of},
    rules::{Facts, Rule},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Kind {
    /// To the site, with a clearance.
    Forwarded,
    /// To the site, without one.
    Allowed,
    CheckShown,
    Unverified,
    Passed,
    Refused,
    Blocked,
    Redirected,
    Challenged,
    Limited,
    Flood,
    DryRun,
}

pub(crate) const KINDS: [(Kind, &str); 12] = [
    (Kind::Forwarded, "forwarded"),
    (Kind::Allowed, "allowed"),
    (Kind::CheckShown, "check-shown"),
    (Kind::Unverified, "unverified"),
    (Kind::Passed, "passed"),
    (Kind::Refused, "refused"),
    (Kind::Blocked, "blocked"),
    (Kind::Redirected, "redirected"),
    (Kind::Challenged, "challenged"),
    (Kind::Limited, "limited"),
    (Kind::Flood, "flood"),
    (Kind::DryRun, "dry-run"),
];

type Counts = [u64; KINDS.len()];

#[derive(Clone, Serialize)]
pub(crate) struct Event {
    /// The reference the visitor's page shows.
    pub(crate) id: String,
    /// First and last request, Unix seconds.
    pub(crate) at: u64,
    pub(crate) last: u64,
    pub(crate) count: u64,
    pub(crate) kind: Kind,
    pub(crate) rule: String,
    pub(crate) detail: String,
    pub(crate) ip: IpAddr,
    pub(crate) country: String,
    pub(crate) asn: u32,
    pub(crate) network: String,
    pub(crate) method: String,
    pub(crate) host: String,
    pub(crate) path: String,
    pub(crate) user_agent: String,
}

const KEPT: usize = 10_000;
const KEPT_SECS: u64 = 86_400;
/// Addresses and rules per minute that get an entry of their own.
const MAX_OPEN: usize = 10_000;
const HOURS: usize = 24;

#[derive(Default)]
struct Log {
    /// Still counting, by their minute.
    open: HashMap<(u64, Kind, String, Key), Event>,
    closed: VecDeque<Event>,
    /// Unix hours and what happened in them.
    hours: VecDeque<(u64, Counts)>,
    counted: Counts,
}

#[derive(Default)]
pub(crate) struct Events {
    totals: [AtomicU64; KINDS.len()],
    /// Hits and the last one, by rule.
    rules: dashmap::DashMap<String, (u64, u64)>,
    log: Mutex<Log>,
    /// Held through a sweep, so that the last one has what an earlier one took.
    sweeping: Mutex<()>,
    file: Mutex<Option<File>>,
    /// Events and changes that are in neither the list nor the file.
    lost: Arc<AtomicU64>,
}

struct File {
    path: std::path::PathBuf,
    lines: SyncSender<String>,
    writer: JoinHandle<()>,
}

impl File {
    fn open(path: std::path::PathBuf, lost: &Arc<AtomicU64>) -> std::io::Result<Self> {
        let (lines, writer) = // A message can be the 10,000 events of a minute.
            crate::request_log::rotating(path.clone(), 16, lost.clone())?;
        Ok(Self {
            path,
            lines,
            writer,
        })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn cut(text: &str, max: usize) -> String {
    // U+009B starts a terminal's control sequence, and JSON lets it through.
    let shown = |c: char| if c.is_control() { ' ' } else { c };
    text.chars().take(max).map(shown).collect()
}

impl Events {
    /// `CONNGUARD_EVENT_LOG`: also written there, one JSON object per line.
    pub(crate) fn from_env() -> Result<Self, String> {
        let path = std::env::var_os("CONNGUARD_EVENT_LOG").filter(|path| !path.is_empty());
        let lost = Arc::default();
        let file = path
            .map(|path| File::open(path.into(), &lost))
            .transpose()
            .map_err(|e| format!("CONNGUARD_EVENT_LOG: {e}"))?;
        Ok(Self {
            file: Mutex::new(file),
            lost,
            ..Self::default()
        })
    }

    /// At once, as the queue is short: a full disk must not hold up requests.
    fn write(&self, lines: String) {
        let mut out = lock(&self.file);
        let Some(file) = &mut *out else { return };
        if lines.is_empty() {
            return;
        }
        let mut sent = file.lines.try_send(lines);
        // It gave up when it could not write. There may be room again.
        if let Err(TrySendError::Disconnected(lines)) = sent {
            sent = match File::open(file.path.clone(), &self.lost) {
                Ok(again) => {
                    *file = again;
                    file.lines.try_send(lines)
                }
                Err(_) => Err(TrySendError::Full(lines)),
            };
        }
        if let Err(TrySendError::Full(lines) | TrySendError::Disconnected(lines)) = sent {
            self.lost.fetch_add(lines.lines().count() as u64, Relaxed);
        }
    }

    /// Writes what is still counting, and waits until it is in the file.
    pub(crate) fn close(&self, now: u64) {
        self.sweep(now + 60);
        let file = lock(&self.file).take();
        if let Some(File { lines, writer, .. }) = file {
            drop(lines);
            let _ = writer.join();
        }
    }

    pub(crate) fn lost(&self) -> u64 {
        self.lost.load(Relaxed)
    }

    pub(crate) fn count(&self, kind: Kind) {
        self.totals[kind as usize].fetch_add(1, Relaxed);
    }

    pub(crate) fn hit(&self, rule: &str, now: u64) {
        let mut hits = match self.rules.get_mut(rule) {
            Some(hits) => hits,
            None => self.rules.entry(rule.to_owned()).or_default(),
        };
        *hits = (hits.0 + 1, now);
    }

    /// Forgets the hits of all other rules.
    pub(crate) fn keep_rules(&self, rules: &[Rule]) {
        let names: HashSet<&String> = rules.iter().map(|rule| &rule.name).collect();
        self.rules.retain(|name, _| names.contains(name));
    }

    /// Counts it and keeps who it was. The reference for the visitor, empty
    /// when there is no more room for it.
    pub(crate) fn note(
        &self,
        kind: Kind,
        rule: &str,
        detail: &str,
        facts: &Facts,
        now: u64,
    ) -> String {
        self.count(kind);
        let key = (now / 60, kind, rule.to_owned(), key_of(facts.ip));
        let mut log = lock(&self.log);
        if let Some(event) = log.open.get_mut(&key) {
            event.count += 1;
            event.last = now;
            return event.id.clone();
        }
        if log.open.len() >= MAX_OPEN {
            self.lost.fetch_add(1, Relaxed);
            return String::new();
        }
        let mut id = [0; 5];
        // A reference that repeats is no harm.
        let _ = getrandom::fill(&mut id);
        let id = hex::encode_upper(id);
        let event = Event {
            id: id.clone(),
            at: now,
            last: now,
            count: 1,
            kind,
            rule: rule.to_owned(),
            detail: cut(detail, 400),
            ip: facts.ip,
            country: facts.country.clone(),
            asn: facts.asn,
            network: facts.networks(),
            method: cut(&facts.method, 20),
            host: cut(&facts.host, 200),
            path: cut(&facts.path, 300),
            user_agent: cut(&facts.user_agent, 300),
        };
        log.open.insert(key, event);
        id
    }

    /// A change of the settings, for the journal and the log.
    pub(crate) fn audit(&self, change: &serde_json::Value) {
        println!("settings changed: {change}");
        self.write(format!("{change}\n"));
    }

    /// Closes the entries of other minutes and forgets those of yesterday.
    pub(crate) fn sweep(&self, now: u64) {
        let _sweeping = lock(&self.sweeping);
        let mut log = lock(&self.log);
        // Read under the lock: older totals than the last ones would underflow.
        let totals = self.totals();
        let hour = now / 3600;
        if log.hours.back().is_none_or(|last| last.0 != hour) {
            log.hours.push_back((hour, Counts::default()));
            while log
                .hours
                .front()
                .is_some_and(|h| h.0 + HOURS as u64 <= hour)
            {
                log.hours.pop_front();
            }
        }
        let before = std::mem::replace(&mut log.counted, totals);
        if let Some((_, counts)) = log.hours.back_mut() {
            for (n, count) in counts.iter_mut().enumerate() {
                *count += totals[n] - before[n];
            }
        }
        let minute = now / 60;
        let done = log.open.extract_if(|(of, ..), _| *of != minute);
        let mut done: Vec<Event> = done.map(|(_, event)| event).collect();
        // Requests wait for this lock, and it can be thousands of events.
        drop(log);
        done.sort_by_key(|event| event.last);
        if lock(&self.file).is_some() {
            let lines = done.iter().map(|e| format!("{}\n", serde_json::json!(e)));
            self.write(lines.collect());
        }
        let mut log = lock(&self.log);
        log.closed.extend(done);
        while log.closed.len() > KEPT
            || log
                .closed
                .front()
                .is_some_and(|event| event.last + KEPT_SECS < now)
        {
            log.closed.pop_front();
        }
    }

    /// Newest first.
    pub(crate) fn list(&self) -> Vec<Event> {
        let log = lock(&self.log);
        let mut all: Vec<Event> = log.open.values().chain(&log.closed).cloned().collect();
        drop(log);
        all.sort_by_key(|event| std::cmp::Reverse(event.last));
        all.truncate(KEPT);
        all
    }

    pub(crate) fn hours(&self) -> Vec<(u64, Counts)> {
        let log = lock(&self.log);
        log.hours.iter().copied().collect()
    }

    pub(crate) fn totals(&self) -> Counts {
        std::array::from_fn(|n| self.totals[n].load(Relaxed))
    }

    /// Hits and the time of the last one.
    pub(crate) fn hits(&self, rule: &str) -> (u64, u64) {
        self.rules.get(rule).map_or((0, 0), |hits| *hits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeats_count_up_and_old_entries_go() {
        for (n, (kind, _)) in KINDS.iter().enumerate() {
            assert_eq!(*kind as usize, n);
        }
        let events = Events::default();
        let facts = |ip: &str| Facts {
            ip: ip.parse().unwrap(),
            ..crate::rules::facts_for_tests()
        };
        let now = 1_800_000_000;
        let first = events.note(Kind::Blocked, "geo", "", &facts("192.0.2.7"), now);
        let again = events.note(Kind::Blocked, "geo", "", &facts("192.0.2.7"), now + 5);
        let other = events.note(Kind::Blocked, "geo", "", &facts("192.0.2.8"), now + 6);
        assert!(first == again && first != other && first.len() == 10);
        events.hit("geo", now + 6);
        events.hit("geo", now + 7);
        assert_eq!(events.hits("geo"), (2, now + 7));
        let list = events.list();
        assert_eq!((list.len(), list[0].count, list[1].count), (2, 1, 2));

        events.sweep(now + 60);
        assert_eq!(events.list().len(), 2, "kept after their minute");
        let later = events.note(Kind::Blocked, "geo", "", &facts("192.0.2.7"), now + 61);
        assert_ne!(first, later);
        events.sweep(now + 3600);
        let blocked = |hour: &(u64, Counts)| hour.1[Kind::Blocked as usize];
        assert_eq!(events.hours().iter().map(blocked).sum::<u64>(), 4);
        events.sweep(now + KEPT_SECS + 3600);
        assert!(events.list().is_empty());
        for n in 0..MAX_OPEN as u32 + 10 {
            let ip = IpAddr::from((0x0b00_0000 + n).to_be_bytes());
            events.note(
                Kind::Flood,
                "",
                "",
                &Facts {
                    ip,
                    ..crate::rules::facts_for_tests()
                },
                now,
            );
        }
        assert_eq!((events.list().len(), events.lost()), (MAX_OPEN, 10));
    }

    #[test]
    fn the_log_has_every_event_when_the_process_ends() {
        let path = std::env::temp_dir().join(format!("events-{}.jsonl", std::process::id()));
        let events = Events {
            file: Mutex::new(Some(File::open(path.clone(), &Arc::default()).unwrap())),
            ..Events::default()
        };
        let facts = crate::rules::facts_for_tests();
        let end = 1_800_000_059;
        let first = events.note(Kind::Blocked, "geo", "", &facts, end);
        let next = events.note(Kind::Blocked, "geo", "", &facts, end + 1);
        assert_ne!(first, next, "each minute has its own");
        events.hit("geo", end);
        events.keep_rules(&[crate::rules::search_engines()]);
        assert_eq!(events.hits("geo"), (0, 0));
        events.audit(&serde_json::json!({"kind": "settings"}));
        events.close(end + 1);
        let log = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(log.lines().count(), 3);
        assert!(log.contains(&first) && log.contains(&next));
    }

    #[test]
    fn a_full_disk_costs_the_events_of_that_time_only() {
        let path = std::env::temp_dir().join(format!("full-{}.jsonl", std::process::id()));
        let events = Events::default();
        *lock(&events.file) = Some(File::open("/dev/full".into(), &events.lost).unwrap());
        events.write("1\n2\n".into());
        while !lock(&events.file).as_ref().unwrap().writer.is_finished() {
            std::thread::yield_now();
        }
        assert_eq!(events.lost(), 2, "at once");
        lock(&events.file).as_mut().unwrap().path = path.clone();
        std::fs::write(&path, "half a li").unwrap();
        events.write("3\n".into());
        events.close(0);
        assert_eq!(events.lost(), 2);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "half a li\n3\n");
        std::fs::remove_file(&path).unwrap();
    }
}
