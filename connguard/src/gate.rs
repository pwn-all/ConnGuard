//! Settings of the site gate that change while it runs (`guard.json`), and the
//! difficulty of its Argon2id proof of work.
use std::{
    collections::HashMap,
    io::Write,
    net::IpAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock},
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::rules::{Net, Rule};

/// Who has to solve a proof of work. A `block` verdict never gets one.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Pow {
    Off,
    /// Everyone whose verdict or evidence is not good enough to pass.
    StepUp,
    Always,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Live {
    pub(crate) pow: Pow,
    pub(crate) memory_kib: u32,
    pub(crate) iterations: u32,
    /// Expected hashes per solution, for a spotless and for the worst score.
    pub(crate) min_difficulty: u32,
    pub(crate) max_difficulty: u32,
    /// Proofs per minute above which each costs proportionally more: solved in
    /// all, and asked of one /24 or /48.
    pub(crate) busy_per_minute: u32,
    pub(crate) network_per_minute: u32,
    // The rest applies to the built-in reverse proxy (`waf`) only.
    pub(crate) clearance_secs: u64,
    /// Another value revokes every clearance issued so far.
    pub(crate) epoch: u32,
    /// Requests to the site per minute with one clearance; 0: no limit.
    pub(crate) clearance_per_minute: u32,
    /// Paths that need no clearance: exact, or everything below one ending in `/`.
    pub(crate) allow_paths: Vec<String>,
    /// Addresses that need none either, whatever the rules say.
    pub(crate) allow_nets: Vec<Net>,
    pub(crate) privacy_url: String,
    /// Requests without clearance per minute after which an address is dropped
    /// for `drop_secs`; 0 never drops.
    pub(crate) drop_after_per_minute: u32,
    pub(crate) drop_secs: u64,
    pub(crate) rules: Vec<Rule>,
}

/// What crawlers and certificate authorities read without a check.
const OPEN: [&str; 2] = ["/robots.txt", "/.well-known/"];

impl Default for Live {
    fn default() -> Self {
        Self {
            pow: Pow::StepUp,
            memory_kib: 16_384,
            iterations: 1,
            min_difficulty: 64,
            max_difficulty: 1024,
            busy_per_minute: 120,
            network_per_minute: 10,
            clearance_secs: 86_400,
            epoch: 0,
            clearance_per_minute: 3000,
            allow_paths: OPEN.map(Into::into).into(),
            allow_nets: Vec::new(),
            privacy_url: String::new(),
            drop_after_per_minute: 1200,
            drop_secs: 600,
            // Behind the check alone a site would leave every search result.
            rules: vec![crate::rules::search_engines()],
        }
    }
}

impl Live {
    fn parse(text: &str) -> Result<Self, String> {
        let live: Self = serde_json::from_str(text).map_err(|e| e.to_string())?;
        live.check()?;
        Ok(live)
    }

    fn check(&self) -> Result<(), String> {
        let live = self;
        // Each check of a solution costs the server this much memory and time.
        if !(8..=65_536).contains(&live.memory_kib) || !(1..=10).contains(&live.iterations) {
            return Err("memory_kib must be 8..65536 and iterations 1..10".into());
        }
        if live.min_difficulty == 0
            || live.min_difficulty > live.max_difficulty
            || live.max_difficulty > 1_000_000
        {
            return Err("difficulty must be 1 <= min <= max <= 1000000".into());
        }
        if live.busy_per_minute == 0 || live.network_per_minute == 0 {
            return Err("the per-minute rates must be at least 1".into());
        }
        if !(60..=2_592_000).contains(&live.clearance_secs) {
            return Err("clearance_secs must be 60..2592000".into());
        }
        if !(1..=86_400).contains(&live.drop_secs) {
            return Err("drop_secs must be 1..86400".into());
        }
        if !live.allow_paths.iter().all(|p| p.starts_with('/')) {
            return Err("allow_paths must start with /".into());
        }
        if !live.privacy_url.is_empty()
            && !(live.privacy_url.starts_with("https://") || live.privacy_url.starts_with('/'))
        {
            return Err("privacy_url must be an https:// URL or a path".into());
        }
        crate::rules::check(&live.rules)
    }

    /// The two paths of the defaults are for reading what lies there. A site
    /// that sends every path to one script, as WordPress does, takes orders in
    /// the query and the body: `/robots.txt?rest_route=…`.
    pub(crate) fn allows(&self, method: &http::Method, uri: &http::Uri) -> bool {
        let reads = matches!(*method, http::Method::GET | http::Method::HEAD);
        let plain = reads && uri.query().is_none();
        self.allow_paths.iter().any(|allowed| {
            crate::rules::same_path(uri.path(), allowed)
                && (plain || !OPEN.contains(&allowed.as_str()))
        })
    }

    pub(crate) fn allows_ip(&self, ip: IpAddr) -> bool {
        self.allow_nets.iter().any(|net| net.contains(ip))
    }

    /// Expected hashes for this visitor: between the two limits by risk score,
    /// then multiplied by how far the demand is above its normal rate.
    fn difficulty(&self, score: u32, total: u32, network: u32) -> u32 {
        let (min, max) = (
            f64::from(self.min_difficulty),
            f64::from(self.max_difficulty),
        );
        let by_risk = min * (max / min).powf(f64::from(score.min(100)) / 100.0);
        let demand = (f64::from(total) / f64::from(self.busy_per_minute))
            .max(f64::from(network) / f64::from(self.network_per_minute))
            .max(1.0);
        (by_risk * demand).round().clamp(min, max) as u32
    }
}

/// What an operator did, in words: `rule geo changed`, `pow changed`.
pub(crate) fn changes(before: &Live, after: &Live) -> Vec<String> {
    let find = |list: &[Rule], name: &str| list.iter().find(|rule| rule.name == name).cloned();
    let mut found = Vec::new();
    for rule in &after.rules {
        match find(&before.rules, &rule.name) {
            None => found.push(format!("rule {:?} added", rule.name)),
            Some(old) if old != *rule => found.push(format!("rule {:?} changed", rule.name)),
            Some(_) => {}
        }
    }
    for rule in &before.rules {
        if find(&after.rules, &rule.name).is_none() {
            found.push(format!("rule {:?} removed", rule.name));
        }
    }
    let order = |own: &[Rule], other: &[Rule]| -> Vec<String> {
        let both = own.iter().filter(|rule| find(other, &rule.name).is_some());
        both.map(|rule| rule.name.clone()).collect()
    };
    if order(&before.rules, &after.rules) != order(&after.rules, &before.rules) {
        found.push("rules reordered".into());
    }
    if let (Ok(serde_json::Value::Object(before)), Ok(serde_json::Value::Object(after))) =
        (serde_json::to_value(before), serde_json::to_value(after))
    {
        for (key, value) in after.iter().filter(|(key, _)| *key != "rules") {
            if before.get(key) != Some(value) {
                let old = before.get(key).unwrap_or(&serde_json::Value::Null);
                found.push(format!("{key}: {old} → {value}"));
            }
        }
    }
    found
}

/// Proofs lately: solved in all, so that asking alone raises nobody else's
/// difficulty, and asked per network, so that nobody collects easy ones. Every
/// minute halves the counts and the difficulty falls back by itself.
#[derive(Default)]
struct Demand {
    minute: u64,
    total: u32,
    networks: HashMap<String, u32>,
}

const MAX_NETWORKS: usize = 20_000;

impl Demand {
    fn age(&mut self, minute: u64) {
        let age = minute.saturating_sub(self.minute).min(31) as u32;
        if age > 0 {
            self.minute = minute;
            self.total >>= age;
            self.networks.retain(|_, n| {
                *n >>= age;
                *n > 0
            });
        }
    }

    fn asked(&mut self, network: String, minute: u64) -> (u32, u32) {
        self.age(minute);
        if self.networks.len() >= MAX_NETWORKS && !self.networks.contains_key(&network) {
            return (self.total, 1);
        }
        let count = self.networks.entry(network).or_default();
        *count = count.saturating_add(1);
        (self.total, *count)
    }
}

/// Which file it is, its change time and length: a copy may keep the old
/// modification time.
type Stamp = (u64, u64, i64, i64, u64);

/// Settings that took the place of others.
pub(crate) struct Change {
    pub(crate) before: Arc<Live>,
    pub(crate) after: Arc<Live>,
    pub(crate) by: String,
    pub(crate) note: String,
}

#[derive(Default)]
pub(crate) struct Settings {
    path: PathBuf,
    /// The file as last looked at, and whether it could be read.
    seen: Mutex<Option<(Stamp, bool)>>,
    live: RwLock<Arc<Live>>,
    demand: Mutex<Demand>,
    /// Held while the file is read or written.
    busy: Mutex<()>,
    /// Why the file is not in force.
    error: Mutex<Option<String>>,
    /// Why the last change is not in the history.
    unrecorded: Mutex<Option<String>>,
    changes: Mutex<Vec<Change>>,
}

/// Settings as they were in force once, in `guard.history/`.
#[derive(Deserialize, Serialize)]
pub(crate) struct Version {
    pub(crate) at: u64,
    pub(crate) by: String,
    pub(crate) note: String,
    pub(crate) settings: Live,
}

const VERSIONS: usize = 100;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unsaved {
    /// Somebody else saved in the meantime.
    Outdated,
    Invalid(String),
    Failed(String),
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// In one step, so that a reader or a crash never meets half a file.
pub(crate) fn replace_file(path: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    replace_file_if(path, content, mode, || true).map(|_| ())
}

/// `still` is asked right before the old file goes. False: it stayed.
fn replace_file_if(
    path: &Path,
    content: &[u8],
    mode: u32,
    still: impl Fn() -> bool,
) -> std::io::Result<bool> {
    // Not the link, but the file it leads to.
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let mut id = [0; 8];
    getrandom::fill(&mut id).map_err(std::io::Error::other)?;
    let fresh = path.with_extension(format!("{}.new", hex::encode(id)));
    let write = || {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(mode)
            .open(&fresh)?;
        file.write_all(content)?;
        file.sync_all()?;
        let replaced = still();
        if replaced {
            std::fs::rename(&fresh, &path)?;
            // The name has to last through a power failure too.
            let folder = path.parent().filter(|folder| *folder != Path::new(""));
            std::fs::File::open(folder.unwrap_or(Path::new(".")))?.sync_all()?;
        }
        Ok(replaced)
    };
    let done = write();
    if !matches!(done, Ok(true)) {
        let _ = std::fs::remove_file(&fresh);
    }
    done
}

impl Settings {
    /// Without a valid file the last good one applies, or the defaults: a typo
    /// must not keep the site down, or open, after a restart.
    pub(crate) fn open(path: impl Into<PathBuf>) -> Self {
        let settings = Self {
            path: path.into(),
            ..Self::default()
        };
        if !settings.reload()
            && settings.error().is_some()
            && let Some((name, last)) = settings.versions().into_iter().next()
        {
            eprintln!("guard settings: the last good ones apply ({name})");
            settings.apply(last.settings);
        }
        settings.changes();
        settings
    }

    fn apply(&self, live: Live) -> (Arc<Live>, Arc<Live>) {
        let after = Arc::new(live);
        let mut live = self.live.write().unwrap_or_else(PoisonError::into_inner);
        (std::mem::replace(&mut live, after.clone()), after)
    }

    /// What changed since the last call, whoever did it.
    pub(crate) fn changes(&self) -> Vec<Change> {
        std::mem::take(&mut lock(&self.changes))
    }

    /// None: there is no file.
    fn stamp(&self) -> std::io::Result<Option<Stamp>> {
        match std::fs::metadata(&self.path) {
            Ok(meta) => Ok(Some((
                meta.dev(),
                meta.ino(),
                meta.ctime(),
                meta.ctime_nsec(),
                meta.len(),
            ))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    #[cfg(test)]
    pub(crate) fn of(live: Live) -> Self {
        Self {
            live: RwLock::new(Arc::new(live)),
            ..Self::default()
        }
    }

    /// Reads the file again if it changed. True when new settings apply. `ours`:
    /// who just wrote which text there, and why.
    fn refresh(&self, ours: Option<[&str; 3]>) -> Result<bool, String> {
        let mut seen = lock(&self.seen);
        let refused = |e: String| format!("{}: {e}", self.path.display());
        let stamp = match self.stamp() {
            Ok(Some(stamp)) => stamp,
            Ok(None) => {
                *seen = None;
                *lock(&self.error) = None;
                return Ok(false);
            }
            Err(e) => {
                *seen = None;
                let e = refused(e.to_string());
                // Reported once.
                return match self.error().as_ref() == Some(&e) {
                    true => Ok(false),
                    false => Err(e),
                };
            }
        };
        if *seen == Some((stamp, true)) {
            return Ok(false);
        }
        let text = std::fs::read(&self.path);
        let before = seen.replace((stamp, text.is_ok()));
        let text = match text {
            Ok(text) => text,
            // Tried again each time, reported once.
            Err(_) if before == Some((stamp, false)) => return Ok(false),
            Err(e) => return Err(refused(e.to_string())),
        };
        let (by, note) = match ours {
            Some([by, note, saved]) if saved.as_bytes() == text => (by, note),
            // Or somebody else was quick to write another one.
            _ => ("guard.json", ""),
        };
        let live = std::str::from_utf8(&text)
            .map_err(|e| e.to_string())
            .and_then(Live::parse)
            .map_err(refused)?;
        let unrecorded = self.remember(by, note, &live).err();
        if let Some(e) = &unrecorded {
            eprintln!("guard settings: no history: {e}");
        }
        *lock(&self.unrecorded) = unrecorded.map(|e| e.to_string());
        let (before, after) = self.apply(live);
        lock(&self.changes).push(Change {
            before,
            after,
            by: by.to_owned(),
            note: note.to_owned(),
        });
        Ok(true)
    }

    /// The periodic check. A broken file keeps the settings in force. True when
    /// new ones apply.
    pub(crate) fn reload(&self) -> bool {
        let _busy = lock(&self.busy);
        self.reread(None)
    }

    fn reread(&self, ours: Option<[&str; 3]>) -> bool {
        match self.refresh(ours) {
            Ok(true) => println!("guard settings read from {}", self.path.display()),
            Ok(false) => return false,
            Err(e) => {
                eprintln!("guard settings refused, the previous ones or the defaults apply: {e}");
                *lock(&self.error) = Some(e);
                return false;
            }
        }
        *lock(&self.error) = None;
        true
    }

    pub(crate) fn error(&self) -> Option<String> {
        lock(&self.error).clone()
    }

    pub(crate) fn unrecorded(&self) -> Option<String> {
        lock(&self.unrecorded).clone()
    }

    /// Names these settings: whoever changes them says which they saw. While
    /// the file is refused it names that file too, as a save replaces it, and it
    /// is another one when somebody took the file away.
    pub(crate) fn version(&self, live: &Live) -> String {
        let refused = self.error().is_some();
        let seen = *lock(&self.seen);
        let file = (seen.is_some(), seen.filter(|_| refused));
        let json = serde_json::to_vec(&(live, file)).unwrap_or_default();
        hex::encode(&Sha256::digest(json)[..8])
    }

    /// Checks and writes new settings, which apply at once.
    pub(crate) fn save(
        &self,
        json: &str,
        version: &str,
        by: &str,
        note: &str,
    ) -> Result<(), Unsaved> {
        let _busy = lock(&self.busy);
        // A change of the file nobody has seen yet must not get lost.
        self.reread(None);
        if self.version(&self.live()) != version {
            return Err(Unsaved::Outdated);
        }
        let mut live = Live::parse(json).map_err(Unsaved::Invalid)?;
        // A lower one would bring back clearances that were revoked.
        live.epoch = live.epoch.max(self.live().epoch);
        let text = serde_json::to_string_pretty(&live).unwrap_or_default() + "\n";
        // shortcut: a file replaced within microseconds of this look is lost,
        // unless its author takes a lock too.
        let seen = lock(&self.seen).map(|seen| seen.0);
        let saved = replace_file_if(&self.path, text.as_bytes(), 0o600, || {
            self.stamp().is_ok_and(|now| now == seen)
        });
        if !saved.map_err(|e| Unsaved::Failed(e.to_string()))? {
            return Err(Unsaved::Outdated);
        }
        self.reread(Some([by, note, &text]));
        match self.error().is_none() && json!(*self.live()) == json!(live) {
            true => Ok(()),
            // Another file took its place at once.
            false => Err(Unsaved::Outdated),
        }
    }

    fn history(&self) -> PathBuf {
        self.path.with_extension("history")
    }

    fn remember(&self, by: &str, note: &str, live: &Live) -> std::io::Result<()> {
        let old = self.versions();
        let json = |live: &Live| serde_json::to_string(live).unwrap_or_default();
        if old
            .first()
            .is_some_and(|(_, last)| json(&last.settings) == json(live))
        {
            return Ok(());
        }
        let folder = self.history();
        std::fs::create_dir_all(&folder)?;
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        // The names sort by time.
        let last = old.first().and_then(|(name, _)| name.parse::<u128>().ok());
        let name = at.as_millis().max(last.map_or(0, |last| last + 1));
        let version = Version {
            at: at.as_secs(),
            by: by.to_owned(),
            note: note.to_owned(),
            settings: live.clone(),
        };
        replace_file(
            &folder.join(format!("{name}.json")),
            &serde_json::to_vec_pretty(&version)?,
            0o600,
        )?;
        for (name, _) in old.iter().skip(VERSIONS - 1) {
            std::fs::remove_file(folder.join(format!("{name}.json")))?;
        }
        Ok(())
    }

    /// Earlier settings by name, the newest first. Those a later release no
    /// longer understands are left out.
    pub(crate) fn versions(&self) -> Vec<(String, Version)> {
        let files = std::fs::read_dir(self.history()).into_iter().flatten();
        let mut found: Vec<(String, Version)> = files
            .filter_map(|file| {
                let path = file.ok()?.path();
                let name = path.file_name()?.to_str()?.strip_suffix(".json")?;
                let version: Version = serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
                version.settings.check().ok()?;
                Some((name.to_owned(), version))
            })
            .collect();
        found.sort_by(|a, b| b.0.cmp(&a.0));
        found
    }

    pub(crate) fn live(&self) -> Arc<Live> {
        self.live
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Counts one more proof asked of `ip`; how hard it has to be.
    pub(crate) fn next_difficulty(&self, live: &Live, score: u32, ip: IpAddr, now: u64) -> u32 {
        let (total, network) = self
            .demand
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .asked(crate::fp_v21::ip_prefix(ip), now / 60);
        live.difficulty(score, total, network)
    }

    pub(crate) fn solved(&self, now: u64) {
        let mut demand = self.demand.lock().unwrap_or_else(PoisonError::into_inner);
        demand.age(now / 60);
        demand.total = demand.total.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn difficulty_follows_the_score_and_the_demand_within_its_limits() {
        let live = Live::default();
        assert_eq!(live.difficulty(0, 1, 1), 64);
        assert_eq!(live.difficulty(50, 1, 1), 256);
        assert_eq!(live.difficulty(100, 1, 1), 1024);
        assert_eq!(live.difficulty(0, 1, 40), 256, "a crowded network");
        assert_eq!(live.difficulty(0, 240, 1), 128, "a busy site");
        assert_eq!(live.difficulty(80, 100_000, 1), 1024);

        let settings = Settings::default();
        let ip = "192.0.2.7".parse().unwrap();
        let last = (0..80).map(|_| settings.next_difficulty(&live, 0, ip, 600));
        assert_eq!(last.last(), Some(512));
        assert_eq!(settings.next_difficulty(&live, 0, ip, 660), 262);
        assert_eq!(settings.next_difficulty(&live, 0, ip, 6000), 64);
        (0..240).for_each(|_| settings.solved(6000));
        let other = "198.51.100.7".parse().unwrap();
        assert_eq!(settings.next_difficulty(&live, 0, other, 6000), 128);
    }

    #[test]
    fn the_documented_example_is_valid() {
        let doc = include_str!("../../docs/waf.md");
        let example = doc.split("```json\n").nth(1).unwrap();
        let live = Live::parse(example.split("```").next().unwrap()).unwrap();
        assert!(
            allows(&live, "GET", "/webhooks/pay")
                && !allows(&live, "GET", "/webhooks/%2e%2e/admin")
        );
        assert!(live.allows_ip("192.0.2.77".parse().unwrap()));
        let rules = doc.split("```jsonc\n").nth(1).unwrap();
        let rules = format!("{{{}}}", rules.split("```").next().unwrap());
        assert_eq!(Live::parse(&rules).unwrap().rules.len(), 5);
    }

    #[test]
    fn the_file_applies_without_a_restart_and_a_broken_one_changes_nothing() {
        let path = std::env::temp_dir().join(format!("guard-{}.json", std::process::id()));
        std::fs::write(&path, r#"{"min_difficulty": 10}"#).unwrap();
        let settings = Settings::open(&path);
        assert_eq!(settings.live().min_difficulty, 10);
        std::fs::write(&path, r#"{"min_difficulty": 200, "pow": "always"}"#).unwrap();
        settings.reload();
        let live = settings.live();
        assert_eq!((live.min_difficulty, live.pow), (200, Pow::Always));
        for broken in [
            "{",
            r#"{"min_dificulty": 5}"#,
            r#"{"min_difficulty": 0}"#,
            r#"{"min_difficulty": 2000}"#,
            r#"{"memory_kib": 1000000}"#,
            r#"{"allow_paths": ["api/"]}"#,
            r#"{"allow_nets": ["192.0.2.0/33"]}"#,
            r#"{"privacy_url": "javascript:alert(1)"}"#,
        ] {
            std::fs::write(&path, broken).unwrap();
            assert!(!settings.reload());
            assert_eq!(settings.live().min_difficulty, 200, "{broken}");
            assert!(settings.error().is_some());
            let restarted = Settings::open(&path);
            assert_eq!(restarted.live().min_difficulty, 200, "the last good ones");
        }
        std::fs::remove_file(&path).unwrap();
        settings.reload();
        assert_eq!(settings.live().min_difficulty, 200);
        assert_eq!(settings.error(), None, "no file, no broken one");
        assert_eq!(Settings::open(&path).live().min_difficulty, 64);
        // What cannot be read is reported once and tried until it can.
        std::fs::create_dir(&path).unwrap();
        assert!(settings.refresh(None).is_err());
        assert_eq!(settings.refresh(None), Ok(false));
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, r#"{"min_difficulty": 30}"#).unwrap();
        assert!(settings.reload());
        assert_eq!(settings.error(), None);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir_all(path.with_extension("history")).unwrap();
    }

    #[test]
    fn settings_are_saved_once_checked_and_only_over_those_the_operator_saw() {
        let path = std::env::temp_dir().join(format!("guard-save-{}.json", std::process::id()));
        std::fs::write(&path, r#"{"epoch": 3}"#).unwrap();
        let settings = Settings::open(&path);
        let version = || settings.version(&settings.live());
        let seen = version();
        let with = |json: &str, version: &str| settings.save(json, version, "anna", "ticket 7");
        assert!(matches!(
            with(r#"{"epoch": "x"}"#, &seen),
            Err(Unsaved::Invalid(_))
        ));
        assert_eq!(version(), seen);
        with(r#"{"clearance_secs": 600}"#, &seen).unwrap();
        let live = settings.live();
        assert_eq!(
            (live.clearance_secs, live.epoch),
            (600, 3),
            "revoked stays revoked"
        );
        assert_eq!(with("{}", &seen), Err(Unsaved::Outdated));
        // Nor over a change of the file that was not read yet.
        let now = version();
        std::fs::write(&path, r#"{"epoch": 4, "clearance_secs": 700}"#).unwrap();
        assert_eq!(with("{}", &now), Err(Unsaved::Outdated));
        assert_eq!(settings.live().clearance_secs, 700);
        let changes = settings.changes();
        let by: Vec<_> = changes.iter().map(|change| change.by.as_str()).collect();
        assert_eq!(by, ["anna", "guard.json"], "both are told");
        // Nor over an unfinished one, before the operator was shown that.
        let now = version();
        std::fs::write(&path, r#"{"epoch": 5,"#).unwrap();
        assert_eq!(with("{}", &now), Err(Unsaved::Outdated));
        assert!(settings.error().is_some());
        let refused = version();
        assert_ne!(now, refused);
        with(r#"{"clearance_secs": 700}"#, &refused).unwrap();
        assert_eq!((settings.error(), version()), (None, now));
        // Nor over one that appears while the new one is being written.
        let other = path.with_extension("new");
        std::fs::write(&other, "mine").unwrap();
        assert!(!replace_file_if(&path, b"{", 0o600, || false).unwrap());
        assert!(settings.stamp().unwrap() == lock(&settings.seen).map(|seen| seen.0));
        assert_eq!(
            std::fs::read(&other).unwrap(),
            b"mine",
            "nor over a neighbour"
        );
        std::fs::remove_file(&other).unwrap();

        let versions = settings.versions();
        let by: Vec<_> = versions
            .iter()
            .map(|(_, v)| (v.by.as_str(), v.note.as_str(), v.settings.clearance_secs))
            .collect();
        assert_eq!(
            by,
            [
                ("guard.json", "", 700),
                ("anna", "ticket 7", 600),
                ("guard.json", "", 86_400)
            ]
        );
        assert_eq!(Settings::open(&path).versions().len(), 3);
        // What somebody wrote right after a save is theirs.
        std::fs::write(&path, r#"{"clearance_secs": 800}"#).unwrap();
        assert!(settings.reread(Some(["anna", "ticket 8", "{}"])));
        assert_eq!(settings.versions()[0].1.by, "guard.json");
        std::fs::write(&path, r#"{"epoch": 4, "clearance_secs": 700}"#).unwrap();
        settings.reload();
        let now = version();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(with("{}", &now), Err(Unsaved::Outdated), "the file is gone");
        with(r#"{"clearance_secs": 700}"#, &version()).unwrap();
        for n in 0..VERSIONS as u64 + 5 {
            let json = format!(r#"{{"clearance_secs": {}}}"#, 1000 + n);
            with(&json, &version()).unwrap();
        }
        assert_eq!(settings.versions().len(), VERSIONS);
        // Settings that would be refused are no way back.
        let history = path.with_extension("history");
        let (newest, _) = settings.versions().remove(0);
        let broken = history.join(format!("{newest}.json"));
        let text = std::fs::read_to_string(&broken).unwrap();
        let text = text.replace("\"min_difficulty\": 64", "\"min_difficulty\": 0");
        std::fs::write(&broken, text).unwrap();
        assert_eq!(settings.versions().len(), VERSIONS - 1);
        std::fs::remove_dir_all(&history).unwrap();
        std::fs::write(&history, "").unwrap();
        with("{}", &version()).unwrap();
        assert!(settings.unrecorded().is_some());
        std::fs::remove_file(&history).unwrap();
        with(r#"{"iterations": 2}"#, &version()).unwrap();
        assert_eq!(settings.unrecorded(), None);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir_all(path.with_extension("history")).unwrap();
    }

    fn allows(live: &Live, method: &str, uri: &str) -> bool {
        live.allows(&method.parse().unwrap(), &uri.parse().unwrap())
    }

    #[test]
    fn the_default_paths_are_open_for_reading_only() {
        let live = Live {
            allow_paths: vec!["/robots.txt".into(), "/.well-known/".into(), "/hook".into()],
            ..Live::default()
        };
        for (method, uri, open) in [
            ("GET", "/robots.txt", true),
            ("HEAD", "/.well-known/security.txt", true),
            ("GET", "/robots.txt?rest_route=/wp/v2/users", false),
            ("GET", "/.well-known/x?", false),
            ("POST", "/robots.txt", false),
            ("POST", "/hook?a=1", true),
        ] {
            assert_eq!(allows(&live, method, uri), open, "{method} {uri}");
        }
    }

    #[test]
    fn allow_lists_match_whole_paths_and_prefixes_only() {
        let live = Live::parse(
            r#"{"allow_paths": ["/robots.txt", "/hook/"], "allow_nets": ["192.0.2.0/24", "2001:db8::/32", "198.51.100.7"]}"#,
        )
        .unwrap();
        for path in ["/robots.txt", "/hook/", "/hook/a/b"] {
            assert!(allows(&live, "GET", path), "{path}");
        }
        for path in [
            "/robots.txt2",
            "/hook",
            "/hook/../admin",
            "/hook/%2e%2e/admin",
            "/hook/..%2Fadmin",
            "/hook//admin",
            "/hook/..;/admin",
            "/hook/a\\..\\admin",
            "/",
            "/hook/./a",
        ] {
            assert!(!allows(&live, "GET", path), "{path}");
        }
        for (ip, allowed) in [
            ("192.0.2.200", true),
            ("192.0.3.1", false),
            ("2001:db8:1::1", true),
            ("2001:db9::1", false),
            ("198.51.100.7", true),
            ("198.51.100.8", false),
        ] {
            assert_eq!(live.allows_ip(ip.parse().unwrap()), allowed, "{ip}");
        }
        assert!(
            Live::parse(r#"{"allow_nets": ["0.0.0.0/0"]}"#)
                .unwrap()
                .allows_ip("9.9.9.9".parse().unwrap())
        );
    }
}
