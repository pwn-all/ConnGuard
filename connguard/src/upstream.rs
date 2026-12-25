//! The servers of the site behind ConnGuard (`WAF_UPSTREAM`). A request goes to
//! the one with the fewest open requests. One that takes no connection is left
//! out for some seconds, and the request goes to another: nothing of it was
//! sent yet, so no order is placed twice. One that leaves several requests in a
//! row without an answer is left out too: it may have the fewest open requests
//! because it fails at once.
use std::{
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{
            AtomicU32, AtomicU64, AtomicUsize,
            Ordering::{Acquire, Relaxed, Release},
        },
    },
    task::{Context, Poll},
    time::Instant,
};

use axum::body::{Body, Bytes};
use http::{Uri, uri::Authority};
use http_body::{Frame, SizeHint};

const MAX_SERVERS: usize = 32;
/// How long a server is left out, in milliseconds; then one request tries it.
const DOWN: u64 = 5000;
/// Servers one request tries: each may take the connection timeout.
const TRIES: usize = 3;
/// Requests in a row without an answer, until a server is left out. One may be a
/// worker process that ended, or a page that never answers.
const UNANSWERED: u32 = 3;
/// A visitor who leaves after so many milliseconds got no answer either.
const PATIENCE: u64 = 30_000;
static START: LazyLock<Instant> = LazyLock::new(Instant::now);

struct Server {
    authority: Authority,
    open: AtomicUsize,
    /// Its last failure, in milliseconds since [`START`]; 0: it works.
    failed: AtomicU64,
    /// When one request may try it again.
    retry: AtomicU64,
    unanswered: AtomicU32,
}

pub(crate) struct Pool {
    servers: Vec<Server>,
    turn: AtomicUsize,
}

/// A request's place at a server, until this is dropped.
pub(crate) struct Place {
    pool: Arc<Pool>,
    server: usize,
    /// An answer says nothing about a failure since then.
    entered: u64,
    /// It was answered, its failure is counted, or it may take long by itself.
    pub(crate) settled: bool,
}

fn server(address: &str) -> Result<Server, String> {
    let uri: Uri = address.parse().map_err(|_| "invalid WAF_UPSTREAM")?;
    let (Some("http"), Some(authority), "" | "/", None) =
        (uri.scheme_str(), uri.authority(), uri.path(), uri.query())
    else {
        return Err("WAF_UPSTREAM must look like http://127.0.0.1:8000".into());
    };
    // It would show in the log and the metrics, and is not sent to the site.
    if authority.as_str().contains('@') {
        return Err("WAF_UPSTREAM takes no user name or password".into());
    }
    let port = match authority.as_str().rsplit_once(':') {
        Some((_, port)) if !port.ends_with(']') => port.parse().unwrap_or(0),
        _ => 80,
    };
    if port == 0 {
        return Err("WAF_UPSTREAM has no such port".into());
    }
    let host = authority.host().trim_matches(['[', ']']);
    let ip = host.replace("localhost", "127.0.0.1").parse();
    if ip.is_ok_and(|ip: IpAddr| ip.is_loopback() && crate::drops::taken((ip, port).into())) {
        return Err(format!("WAF_UPSTREAM: ConnGuard itself is on port {port}"));
    }
    Ok(Server {
        // With its port, so that the same server is not taken for another.
        authority: format!("{}:{port}", authority.host())
            .parse()
            .map_err(|_| "invalid WAF_UPSTREAM")?,
        open: AtomicUsize::new(0),
        failed: AtomicU64::new(0),
        retry: AtomicU64::new(0),
        unanswered: AtomicU32::new(0),
    })
}

impl Pool {
    /// `list`: addresses separated by commas.
    pub(crate) fn new(list: &str) -> Result<Arc<Self>, String> {
        let servers: Vec<_> = list
            .split(',')
            .map(|address| server(address.trim()))
            .collect::<Result<_, _>>()?;
        if servers.len() > MAX_SERVERS {
            return Err(format!("WAF_UPSTREAM: at most {MAX_SERVERS} servers"));
        }
        for (n, server) in servers.iter().enumerate() {
            if servers[..n].iter().any(|s| s.authority == server.authority) {
                return Err(format!("WAF_UPSTREAM names {} twice", server.authority));
            }
        }
        LazyLock::force(&START);
        Ok(Arc::new(Self {
            servers,
            turn: AtomicUsize::new(0),
        }))
    }

    /// Whether a request may go to another server after the next.
    pub(crate) fn has_more(&self, tried: &[usize]) -> bool {
        tried.len() + 1 < self.servers.len().min(TRIES)
    }

    /// None: the request was at every server that works.
    pub(crate) fn enter(self: &Arc<Self>, tried: &[usize]) -> Option<Place> {
        self.enter_at(tried, START.elapsed().as_millis() as u64)
    }

    fn enter_at(self: &Arc<Self>, tried: &[usize], now: u64) -> Option<Place> {
        let left = || (0..self.servers.len()).filter(|n| !tried.contains(n));
        // Its time is over: this request, and no other for now, tries it.
        // The one that has waited longest, so that each gets its turn.
        let due = || {
            let (at, n) = left()
                .filter(|&n| !self.servers[n].works())
                .map(|n| (self.servers[n].retry.load(Relaxed), n))
                .filter(|(at, _)| *at <= now)
                .min()?;
            let retry = &self.servers[n].retry;
            let ours = retry.compare_exchange(at, now + DOWN, Relaxed, Relaxed);
            ours.is_ok().then_some(n)
        };
        // Of those with the fewest open requests, each in turn.
        let least = |all: bool| {
            // Read once: the counts change meanwhile.
            let open: Vec<_> = left()
                .filter(|&n| all || self.servers[n].works())
                .map(|n| (self.servers[n].open.load(Relaxed), n))
                .collect();
            let least = open.iter().min()?.0;
            let equal: Vec<_> = open.iter().filter(|(open, _)| *open == least).collect();
            let turn = match equal.len() {
                1 => 0,
                n => self.turn.fetch_add(1, Relaxed) % n,
            };
            Some(equal[turn].1)
        };
        let server = match tried.is_empty() {
            // All are out: the site may be back already.
            true => due().or_else(|| least(false)).or_else(|| least(true)),
            // It has waited for one that was down already.
            false => least(false).or_else(due).or_else(|| least(true)),
        }?;
        self.servers[server].open.fetch_add(1, Relaxed);
        Some(Place {
            pool: self.clone(),
            server,
            entered: now,
            settled: false,
        })
    }

    /// Address, whether it takes connections, and its open requests.
    pub(crate) fn state(&self) -> impl Iterator<Item = (&str, bool, usize)> {
        self.servers.iter().map(|server| {
            let open = server.open.load(Relaxed);
            (server.authority.as_str(), server.works(), open)
        })
    }
}

impl Server {
    fn works(&self) -> bool {
        self.failed.load(Acquire) == 0
    }
}

impl Place {
    fn at(&self) -> &Server {
        &self.pool.servers[self.server]
    }

    pub(crate) fn authority(&self) -> &Authority {
        &self.at().authority
    }

    pub(crate) fn answered(&mut self) {
        self.settled = true;
        let server = self.at();
        server.unanswered.store(0, Relaxed);
        let failed = server.failed.load(Relaxed);
        if failed != 0
            && failed < self.entered
            && (server.failed.compare_exchange(failed, 0, Relaxed, Relaxed)).is_ok()
        {
            eprintln!("waf: the site at {} is back", self.authority());
        }
    }

    /// It took no connection (`refused`), or gave no answer. Returns which
    /// server that was.
    pub(crate) fn failed(&mut self, refused: bool) -> usize {
        self.failed_at(refused, START.elapsed().as_millis() as u64)
    }

    fn failed_at(&mut self, refused: bool, now: u64) -> usize {
        self.settled = true;
        let server = self.at();
        if refused || server.unanswered.fetch_add(1, Relaxed) + 1 >= UNANSWERED {
            server.retry.store(now + DOWN, Relaxed);
            server.failed.store(now.max(1), Release);
        }
        self.server
    }
}

impl Place {
    fn left_at(&mut self, now: u64) {
        if !self.settled && now > self.entered + PATIENCE {
            self.failed_at(false, now);
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.left_at(START.elapsed().as_millis() as u64);
        self.at().open.fetch_sub(1, Relaxed);
    }
}

/// A request's body that is still there when no connection took it.
#[derive(Clone)]
pub(crate) struct Lent(Arc<Mutex<Body>>);

impl Lent {
    pub(crate) fn new(body: Body) -> Self {
        Self(Arc::new(Mutex::new(body)))
    }

    fn body(&self) -> std::sync::MutexGuard<'_, Body> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl http_body::Body for Lent {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut *self.body()).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body().is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body().size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_spread_and_leave_out_a_server_that_is_down() {
        let pool = Pool::new("http://10.0.0.1:80, http://10.0.0.2:80,http://10.0.0.3:80").unwrap();
        let enter = |tried: &[usize], now| {
            let mut place = pool.enter_at(tried, now).unwrap();
            // Dropping it goes by the real clock.
            place.settled = true;
            place
        };
        let mut held: Vec<_> = (0..6).map(|_| enter(&[], 1)).collect();
        assert!(pool.state().all(|(_, up, open)| up && open == 2));
        // The one with the fewest open requests gets the next.
        let gone = held.pop().unwrap().server;
        assert_eq!(enter(&[], 1).server, gone);
        held.clear();
        assert!(pool.state().all(|(.., open)| open == 0));

        // This one is at work while the server stops to take connections.
        let mut long = loop {
            let place = enter(&[], 1);
            if place.server == 1 {
                break place;
            }
        };
        assert_eq!(long.failed_at(true, 1000), 1);
        let up = |n: usize| pool.servers[n].works();
        long.answered();
        assert!(!up(1), "its answer is older than the failure");
        drop(long);
        let seen: Vec<_> = (0..8).map(|_| enter(&[], 5999).server).collect();
        assert_eq!(seen.iter().filter(|n| **n == 0).count(), 4, "{seen:?}");
        assert!(!seen.contains(&1));

        // One request tries it when its time is over, the others do not wait.
        let mut probe = enter(&[], 6000);
        assert_eq!(probe.server, 1);
        assert!((0..9).all(|_| enter(&[], 10_999).server != 1));
        // It is slow to answer, and another one was sent meanwhile.
        assert_eq!(enter(&[], 11_000).server, 1);
        probe.answered();
        assert!(up(1));

        // One request without an answer is no outage, three in a row are.
        let mut place = enter(&[0, 2], 12_000);
        for (answer, works) in [(false, true), (true, true), (false, true), (false, true)] {
            match answer {
                true => place.answered(),
                false => drop(place.failed_at(false, 12_000)),
            }
            assert_eq!(up(1), works);
        }
        place.failed_at(false, 12_000);
        assert!(!up(1));
        enter(&[], 17_000).answered();
        assert!(up(1));
        // Nor are visitors who leave early; those who waited long are.
        for (left, works) in [
            (20_000, true),
            (50_000, true),
            (50_000, true),
            (50_000, false),
        ] {
            let mut place = enter(&[0, 2], 17_000);
            place.settled = false;
            place.left_at(left);
            place.settled = true;
            assert_eq!(up(1), works);
        }
        enter(&[0, 2], 60_000).answered();

        // A second try goes to one that works before one that may.
        for n in [0, 2] {
            enter(&[(n + 1) % 3, (n + 2) % 3], 20_000).failed_at(true, 20_000);
        }
        assert_eq!(enter(&[0], 30_000).server, 1);
        // When all are out, each is tried, but none twice for one request.
        enter(&[], 20_001).failed_at(true, 20_001);
        assert_eq!(enter(&[2, 0], 20_002).server, 1);
        assert!(pool.enter_at(&[0, 1, 2], 20_002).is_none());
        assert!(pool.has_more(&[1]) && !pool.has_more(&[0, 1]));
        // Each is tried in the end, one after the other.
        let mut tried: Vec<_> = (0..3).map(|_| enter(&[], 90_000).server).collect();
        tried.sort();
        assert_eq!(tried, [0, 1, 2]);
    }

    #[test]
    fn a_working_server_is_found_while_counts_change() {
        let pool = Pool::new("http://10.0.0.1:80,http://10.0.0.2:80").unwrap();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| (0..50_000).for_each(|_| drop(pool.enter_at(&[0], 1).unwrap())));
            }
        });
    }

    #[test]
    fn a_list_names_each_server_once_and_no_password() {
        for list in [
            "http://10.0.0.1:80,http://10.0.0.1",
            "http://me:secret@10.0.0.1:80",
            "http://10.0.0.1:80,",
            "",
        ] {
            assert!(Pool::new(list).is_err(), "{list}");
        }
    }
}
