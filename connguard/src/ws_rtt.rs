//! Active, server-timed WebSocket RTT measurement.
//!
//! A page-load token is validated by the HTTP handler before upgrade. The
//! server then sends unpredictable SHA-256 challenges sequentially and times
//! their valid responses. This prevents a plain echo socket from creating a
//! trusted result while keeping all clocks on the server.

use axum::extract::ws::{Message, WebSocket};
use bytes::Bytes;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{
        Arc, Mutex, PoisonError, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::time::MissedTickBehavior;

use crate::p0f_fp::{ClockClass, P0fFp, clock_class};

pub(crate) const MAX_WS_MSG: usize = 512;
const ROUNDS: u8 = 6;
const MIN_VALID_ROUNDS: u8 = 5;
pub(crate) const CONNECTIONS: usize = 3;
const RECORD_TTL_SECS: u64 = 600;
const ROUND_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_ENTRIES: usize = 20_000;
/// The runtime-lag probe beside every connection's reads ([`LagClock`]): its
/// period, and the worst lateness of a tick before a pong, a reply or the ready
/// frame read after it may hold server lag. That lag only delays them; it must
/// not pass for a relay leg, so the rules read a late batch's times less what
/// it may have added (`AppRttRecord::lag_us`).
const LAG_TICK: Duration = Duration::from_millis(5);
const LAG_MAX: Duration = Duration::from_millis(10);
/// The stalls server lag may have held one timed reply or pong up by
/// (`LagClock::lag_since`): its send waits out at most the stall running as it
/// leaves, and its answer, once in, the stall that holds the server's HTTP/2
/// connection task and the one that holds the `/ws` task after it. A stall in
/// between holds nothing: the answer was still on its way.
const READ_STALLS: usize = 3;
/// The setup's: the 101's send and the upgrade's hand-over to the `/ws` task
/// before the ready frame comes in.
const SETUP_STALLS: usize = 4;
/// How long the lag clock keeps its late ticks: longer than any timed read
/// (`ROUND_TIMEOUT`, and the upgrade before a setup's).
const STALL_HISTORY: Duration = Duration::from_secs(2 * ROUND_TIMEOUT.as_secs());
/// The JS round trip may exceed the ping's by this much before the rest
/// counts as time spent inside the browser (`AppRttRecord::net_rtt_us`);
/// a pong slower than its round's reply by more is counted late
/// (`AppRttRecord::late_pongs`).
const NET_SLACK_US: u64 = 10_000;
/// The longest a `/ws` record trails its connection's SYN: the TLS handshake
/// (axum-server allows 10 s), then the `ready` frame and each round's reply
/// and pong (`ROUND_TIMEOUT` each). A browser opens a connection of its own
/// for each WebSocket and asks for the upgrade as soon as TLS is up.
const SYN_LEAD_SECS: u64 = 10 + ROUND_TIMEOUT.as_secs() * (1 + 2 * ROUNDS as u64);

#[derive(Clone, Debug)]
pub(crate) struct AppRttRecord {
    pub(crate) app_rtt_us: u64,
    pub(crate) samples: u8,
    pub(crate) digest_ok: bool,
    pub(crate) setup_us: Option<u64>,
    /// Passive handshake RTT for the exact WebSocket TCP connection. This is a
    /// stronger comparison baseline than the later `/me` connection or an
    /// IP-only fallback, particularly for NAT/CGNAT clients.
    pub(crate) tcp_rtt_us: Option<u32>,
    /// Aggregate only: the two exact handshake RTTs (low, high) when exactly
    /// one of the three was not captured, so `tcp_rtt_us` has no median.
    pub(crate) tcp_rtt_pair_us: Option<(u32, u32)>,
    /// The exact SYN of this WebSocket TCP connection. In the aggregate, kept
    /// only when all three connections show the same stack and MSS: it then
    /// stands for the page load's own TCP stack, even when `/me` itself came
    /// over HTTP/3 and has no handshake to fingerprint.
    pub(crate) syn: Option<crate::p0f_fp::Record>,
    /// Aggregate only: when the sniffer recorded the oldest of the three
    /// SYNs, whose records `tcp_rtt_us`, `tcp_rtt_pair_us` and `syn` copy.
    /// The copies are used and kept only while the sniffer itself would
    /// still hold them (`P0fFp::is_fresh`, about 90 s;
    /// `AppRttStore::sweep`), although the record lives
    /// `RECORD_TTL_SECS`.
    pub(crate) tcp_at: Option<u64>,
    /// The exact TCP ClientHello of this WebSocket connection, kept as long
    /// as the sniffer copies. In the aggregate, kept only when all three show
    /// the same stack (`SiblingHello::same_stack`): it then stands in for an
    /// HTTP/3 `/me`'s.
    pub(crate) hello: Option<crate::bot_score::SiblingHello>,
    /// This connection's TLS reply timing (`P0fFp::lookup_relay_exact`),
    /// kept as long as the sniffer copies. In the aggregate, each view's
    /// minimum over the three, only when all three have both views.
    pub(crate) relay: Option<crate::p0f_fp::RelayTiming>,
    /// What this connection's WebSocket pings measured. In the aggregate,
    /// the weakest connection's state, or the median of three `Rtt`s.
    pub(crate) pongs: Pongs,
    /// The pongs slower than their round's reply + `NET_SLACK_US`, read
    /// while the runtime kept up; `None` when no pings were sent. In the
    /// aggregate, the most on one connection, and `None` unless all three
    /// were pinged.
    pub(crate) late_pongs: Option<u8>,
    /// The app RTT the rules compare: `app_rtt_us`, capped at the fastest
    /// pong + `NET_SLACK_US` when at least `MIN_VALID_ROUNDS` came back
    /// (`pong_cap`). The JS time above the browser network stack's own
    /// round trip is spent inside the browser. In the aggregate, the median
    /// of the three caps.
    pub(crate) net_rtt_us: u64,
    /// The server's runtime fell behind (`LAG_MAX`) while the ready frame was
    /// awaited, or fewer than `MIN_VALID_ROUNDS` replies were read while it
    /// kept up and no ping RTT caps them (`connection_late`): `net_rtt_us` may
    /// hold the server's lag, at most this much, µs. It is `net_rtt_us` less
    /// the same taken over each reply and pong less what the lag clock says the
    /// lag may have added to that read alone (`unlagged_net_rtt_us`), so a read
    /// the lag held discounts no other. The rules that read a high net app RTT
    /// read it less this; lag only adds, so a low one stands as measured.
    /// `None` while the runtime kept up. In the aggregate, set when it is on
    /// any connection (one may decide a median or a pairing): the median
    /// `net_rtt_us` less the median of each one's less its own.
    pub(crate) lag_us: Option<u64>,
    /// What server lag may have added to `setup_us`, µs, when the ready frame
    /// was read late (`SETUP_STALLS`), else 0: the rules read the setup RTT
    /// less this, and the app RTT less `lag_us` only. In the aggregate, the
    /// median `setup_us` less the median of each one's less its own.
    pub(crate) setup_lag_us: u64,
    /// Aggregate only: each connection's net app RTT against its own
    /// handshake (`paired`).
    pub(crate) paired: Option<PairedRtt>,
    /// Aggregate only: the TCP timestamp clock the three SYNs read
    /// (`p0f_fp::clock_class`).
    pub(crate) clock: WsClock,
    pub(crate) peer: SocketAddr,
    recorded_at: u64,
}

/// The WebSocket pings `drive_ws_rtt` sends after each reply, to
/// Chromium and Firefox only (`web_service::ws_ping_allowed`). A pong
/// cannot come back before the path to whatever answered it, and the
/// browser answers in its network code without running page script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pongs {
    /// No pings were sent: another client, whose rounds run without them.
    NotSent,
    /// Fewer than `MIN_VALID_ROUNDS` pings were answered within
    /// `ROUND_TIMEOUT`.
    Missing,
    /// Enough pongs came back, but too few were read while the runtime kept up
    /// (`LAG_MAX`): their times may be server lag. They still cap the app RTT
    /// (`pong_cap`): lag only delays a pong.
    Lagged,
    /// The fastest of at least `MIN_VALID_ROUNDS` usable pongs, µs: an upper
    /// bound on the network round trip to whatever answers pings.
    Rtt(u64),
}

/// Aggregate only: the clock of the page load's three `/ws` SYNs, each read
/// over a handshake of `p0f_fp::CLOCK_CLASS_MIN_RTT_US` or more. `Mixed` when
/// two readings differ in class, or when the three SYNs disagree in stack or
/// MSS (the load's connections took different paths): a middlebox that
/// terminates only some of them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum WsClock {
    /// A SYN missing, Karn-voided, under 50 ms or without timestamps.
    #[default]
    Unread,
    Mixed,
    /// All three of one class: their median rate, Hz.
    Agreed(u16),
}

/// Aggregate only: the page load's three net app RTTs, each against its own
/// connection's handshake. A queue that builds after a connection's
/// handshake inflates that connection's app and ping RTTs but not its
/// handshake. Pairing each with its own handshake, over the handshakes that
/// agree, removes that without letting one inflated handshake hide a relay
/// (handshakes 10/10/200 ms still pair 10/10).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct PairedRtt {
    /// The smallest net app RTT − own handshake RTT over the agreeing ones,
    /// each app RTT less its own connection's lag (`lag_us`).
    pub(crate) gap_us: i64,
    /// The smallest net app RTT / own handshake RTT over the same ones,
    /// likewise.
    pub(crate) ratio: f64,
    /// The smallest ping RTT − own handshake RTT over all three, when all
    /// three have a ping RTT and their handshakes agree (`ping_class`).
    pub(crate) excess_us: Option<i64>,
}

impl AppRttRecord {
    pub(crate) fn is_valid(&self) -> bool {
        self.digest_ok
            && self.samples >= MIN_VALID_ROUNDS
            && self.app_rtt_us > 0
            && now_secs().saturating_sub(self.recorded_at) <= RECORD_TTL_SECS
    }

    /// The aggregate's sniffer copies (`tcp_rtt_us`, `tcp_rtt_pair_us`,
    /// `syn`) may still be used: the sniffer would still hold their records.
    pub(crate) fn tcp_fresh(&self, fp: &P0fFp) -> bool {
        self.tcp_at.is_some_and(|at| fp.is_fresh(at))
    }

    /// The batch is young enough that no sniffer copy it held can have aged
    /// out yet (`tcp_fresh`, `AppRttStore::sweep`): a handshake RTT it lacks
    /// was never captured. Later it may have held handshakes that agreed,
    /// and the QUIC RTT must not judge in their place
    /// (`bot_score::quic_rtt_judged`).
    pub(crate) fn tcp_window(&self, fp: &P0fFp) -> bool {
        window_open(self.recorded_at, fp)
    }

    /// The aggregate's ping comparison as a class for `me_verdict`, no times.
    /// `late` is the aggregate's only: the median fastest pong more than
    /// `NET_SLACK_US` above the median JS round trip. The relay classes are
    /// logged with 0 points and set `geo_rtt::RelayLeg::ping`. Phase-locked
    /// browser stalls and carrier split-TCP proxies make the same shape, and so
    /// would server lag, which `LAG_MAX` gates.
    pub(crate) fn ping_class(&self, tcp_fresh: bool) -> &'static str {
        let stack = match self.pongs {
            Pongs::NotSent => return "-",
            Pongs::Missing => return "nopong",
            Pongs::Lagged => return "lag",
            Pongs::Rtt(stack) => stack,
        };
        if stack > self.app_rtt_us + NET_SLACK_US {
            return "late";
        }
        let (Some(excess), Some(tcp)) = (
            self.paired.filter(|_| tcp_fresh).and_then(|p| p.excess_us),
            self.tcp_rtt_us.map(u64::from),
        ) else {
            return "nobase";
        };
        if excess < 25_000.max(tcp / 4) as i64 {
            "near"
        } else if excess >= 100_000 && stack >= 3 * tcp {
            "relay_far"
        } else {
            "relay"
        }
    }
}

pub(crate) struct AppRttStore {
    records: DashMap<String, PageRtt>,
    lag: Arc<LagClock>,
}

/// One page load's `/ws` records: its batch and, once, a batch measured
/// again (`AppRttStore::insert`).
#[derive(Default)]
struct PageRtt {
    batch: Vec<AppRttRecord>,
    /// Filling, or complete: then it is the page's batch and `batch` is
    /// empty.
    again: Option<Vec<AppRttRecord>>,
}

impl PageRtt {
    /// The batch `/me` reads: a re-measurement only once complete.
    fn current(&self) -> &[AppRttRecord] {
        match &self.again {
            Some(again) if again.len() == CONNECTIONS => again,
            _ => &self.batch,
        }
    }
}

impl AppRttStore {
    pub(crate) fn new() -> Self {
        Self::with_lag_max(LAG_MAX)
    }

    /// `LAG_MAX` is lifted in tests that run beside the rest of the suite.
    pub(crate) fn with_lag_max(lag_max: Duration) -> Self {
        Self {
            records: DashMap::new(),
            lag: Arc::new(LagClock::new(lag_max)),
        }
    }

    pub(crate) fn lookup(&self, token: &str) -> Option<AppRttRecord> {
        aggregate(self.records.get(token)?.current())
    }

    /// Drops batches past `RECORD_TTL_SECS`, and before that the sniffer
    /// copies (SYN, handshake RTTs, ClientHello) once the sniffer itself
    /// would no longer hold them (about 90 s), traffic or
    /// not. `apply_app_rtt` stops using them then; this stops keeping them.
    pub(crate) fn sweep(&self, fp: &P0fFp) {
        let now = now_secs();
        self.records.retain(|_, page| {
            if !live(page.current(), now) {
                return false;
            }
            for batch in std::iter::once(&mut page.batch).chain(page.again.as_mut()) {
                // One stale capture makes the batch's SYN and RTTs unusable
                // (`tcp_fresh` reads the oldest). An RTT without its SYN was
                // captured before its record was made.
                let tcp_stale = batch
                    .iter()
                    .filter(|r| r.syn.is_some() || r.tcp_rtt_us.is_some())
                    .any(|r| !fp.is_fresh(r.syn.map_or(r.recorded_at, |s| s.ts)));
                for r in batch.iter_mut() {
                    if tcp_stale {
                        (r.syn, r.tcp_rtt_us, r.tcp_rtt_pair_us) = (None, None, None);
                    }
                    if r.hello
                        .as_ref()
                        .is_some_and(|h| !fp.is_fresh(h.captured_at))
                    {
                        r.hello = None;
                    }
                    if r.relay.is_some_and(|t| !fp.is_fresh(t.captured_at)) {
                        r.relay = None;
                    }
                }
            }
            true
        });
    }

    /// Moves every time a page's records hold `secs` into the past, as if
    /// it had waited that long since its batch.
    #[cfg(test)]
    pub(crate) fn age(&self, token: &str, secs: u64) {
        let Some(mut page) = self.records.get_mut(token) else {
            return;
        };
        let page = &mut *page;
        for r in page.batch.iter_mut().chain(page.again.iter_mut().flatten()) {
            r.recorded_at -= secs;
            if let Some(syn) = r.syn.as_mut() {
                syn.ts -= secs;
            }
            if let Some(hello) = r.hello.as_mut() {
                hello.captured_at -= secs;
            }
            if let Some(relay) = r.relay.as_mut() {
                relay.captured_at -= secs;
            }
        }
    }

    fn insert(&self, token: String, rec: AppRttRecord, fp: &P0fFp) -> Option<u8> {
        if !rec.is_valid() {
            return None;
        }
        if self.records.len() >= MAX_ENTRIES && !self.records.contains_key(&token) {
            let now = now_secs();
            self.records.retain(|_, page| live(page.current(), now));
            if self.records.len() >= MAX_ENTRIES {
                return None;
            }
        }
        let mut entry = self.records.entry(token).or_default();
        let page = &mut *entry;
        // A page that held its verdict while hidden measures again before
        // asking (the probe's WS_AGAIN_MS): the sniffer may have dropped the
        // batch's SYNs, handshake RTTs and hellos by then, and an HTTP/3 `/me`
        // has no handshake of its own. Once, and only after the batch's
        // window; the new batch replaces it when complete.
        if page.again.is_none()
            && let Some(at) = page.batch.iter().map(|r| r.recorded_at).min()
            && !window_open(at, fp)
        {
            page.again = Some(Vec::new());
        }
        // Past that window a connection may still be the first batch's last (a
        // handshake stalled on retransmits, a machine asleep while it queued):
        // it completes that batch as usual, and counts towards the new one too,
        // which takes over only once complete itself.
        let first = page
            .again
            .as_ref()
            .is_none_or(|again| again.len() < CONNECTIONS)
            .then(|| join(&mut page.batch, &rec))
            .flatten();
        let Some(again) = page.again.as_mut() else {
            return first;
        };
        let measured_again = join(again, &rec);
        if measured_again == Some(CONNECTIONS as u8) {
            page.batch = Vec::new();
        }
        first.max(measured_again)
    }
}

/// Adds `rec` to a batch that is still filling; its count then. Freeze the
/// first complete batch: reconnecting must not cherry-pick RTTs. Extended
/// CONNECT streams sharing a TCP peer count only once.
fn join(batch: &mut Vec<AppRttRecord>, rec: &AppRttRecord) -> Option<u8> {
    if batch.len() >= CONNECTIONS
        || batch
            .iter()
            .any(|r| r.peer == rec.peer || r.peer.ip() != rec.peer.ip())
    {
        return None;
    }
    batch.push(rec.clone());
    Some(batch.len() as u8)
}

/// No sniffer copy of a batch recorded from `recorded_at` on can have aged
/// out yet: its SYNs come at most `SYN_LEAD_SECS` earlier.
fn window_open(recorded_at: u64, fp: &P0fFp) -> bool {
    fp.is_fresh(recorded_at.saturating_sub(SYN_LEAD_SECS))
}

/// No record of the batch is past `RECORD_TTL_SECS` (`aggregate` needs all three).
fn live(batch: &[AppRttRecord], now: u64) -> bool {
    batch
        .iter()
        .all(|r| now.saturating_sub(r.recorded_at) <= RECORD_TTL_SECS)
}

fn aggregate(batch: &[AppRttRecord]) -> Option<AppRttRecord> {
    if batch.len() != CONNECTIONS || !batch.iter().all(AppRttRecord::is_valid) {
        return None;
    }
    let mut rec = batch[0].clone();
    rec.app_rtt_us = median3(batch.iter().map(|r| Some(r.app_rtt_us)))?;
    rec.setup_us = median3(batch.iter().map(|r| r.setup_us));
    // Missing captures must not turn a single handshake into a trusted median.
    rec.tcp_rtt_us = median3(batch.iter().map(|r| r.tcp_rtt_us.filter(|v| *v > 0)));
    // With one capture missed, keep the other two: the scorers judge their range.
    let captured: Vec<u32> = batch
        .iter()
        .filter_map(|r| r.tcp_rtt_us.filter(|v| *v > 0))
        .collect();
    rec.tcp_rtt_pair_us = match (rec.tcp_rtt_us, captured.as_slice()) {
        (None, &[a, b]) => Some((a.min(b), a.max(b))),
        _ => None,
    };
    rec.syn = batch
        .iter()
        .map(|r| r.syn)
        .collect::<Option<Vec<_>>>()
        .filter(|syns| {
            syns.windows(2).all(|w| {
                w[0].label == w[1].label
                    && w[0].mss == w[1].mss
                    && w[0].sig.fragmented == w[1].sig.fragmented
            })
        })
        .map(|syns| {
            // The IP-layer bits flip between connections (ECN fallback on a
            // retransmitted SYN): shown only when all three agree, and
            // never a reason to drop the SYN.
            let mut syn = syns[0];
            if !syns.iter().all(|s| s.sig.ip == syn.sig.ip) {
                syn.sig.ip = None;
            }
            // Extra IP headers stand for the page load only when all three
            // SYNs carried them.
            syn.sig.ip_ext = syns
                .iter()
                .fold(syn.sig.ip_ext, |ext, s| ext.and(s.sig.ip_ext));
            syn
        });
    rec.clock = clock(batch, rec.syn.is_some());
    rec.tcp_at = batch.iter().filter_map(|r| r.syn.map(|s| s.ts)).min();
    rec.hello = batch
        .iter()
        .map(|r| r.hello.clone())
        .collect::<Option<Vec<_>>>()
        .filter(|hellos| hellos.windows(2).all(|w| w[0].same_stack(&w[1])))
        .and_then(|hellos| {
            Some(crate::bot_score::SiblingHello {
                captured_at: hellos.iter().map(|h| h.captured_at).min()?,
                ..hellos[0].clone()
            })
        });
    rec.relay = page_relay(batch);
    rec.samples = batch.iter().map(|r| r.samples).sum();
    rec.recorded_at = batch.iter().map(|r| r.recorded_at).min()?;
    rec.pongs = [Pongs::NotSent, Pongs::Missing, Pongs::Lagged]
        .into_iter()
        .find(|weak| batch.iter().any(|r| r.pongs == *weak))
        .or_else(|| {
            median3(batch.iter().map(|r| match r.pongs {
                Pongs::Rtt(stack) => Some(stack),
                _ => None,
            }))
            .map(Pongs::Rtt)
        })
        .unwrap_or(Pongs::Missing);
    rec.late_pongs = batch
        .iter()
        .map(|r| r.late_pongs)
        .collect::<Option<Vec<_>>>()
        .and_then(|late| late.into_iter().max());
    rec.net_rtt_us = median3(batch.iter().map(|r| Some(r.net_rtt_us)))?;
    // Each connection's times less its own lag: a median of those is never
    // above the median without the lag.
    rec.lag_us = batch.iter().any(|r| r.lag_us.is_some()).then(|| {
        let net = |r: &AppRttRecord| Some(r.net_rtt_us.saturating_sub(r.lag_us.unwrap_or(0)));
        rec.net_rtt_us
            .saturating_sub(median3(batch.iter().map(net)).unwrap_or(rec.net_rtt_us))
    });
    let setup = |r: &AppRttRecord| r.setup_us.map(|us| us.saturating_sub(r.setup_lag_us));
    rec.setup_lag_us = rec
        .setup_us
        .zip(median3(batch.iter().map(setup)))
        .map_or(0, |(setup, unlagged)| setup.saturating_sub(unlagged));
    rec.paired = paired(batch);
    Some(rec)
}

/// The page load's TLS reply timing: each view's minimum over the three
/// `/ws`, only when every one has both. The probe opens them together
/// (`Promise.all`; Chrome through SOCKS opens two at once), so this is one
/// look at the page's network state, not three samples: one stall or queue
/// episode spans them all, and a relay class needs both views on each.
fn page_relay(batch: &[AppRttRecord]) -> Option<crate::p0f_fp::RelayTiming> {
    let all: Vec<_> = batch
        .iter()
        .map(|r| {
            r.relay
                .filter(|t| t.hello_gap_us.is_some() && t.hidden_us.is_some())
        })
        .collect::<Option<_>>()?;
    Some(crate::p0f_fp::RelayTiming {
        captured_at: all.iter().map(|t| t.captured_at).min()?,
        hello_gap_us: all.iter().filter_map(|t| t.hello_gap_us).min(),
        hidden_us: all.iter().filter_map(|t| t.hidden_us).min(),
        stamped: all.iter().all(|t| t.stamped),
    })
}

/// [`WsClock`] of a batch whose aggregate kept a SYN (`agreed_syn`) or not.
/// The aggregate's `syn` stays the first one's, clock rate included: the
/// implausible-clock rule reads that (`ServerSignals::apply_sibling_syn`).
fn clock(batch: &[AppRttRecord], agreed_syn: bool) -> WsClock {
    let readings: Vec<(ClockClass, u16)> = batch
        .iter()
        .filter_map(|r| r.syn)
        .filter_map(|s| clock_class(s.ts_freq_hz, s.rtt_us).map(|c| (c, s.ts_freq_hz)))
        .collect();
    let all_syns = batch.iter().all(|r| r.syn.is_some());
    if readings.windows(2).any(|w| w[0].0 != w[1].0) || (all_syns && !agreed_syn) {
        WsClock::Mixed
    } else if readings.len() == CONNECTIONS {
        median3(readings.iter().map(|&(_, hz)| Some(hz))).map_or(WsClock::Unread, WsClock::Agreed)
    } else {
        WsClock::Unread
    }
}

/// Each connection's net app RTT, less its lag (`lag_us`), against its own
/// handshake, over the handshakes within max(15 ms, m/5) of their median m (all
/// three when fewer than two are). Only with three exact handshakes: with a
/// pair, or a Karn-voided, missed or swept one, nothing is paired.
fn paired(batch: &[AppRttRecord]) -> Option<PairedRtt> {
    let tcp = batch
        .iter()
        .map(|r| r.tcp_rtt_us.filter(|v| *v > 0).map(u64::from))
        .collect::<Option<Vec<_>>>()?;
    let m = median3(tcp.iter().copied().map(Some))?;
    let agrees = |base: u64, t: u64| t.abs_diff(base) <= 15_000.max(base / 5);
    let mut set: Vec<usize> = (0..tcp.len()).filter(|&i| agrees(m, tcp[i])).collect();
    if set.len() < 2 {
        set = (0..tcp.len()).collect();
    }
    let net = |r: &AppRttRecord| r.net_rtt_us.saturating_sub(r.lag_us.unwrap_or(0));
    let gap_us = set
        .iter()
        .map(|&i| net(&batch[i]) as i64 - tcp[i] as i64)
        .min()?;
    let ratio = set
        .iter()
        .map(|&i| net(&batch[i]) as f64 / tcp[i] as f64)
        .fold(f64::INFINITY, f64::min);
    let (low, high) = (*tcp.iter().min()?, *tcp.iter().max()?);
    let excess_us = batch
        .iter()
        .zip(&tcp)
        .map(|(r, &t)| match r.pongs {
            Pongs::Rtt(stack) => Some(stack as i64 - t as i64),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()
        .filter(|_| agrees(low, high))
        .and_then(|excess| excess.into_iter().min());
    Some(PairedRtt {
        gap_us,
        ratio,
        excess_us,
    })
}

fn median3<T: Ord + Copy>(values: impl Iterator<Item = Option<T>>) -> Option<T> {
    let mut values = values.collect::<Option<Vec<_>>>()?;
    if values.len() != CONNECTIONS {
        return None;
    }
    values.sort_unstable();
    Some(values[1])
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ServerFrame {
    Challenge { seq: u8, nonce: String },
    Complete { samples: u8, connections: u8 },
}

#[derive(Deserialize)]
struct ClientFrame {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    seq: u8,
    #[serde(default)]
    digest: String,
}

/// The runtime's lag as one task sees it, for every connection's reads at once:
/// a tick each `LAG_TICK` notes when it ran and whether it ran more than `max`
/// late. A pong, reply or ready frame may hold server lag when more than `max`
/// of such a tick's lateness fell after what it answers was sent, or when the
/// tick due as it is read is that overdue: what a ticker beside each wait would
/// see, without waking every waiting connection 200 times a second. How much it
/// may hold is the longest stalls those ticks ended (`lag_since`).
struct LagClock {
    max: Duration,
    epoch: Instant,
    /// The ticking task is alive on some runtime.
    running: AtomicBool,
    /// When the latest tick ran, µs since `epoch` plus one (0: never).
    ticked: AtomicU64,
    /// When the latest tick more than `max` late ran, less `max`, likewise.
    late: AtomicU64,
    /// The ticks more than `max` late within `STALL_HISTORY`, oldest first:
    /// when each ran, as `ticked`, and the time since the tick before it ran,
    /// which the stall it ended fits in, µs.
    stalls: Mutex<VecDeque<(u64, u64)>>,
}

/// Held by the ticking task: its runtime may shut down (a test's) while the
/// store lives on, and the next connection starts the clock again.
struct Ticking(Weak<LagClock>);

impl Drop for Ticking {
    fn drop(&mut self) {
        if let Some(clock) = self.0.upgrade() {
            clock.running.store(false, Ordering::Release);
        }
    }
}

impl LagClock {
    fn new(max: Duration) -> Self {
        LagClock {
            max,
            epoch: Instant::now(),
            running: AtomicBool::new(false),
            ticked: AtomicU64::new(0),
            late: AtomicU64::new(0),
            stalls: Mutex::new(VecDeque::new()),
        }
    }

    fn us(&self, at: Instant) -> u64 {
        u64::try_from(at.saturating_duration_since(self.epoch).as_micros()).unwrap_or(u64::MAX - 1)
            + 1
    }

    /// Starts the ticks on the current runtime unless they run; they end
    /// with the store.
    fn start(self: &Arc<Self>) {
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        self.ticked
            .store(self.us(Instant::now()), Ordering::Release);
        let ticking = Ticking(Arc::downgrade(self));
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(LAG_TICK);
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                let due = tick.tick().await;
                let Some(clock) = ticking.0.upgrade() else {
                    return;
                };
                let now = clock.us(Instant::now());
                let before = clock.ticked.load(Ordering::Acquire);
                // Stamped `max` before it ran, not when: a read is late when
                // more than `max` of the lag fell after its send. After a
                // stall the `/ws` task may read the late reply and send the
                // next challenge before this tick runs; that reply is prompt.
                if due.elapsed() > clock.max {
                    // The stall began after the tick before ran. Noted before
                    // `ticked` moves: a read that sees it moved sees the
                    // stall, one that does not reads the tick overdue.
                    let mut stalls = clock.stalls.lock().unwrap_or_else(PoisonError::into_inner);
                    let kept = now.saturating_sub(STALL_HISTORY.as_micros() as u64);
                    while stalls.front().is_some_and(|&(ran, _)| ran < kept) {
                        stalls.pop_front();
                    }
                    stalls.push_back((now, now.saturating_sub(before)));
                    drop(stalls);
                    let lag = clock.max.as_micros() as u64;
                    clock.late.store(now.saturating_sub(lag), Ordering::Release);
                }
                clock.ticked.store(now, Ordering::Release);
            }
        });
    }

    /// More than `max` of a late tick's lateness fell after `sent`, or the
    /// tick due now is more than `max` late.
    fn lagged_since(&self, sent: Instant) -> bool {
        let now = self.us(Instant::now());
        let overdue = now
            .saturating_sub(self.ticked.load(Ordering::Acquire))
            .saturating_sub(LAG_TICK.as_micros() as u64);
        self.late.load(Ordering::Acquire) >= self.us(sent) || overdue > self.max.as_micros() as u64
    }

    /// What server lag may have added to a read timed from `sent`, µs, when it
    /// is late (`lagged_since`): the `steps` longest stalls since, each the
    /// spacing of the late tick that ended it (one may have begun before
    /// `sent`) or, while the tick due now is overdue, the time since the latest
    /// one ran. Each step of the read (`READ_STALLS`, `SETUP_STALLS`) waits out
    /// one stall at most, and a stall while the answer was on its way holds
    /// nothing: a busy runtime whose every tick runs late adds a few stalls to
    /// a read, not the whole wait. At least `max`, which a late read was held
    /// up by, and no more than the read took. `None` while the runtime kept up.
    fn lag_since(&self, sent: Instant, steps: usize) -> Option<u64> {
        if !self.lagged_since(sent) {
            return None;
        }
        let max = self.max.as_micros() as u64;
        let now = self.us(Instant::now());
        let from = self.us(sent);
        let took = now.saturating_sub(from);
        if took > STALL_HISTORY.as_micros() as u64 {
            return Some(took);
        }
        // Before the stalls: a tick that moved it noted its stall first.
        let since_tick = now.saturating_sub(self.ticked.load(Ordering::Acquire));
        let mut stalls: Vec<u64> = self
            .stalls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .rev()
            .take_while(|&&(ran, _)| ran > from)
            .map(|&(_, stall)| stall)
            .collect();
        if since_tick.saturating_sub(LAG_TICK.as_micros() as u64) > max {
            stalls.push(since_tick);
        }
        stalls.sort_unstable_by(|a, b| b.cmp(a));
        let held: u64 = stalls.iter().take(steps).sum();
        Some(held.max(max).min(took))
    }
}

/// `ping`: after each reply, send a WebSocket ping and wait for its pong before
/// the next challenge (`Pongs`). Every connection's reads are checked against
/// the lag clock (`AppRttRecord::lag_us`, `setup_lag_us`).
pub(crate) async fn drive_ws_rtt(
    mut socket: WebSocket,
    store: Arc<AppRttStore>,
    fp: Arc<P0fFp>,
    token: String,
    peer: SocketAddr,
    accepted_at: Instant,
    ping: bool,
) {
    let peer = SocketAddr::new(crate::web_service::canonical_ip(peer.ip()), peer.port());
    store.lag.start();
    let Some(first) = recv_text(&mut socket).await else {
        return;
    };
    let Ok(ready) = serde_json::from_str::<ClientFrame>(&first) else {
        return;
    };
    if ready.kind != "ready" {
        return;
    }
    let setup_us = u64::try_from(accepted_at.elapsed().as_micros()).ok();
    let setup_lag = store.lag.lag_since(accepted_at, SETUP_STALLS);
    let tcp_rtt_us = fp.lookup_exact_rtt_us(peer.ip(), peer.port());

    // Each reply's and pong's round trip, and what server lag may have added to
    // it when it was read late.
    let mut samples: Vec<(u64, Option<u64>)> = Vec::with_capacity(ROUNDS as usize);
    let mut pongs = Vec::with_capacity(ROUNDS as usize);
    let mut late = 0u8;
    let mut pinging = ping;
    for seq in 0..ROUNDS {
        let Some(nonce) = random_nonce() else {
            return;
        };
        let expected = digest_hex(&nonce);
        let frame = ServerFrame::Challenge {
            seq,
            nonce: nonce.clone(),
        };
        let Ok(payload) = serde_json::to_string(&frame) else {
            return;
        };
        let started = Instant::now();
        if socket.send(Message::Text(payload.into())).await.is_err() {
            return;
        }
        let Some(text) = recv_text(&mut socket).await else {
            return;
        };
        let Ok(reply) = serde_json::from_str::<ClientFrame>(&text) else {
            return;
        };
        if reply.kind != "response"
            || reply.seq != seq
            || reply.digest.len() != expected.len()
            || !bool::from(reply.digest.as_bytes().ct_eq(expected.as_bytes()))
        {
            return;
        }
        let Ok(js_us) = u64::try_from(started.elapsed().as_micros()) else {
            continue;
        };
        samples.push((js_us.max(1), store.lag.lag_since(started, READ_STALLS)));
        // The ping goes alone after the reply, and the next challenge only once
        // its pong is in. Chrome and Firefox set TCP_NODELAY, but a split-TCP
        // proxy in front of them may keep Nagle on: a pong it still had
        // unacknowledged would hold the next reply until the server's delayed
        // ACK (~45 ms more JS RTT, a gap tier the client never had without
        // pings). On an idle connection nothing waits on Nagle, and the
        // server's is off anyway (TCP_NODELAY, `hello_tap`). A round whose ping
        // bytes could not be drawn still counts for JS.
        let Some(bytes) = pinging.then(random_ping).flatten() else {
            continue;
        };
        let sent = Instant::now();
        if socket
            .send(Message::Ping(Bytes::copy_from_slice(&bytes)))
            .await
            .is_err()
        {
            return;
        }
        match recv_pong(&mut socket, &bytes, sent).await {
            None => return,
            // A pong slower than its round's reply is the path's jitter between
            // two exchanges (multiplexed proxy tunnels, radio links). It still
            // bounds the round trip to whatever answered, and the rules take
            // the fastest. A lagged one is not counted late: its time may be
            // the server's.
            Some(Some(us)) => {
                let lag = store.lag.lag_since(sent, READ_STALLS);
                late += u8::from(lag.is_none() && us > js_us + NET_SLACK_US);
                pongs.push((us, lag));
            }
            // No more pings: a pong that may still come must not ride with a
            // reply.
            Some(None) => pinging = false,
        }
    }

    let js: Vec<u64> = samples.iter().map(|&(us, _)| us).collect();
    if let Some(app_rtt_us) = robust_low_rtt(&js) {
        let samples_len = samples.len() as u8;
        let net_rtt_us = net_rtt_us(app_rtt_us, pong_cap(&pongs));
        let unlagged = unlagged_net_rtt_us(&samples, &pongs).unwrap_or(net_rtt_us);
        // Replies read while the runtime kept up.
        let prompt = samples.iter().filter(|(_, lag)| lag.is_none()).count() as u8;
        let pongs = pong_stack(ping, &pongs);
        let lag_us = connection_late(setup_lag.is_some(), prompt, pongs)
            .then(|| net_rtt_us.saturating_sub(unlagged));
        // Packet capture can lag the HTTP handler; give it the duration of the
        // challenge exchange to correlate the handshake, still without fallback.
        let tcp_rtt_us = tcp_rtt_us.or_else(|| fp.lookup_exact_rtt_us(peer.ip(), peer.port()));
        let syn = fp
            .has_exact(peer.ip(), peer.port())
            .then(|| fp.lookup_exact(peer.ip(), peer.port()))
            .flatten();
        // Recorded by the TLS listener before the upgrade (`hello_tap`).
        let hello = fp
            .lookup_ja4_exact(peer.ip(), peer.port())
            .filter(|r| r.ja4.starts_with('t'))
            .map(|r| crate::bot_score::SiblingHello::from_rec(&r));
        // The TLS reply came seconds before the rounds ended.
        let relay = fp.lookup_relay_exact(peer.ip(), peer.port());
        let Some(connections) = store.insert(
            token,
            AppRttRecord {
                app_rtt_us,
                samples: samples_len,
                digest_ok: true,
                setup_us,
                tcp_rtt_us,
                tcp_rtt_pair_us: None,
                syn,
                tcp_at: None,
                hello,
                relay,
                pongs,
                late_pongs: ping.then_some(late),
                net_rtt_us,
                lag_us,
                setup_lag_us: setup_lag.unwrap_or(0),
                paired: None,
                clock: WsClock::Unread,
                peer,
                recorded_at: now_secs(),
            },
            &fp,
        ) else {
            return;
        };
        if let Ok(done) = serde_json::to_string(&ServerFrame::Complete {
            samples: samples_len,
            connections,
        }) {
            let _ = socket.send(Message::Text(done.into())).await;
        }
    }
}

async fn recv_text(socket: &mut WebSocket) -> Option<String> {
    let deadline = tokio::time::Instant::now() + ROUND_TIMEOUT;
    loop {
        let message = tokio::time::timeout_at(deadline, socket.recv())
            .await
            .ok()?
            .and_then(Result::ok)?;
        match message {
            Message::Text(text) if text.len() <= MAX_WS_MSG => return Some(text.to_string()),
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Text(_) | Message::Binary(_) | Message::Close(_) => return None,
        }
    }
}

/// Waits for the pong to `ping`, sent at `sent`: its round trip (µs, at
/// least 1), or `Some(None)` when none came within `ROUND_TIMEOUT`. A data
/// or close frame is out of turn here and ends the connection (`None`), as
/// an error does.
async fn recv_pong(socket: &mut WebSocket, ping: &[u8; 8], sent: Instant) -> Option<Option<u64>> {
    let deadline = tokio::time::Instant::now() + ROUND_TIMEOUT;
    loop {
        tokio::select! {
            message = socket.recv() => match message?.ok()? {
                Message::Pong(payload) if payload.as_ref() == ping => {
                    let us = u64::try_from(sent.elapsed().as_micros()).ok();
                    return Some(us.map(|us| us.max(1)));
                }
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Text(_) | Message::Binary(_) | Message::Close(_) => return None,
            },
            _ = tokio::time::sleep_until(deadline) => return Some(None),
        }
    }
}

/// A connection's [`Pongs`] from its pongs: (round trip µs, what server lag may
/// have added to it when the runtime lagged before it was read,
/// [`LagClock::lag_since`]).
fn pong_stack(ping: bool, pongs: &[(u64, Option<u64>)]) -> Pongs {
    if !ping {
        return Pongs::NotSent;
    }
    let kept: Vec<u64> = pongs
        .iter()
        .filter(|(_, lag)| lag.is_none())
        .map(|(us, _)| *us)
        .collect();
    match kept.iter().min() {
        Some(&stack) if kept.len() >= MIN_VALID_ROUNDS as usize => Pongs::Rtt(stack),
        _ if pongs.len() >= MIN_VALID_ROUNDS as usize => Pongs::Lagged,
        _ => Pongs::Missing,
    }
}

/// The fastest of a connection's pongs, lagged or not, once `MIN_VALID_ROUNDS`
/// came back (when its pongs are `Rtt` or `Lagged`). Server lag only delays a
/// pong, so a lagged one still bounds the path from above: it may cap the app
/// RTT, which only lowers it, but not stand for the stack RTT, which the relay
/// class reads as a floor.
fn pong_cap(pongs: &[(u64, Option<u64>)]) -> Option<u64> {
    if pongs.len() < MIN_VALID_ROUNDS as usize {
        return None;
    }
    pongs.iter().map(|(us, _)| *us).min()
}

/// Whether one connection's `AppRttRecord::lag_us` is set: its ready frame was
/// read after a late tick, or fewer than `MIN_VALID_ROUNDS` of its replies were
/// read in time (`prompt`) and its pongs give no ping RTT. The second-fastest
/// of all six replies (the app RTT) is at most that of five prompt ones, and
/// with `Pongs::Rtt` the net app RTT the rules read is at most a pong read in
/// time + `NET_SLACK_US` (`pong_cap`): server lag can raise neither. Nothing
/// caps the setup RTT (`AppRttRecord::setup_lag_us`).
fn connection_late(setup_late: bool, prompt: u8, pongs: Pongs) -> bool {
    setup_late || (prompt < MIN_VALID_ROUNDS && !matches!(pongs, Pongs::Rtt(_)))
}

/// One connection's net app RTT (`net_rtt_us`) over its replies and pongs
/// (`drive_ws_rtt`), each less what server lag may have added to that read
/// (`LagClock::lag_since`). That is at least what the read held, and the
/// second-fastest reply and the fastest pong only fall with their reads, so it
/// is never above the net app RTT without the lag. A read discounts only
/// itself: a reply the client held long cannot lower the prompt ones.
fn unlagged_net_rtt_us(
    replies: &[(u64, Option<u64>)],
    pongs: &[(u64, Option<u64>)],
) -> Option<u64> {
    let less = |&(us, lag): &(u64, Option<u64>)| us.saturating_sub(lag.unwrap_or(0));
    let replies: Vec<u64> = replies.iter().map(less).collect();
    let pongs: Vec<(u64, Option<u64>)> = pongs.iter().map(|p| (less(p), p.1)).collect();
    Some(net_rtt_us(robust_low_rtt(&replies)?, pong_cap(&pongs)))
}

/// `AppRttRecord::net_rtt_us` of one connection.
fn net_rtt_us(app_rtt_us: u64, cap: Option<u64>) -> u64 {
    cap.map_or(app_rtt_us, |pong| app_rtt_us.min(pong + NET_SLACK_US))
}

fn random_ping() -> Option<[u8; 8]> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes)
}

fn random_nonce() -> Option<String> {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).ok()?;
    Some(hex::encode(bytes))
}

fn digest_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// Median of the three fastest samples. A minimum estimates path latency but a
/// single scheduler/measurement outlier should not control a high-impact rule.
fn robust_low_rtt(samples: &[u64]) -> Option<u64> {
    if samples.len() < MIN_VALID_ROUNDS as usize {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    Some(sorted[1])
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(at: u64) -> AppRttRecord {
        AppRttRecord {
            app_rtt_us: 42_000,
            samples: 6,
            digest_ok: true,
            setup_us: Some(51_000),
            tcp_rtt_us: Some(20_000),
            tcp_rtt_pair_us: None,
            syn: None,
            tcp_at: None,
            hello: None,
            relay: None,
            pongs: Pongs::NotSent,
            late_pongs: None,
            net_rtt_us: 42_000,
            lag_us: None,
            setup_lag_us: 0,
            paired: None,
            clock: WsClock::Unread,
            peer: "192.0.2.1:12345".parse().unwrap(),
            recorded_at: at,
        }
    }

    #[test]
    fn sha256_challenge_vector() {
        assert_eq!(
            digest_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn robust_sample_ignores_fast_and_slow_single_outliers() {
        assert_eq!(
            robust_low_rtt(&[1, 100_000, 102_000, 104_000, 900_000, 110_000]),
            Some(100_000)
        );
    }

    #[test]
    fn robust_sample_requires_five_rounds() {
        assert_eq!(robust_low_rtt(&[1, 2, 3, 4]), None);
    }

    #[test]
    fn store_is_token_isolated_and_expires() {
        let (store, fp) = (AppRttStore::new(), P0fFp::detached(90));
        for port in 1..=3 {
            let mut r = record(now_secs());
            r.peer.set_port(port);
            store.insert("a".into(), r, &fp);
        }
        assert!(store.lookup("a").unwrap().is_valid());
        assert!(store.lookup("b").is_none());
        store.insert(
            "old".into(),
            record(now_secs().saturating_sub(RECORD_TTL_SECS + 1)),
            &fp,
        );
        assert!(store.lookup("old").is_none());
    }

    #[test]
    fn independent_connections_reject_single_tcp_spike_in_reported_sequence() {
        for window in [140, 142, 215, 147, 157].windows(3) {
            let (store, fp) = (AppRttStore::new(), P0fFp::detached(90));
            for (i, tcp_ms) in window.iter().enumerate() {
                let mut r = record(now_secs());
                r.peer.set_port(12000 + i as u16);
                r.tcp_rtt_us = Some(tcp_ms * 1000);
                store.insert("page".into(), r, &fp);
                if i < 2 {
                    assert!(store.lookup("page").is_none());
                }
            }
            let rec = store.lookup("page").unwrap();
            assert_eq!(rec.samples, 18);
            assert!(rec.tcp_rtt_us.unwrap() <= 157_000);
            assert_eq!(
                crate::geo_rtt::rtt_penalty("CZ", rec.tcp_rtt_us.unwrap() as f64 / 1000.0).0,
                0
            );
        }
    }

    #[test]
    fn repeated_flow_and_fourth_connection_cannot_replace_batch() {
        let (store, fp) = (AppRttStore::new(), P0fFp::detached(90));
        let r = record(now_secs());
        assert_eq!(store.insert("page".into(), r.clone(), &fp), Some(1));
        assert_eq!(store.insert("page".into(), r.clone(), &fp), None);
        assert!(store.lookup("page").is_none());
        for port in [12346, 12347] {
            let mut r = r.clone();
            r.peer.set_port(port);
            store.insert("page".into(), r, &fp);
        }
        let mut extra = r;
        extra.peer.set_port(12348);
        extra.tcp_rtt_us = Some(900_000);
        assert_eq!(store.insert("page".into(), extra, &fp), None);
        assert_eq!(store.lookup("page").unwrap().tcp_rtt_us, Some(20_000));
    }

    /// A page that held its verdict while hidden measures again (the probe's
    /// `WS_AGAIN_MS`): past its batch's window one new batch may start, which
    /// replaces the old one only when complete and is then frozen as well.
    #[test]
    fn a_batch_past_its_window_is_measured_again_once() {
        let conn = |port: u16, tcp_ms: u32| {
            let mut r = record(now_secs());
            r.peer.set_port(port);
            r.tcp_rtt_us = Some(tcp_ms * 1000);
            r
        };
        let (store, fp) = (AppRttStore::new(), P0fFp::detached(90));
        for port in 1..=3 {
            assert_eq!(
                store.insert("page".into(), conn(port, 20), &fp),
                Some(port as u8)
            );
        }
        // The window: 41 s under the sniffer's 90 s (`SYN_LEAD_SECS`).
        store.age("page", 40);
        assert_eq!(store.insert("page".into(), conn(4, 170), &fp), None);
        store.age("page", 2);
        assert_eq!(store.insert("page".into(), conn(4, 170), &fp), Some(1));
        assert_eq!(store.insert("page".into(), conn(4, 170), &fp), None);
        assert_eq!(store.insert("page".into(), conn(5, 170), &fp), Some(2));
        assert_eq!(store.lookup("page").unwrap().tcp_rtt_us, Some(20_000));
        assert_eq!(store.insert("page".into(), conn(6, 170), &fp), Some(3));
        let again = store.lookup("page").unwrap();
        assert_eq!((again.tcp_rtt_us, again.samples), (Some(170_000), 18));
        store.age("page", 60);
        assert_eq!(store.insert("page".into(), conn(7, 300), &fp), None);
        store.sweep(&fp);
        assert_eq!(store.lookup("page").unwrap().samples, 18);

        // The first batch's last connection may come past the window (a
        // handshake stalled on retransmits, a machine asleep while it
        // queued): it still completes that batch, which the page asks for
        // before it would measure again.
        for late in [42, 59] {
            let (store, fp) = (AppRttStore::new(), P0fFp::detached(90));
            for port in 1..=2 {
                store.insert("page".into(), conn(port, 20), &fp);
            }
            store.age("page", late);
            assert_eq!(store.insert("page".into(), conn(3, 30), &fp), Some(3));
            let first = store.lookup("page").unwrap();
            assert_eq!((first.tcp_rtt_us, first.samples), (Some(20_000), 18));
        }
        // Measured again after a batch that never completed: the new batch's
        // first connection completes the old one too, which `/me` reads
        // until the new one is complete.
        let (store, fp) = (AppRttStore::new(), P0fFp::detached(90));
        for port in 1..=2 {
            store.insert("page".into(), conn(port, 20), &fp);
        }
        store.age("page", 70);
        for (port, n) in [(3, 3), (4, 2)] {
            assert_eq!(store.insert("page".into(), conn(port, 170), &fp), Some(n));
            assert_eq!(store.lookup("page").unwrap().tcp_rtt_us, Some(20_000));
        }
        assert_eq!(store.insert("page".into(), conn(5, 170), &fp), Some(3));
        assert_eq!(store.lookup("page").unwrap().tcp_rtt_us, Some(170_000));
        assert_eq!(store.insert("page".into(), conn(6, 170), &fp), None);
        assert!(store.records.get("page").unwrap().batch.is_empty());
    }

    #[test]
    fn median_preserves_sustained_anomaly_and_requires_all_captures() {
        assert_eq!(
            median3([Some(140), Some(215), Some(220)].into_iter()),
            Some(215)
        );
        assert_eq!(median3([Some(215), None, Some(140)].into_iter()), None);
        let mut batch = vec![record(now_secs()); 3];
        batch[1].tcp_rtt_us = None;
        let rec = aggregate(&batch).unwrap();
        assert!(rec.tcp_rtt_us.is_none());
        assert!(rec.is_valid());
        batch[0].recorded_at = now_secs().saturating_sub(RECORD_TTL_SECS + 1);
        assert!(aggregate(&batch).is_none());
    }

    #[test]
    fn one_missed_capture_leaves_the_other_two_as_a_pair() {
        let rtts = |tcp: [Option<u32>; 3]| {
            let mut batch = vec![record(now_secs()); 3];
            for (r, t) in batch.iter_mut().zip(tcp) {
                r.tcp_rtt_us = t;
            }
            let rec = aggregate(&batch).unwrap();
            (rec.tcp_rtt_us, rec.tcp_rtt_pair_us)
        };
        assert_eq!(
            rtts([Some(215_000), None, Some(140_000)]),
            (None, Some((140_000, 215_000)))
        );
        // A zero is a missed ACK, not a sample.
        assert_eq!(
            rtts([Some(0), Some(150_000), Some(140_000)]),
            (None, Some((140_000, 150_000)))
        );
        assert_eq!(rtts([Some(140_000), None, None]), (None, None));
        assert_eq!(
            rtts([Some(140_000), Some(215_000), Some(150_000)]),
            (Some(150_000), None)
        );
    }

    #[test]
    fn the_batch_keeps_a_syn_only_when_all_three_connections_agree() {
        let syn = |label, mss| crate::p0f_fp::Record {
            label,
            ts: now_secs(),
            syn_us: 0,
            rtt_us: 30_000,
            mss,
            ts_freq_hz: 0,
            isn: 0,
            acked: true,
            accepted: false,
            held_ack: None,
            sig: Default::default(),
        };
        use crate::p0f_fp::Label;
        let batch = |syns: [Option<crate::p0f_fp::Record>; 3]| {
            let now = now_secs();
            let records: Vec<_> = syns
                .into_iter()
                .enumerate()
                .map(|(i, s)| {
                    let mut r = record(now);
                    r.peer = format!("192.0.2.1:{}", 40_000 + i).parse().unwrap();
                    r.syn = s;
                    r
                })
                .collect();
            aggregate(&records).unwrap().syn
        };
        let vpn = Some(syn(Label::WindowsVpn, 1240));
        assert_eq!(batch([vpn, vpn, vpn]).map(|s| s.mss), Some(1240));
        // One missed capture, or one connection on another path: no SYN.
        assert!(batch([vpn, None, vpn]).is_none());
        assert!(batch([vpn, Some(syn(Label::WindowsNorm, 1460)), vpn]).is_none());
        assert!(batch([vpn, Some(syn(Label::WindowsVpn, 1380)), vpn]).is_none());
        // TTLs are not compared: per-flow ECMP gives one browser's connections
        // different hop counts, and a selective PEP that terminates only some
        // of them a different initial TTL (T3). The SYN stands with the first
        // one's TTL.
        let ttl = |ttl_c, raw_ttl| {
            let mut s = syn(Label::WindowsVpn, 1240);
            (s.sig.ttl_c, s.sig.raw_ttl) = (ttl_c, raw_ttl);
            Some(s)
        };
        let hops = batch([ttl(128, 126), ttl(128, 123), ttl(128, 126)]);
        assert_eq!(hops.map(|s| s.sig.raw_ttl), Some(126));
        let family = batch([ttl(128, 126), ttl(64, 61), ttl(128, 126)]);
        assert_eq!(
            family.map(|s| (s.sig.ttl_c, s.sig.raw_ttl)),
            Some((128, 126))
        );

        // IP-layer bits that differ (one retransmitted SYN without ECN) keep
        // the SYN and drop only the bits; equal bits are kept.
        use crate::p0f_fp::{IpLayer, SynEcn};
        let with_ip = |tcp_ecn| {
            let mut s = syn(Label::WindowsVpn, 1240);
            s.sig.ip = Some(IpLayer {
                df: Some(true),
                id_zero: Some(false),
                ip_ecn: 0,
                tcp_ecn,
            });
            Some(s)
        };
        let (ecn, off) = (with_ip(SynEcn::Classic), with_ip(SynEcn::Off));
        let mixed = batch([ecn, ecn, off]).unwrap();
        assert_eq!((mixed.mss, mixed.sig.ip), (1240, None));
        let same = batch([ecn, ecn, ecn]).unwrap();
        assert_eq!(same.sig.ip, ecn.unwrap().sig.ip);

        // Extra IP headers stand only when all three SYNs carried them, and
        // never decide whether the SYN is kept.
        use crate::p0f_fp::{IpExt, V6_DEST, ip_layer_anomaly};
        let dest = |s: Option<crate::p0f_fp::Record>| {
            s.map(|mut s| {
                s.sig.ip_ext = IpExt {
                    v6_ext: V6_DEST,
                    v4_opts: 0,
                };
                s
            })
        };
        let anomaly = |syns| batch(syns).map(|s| ip_layer_anomaly(&s.sig.ip_ext).is_some());
        assert_eq!(anomaly([dest(ecn), dest(ecn), dest(ecn)]), Some(true));
        assert_eq!(anomaly([dest(ecn), ecn, dest(ecn)]), Some(false));
        assert_eq!(anomaly([ecn, dest(ecn), dest(off)]), Some(false));
        assert_eq!(anomaly([dest(ecn), dest(off), dest(ecn)]), Some(true));

        // Fragmentation must agree like the label: three fragmented SYNs
        // stand, also when their ECN differs; one alone keeps no SYN.
        let frag = |s: Option<crate::p0f_fp::Record>| {
            s.map(|mut s| {
                s.sig.fragmented = true;
                s
            })
        };
        let all = batch([frag(ecn), frag(off), frag(ecn)]).unwrap();
        assert!(all.sig.fragmented);
        assert_eq!(all.sig.ip, None);
        assert!(batch([frag(ecn), ecn, ecn]).is_none());
        assert!(!batch([ecn, ecn, ecn]).unwrap().sig.fragmented);
    }

    #[test]
    fn aggregate_classifies_the_page_load_s_clock() {
        use crate::p0f_fp::Label;
        let syn = |hz: u16, rtt_ms: u32| crate::p0f_fp::Record {
            label: Label::UnixOk,
            ts: now_secs(),
            syn_us: 0,
            rtt_us: rtt_ms * 1000,
            mss: 1460,
            ts_freq_hz: hz,
            isn: 0,
            acked: true,
            accepted: false,
            held_ack: None,
            sig: Default::default(),
        };
        let batch = |syns: [Option<crate::p0f_fp::Record>; 3]| {
            let now = now_secs();
            let records: Vec<_> = syns
                .into_iter()
                .enumerate()
                .map(|(i, s)| {
                    let mut r = record(now);
                    r.peer = format!("192.0.2.1:{}", 40_000 + i).parse().unwrap();
                    r.syn = s;
                    r
                })
                .collect();
            let rec = aggregate(&records).unwrap();
            (rec.clock, rec.syn.map(|s| s.ts_freq_hz))
        };
        let at = |hz| Some(syn(hz, 180));
        assert_eq!(
            batch([at(98), at(100), at(104)]),
            (WsClock::Agreed(100), Some(98))
        );
        assert_eq!(
            batch([at(100), at(100), at(1000)]),
            (WsClock::Mixed, Some(100))
        );
        assert_eq!(batch([at(100), at(100), None]), (WsClock::Unread, None));
        // A handshake under 50 ms reads nothing.
        assert_eq!(
            batch([at(100), Some(syn(100, 40)), at(100)]),
            (WsClock::Unread, Some(100))
        );
        // SYNs of another stack or MSS: the connections took different paths.
        let other = |label, mss| {
            let mut s = syn(100, 180);
            (s.label, s.mss) = (label, mss);
            Some(s)
        };
        assert_eq!(
            batch([at(100), other(Label::WindowsNorm, 1460), at(100)]),
            (WsClock::Mixed, None)
        );
        assert_eq!(
            batch([at(100), at(100), other(Label::UnixOk, 1400)]),
            (WsClock::Mixed, None)
        );
        // The stand-in the implausible-clock rule reads stays the first SYN's.
        let at100 = |hz| Some(syn(hz, 100));
        assert_eq!(
            batch([at100(24), at100(500), at100(600)]),
            (WsClock::Agreed(500), Some(24))
        );
    }

    #[test]
    fn the_batch_keeps_a_hello_only_when_all_three_agree() {
        use crate::bot_score::SiblingHello;
        let now = now_secs();
        let hello = |ja4: &str, age: u64| SiblingHello {
            ja4: ja4.into(),
            grease: true,
            marks: Some(0),
            legacy: 0,
            non_chromium_suites: false,
            captured_at: now - age,
        };
        let batch = |hellos: [Option<SiblingHello>; 3]| {
            let records: Vec<_> = hellos
                .into_iter()
                .enumerate()
                .map(|(i, h)| {
                    let mut r = record(now);
                    r.peer.set_port(40_000 + i as u16);
                    r.hello = h;
                    r
                })
                .collect();
            aggregate(&records).unwrap()
        };
        // Full Chrome 155's /ws hellos: one fresh, two resumed (+ PSK).
        let fresh = hello("t13d1517h1_8daaf6152771_c4cfe009c72a", 2);
        let resumed = hello("t13d1518h1_8daaf6152771_9e04a8dbc08a", 5);
        let resumed2 = hello("t13d1518h1_8daaf6152771_fc6036f1cefa", 1);
        let rec = batch([
            Some(fresh.clone()),
            Some(resumed.clone()),
            Some(resumed2.clone()),
        ]);
        let kept = rec.hello.unwrap();
        assert_eq!(
            (kept.ja4.as_str(), kept.captured_at),
            (fresh.ja4.as_str(), now - 5)
        );
        assert_eq!((rec.tcp_rtt_us, rec.syn.is_none()), (Some(20_000), true));

        // Another cipher set or ALPN, no GREASE, other marks or legacy suites,
        // or one hello missed: no hello, everything else unaffected.
        for other in [
            SiblingHello {
                ja4: "t13d1518h1_1d37bd780c83_9e04a8dbc08a".into(),
                ..resumed.clone()
            },
            SiblingHello {
                ja4: "t13d1518h2_8daaf6152771_9e04a8dbc08a".into(),
                ..resumed.clone()
            },
            SiblingHello {
                grease: false,
                ..resumed.clone()
            },
            SiblingHello {
                marks: Some(crate::tls_fp::MARK_CC_BROTLI),
                ..resumed.clone()
            },
            SiblingHello {
                legacy: crate::tls_fp::LEGACY_RC4,
                ..resumed.clone()
            },
        ] {
            let rec = batch([Some(fresh.clone()), Some(other), Some(resumed2.clone())]);
            assert_eq!(rec.hello, None);
            assert_eq!((rec.tcp_rtt_us, rec.samples), (Some(20_000), 18));
        }
        assert_eq!(batch([Some(fresh), None, Some(resumed2)]).hello, None);
    }

    /// The `/ws` record outlives the sniffer's 90 s: its SYN, handshake RTTs
    /// and ClientHello stand in only while the sniffer would still hold them
    /// (about 90 s), the SYN and RTTs in `/me` and in v21.
    /// The hello stands in for an HTTP/3 `/me` only, and nothing does for
    /// another address.
    #[test]
    fn websocket_copies_stand_in_only_within_the_sniffer_ttl() {
        use crate::p0f_fp::{IpLayer, Label, Record, SynSig};
        use axum::http::Version;
        const CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        // (stand-in SYN, stand-in hello)
        let stand_in = |syn_age: u64, hello_age: u64, from: &str, version: Version| {
            let state = crate::web_service::AppState::for_tests();
            let syn = Record {
                label: Label::UnixOk,
                ts: now_secs() - syn_age,
                syn_us: 0,
                rtt_us: 30_000,
                mss: 1460,
                ts_freq_hz: 0,
                isn: 0,
                acked: true,
                accepted: false,
                held_ack: None,
                sig: SynSig {
                    ip: Some(IpLayer::default()),
                    ip_ext: crate::p0f_fp::IpExt {
                        v6_ext: crate::p0f_fp::V6_DEST,
                        v4_opts: 0,
                    },
                    fragmented: true,
                    ..Default::default()
                },
            };
            for port in 40_000..40_003 {
                let mut r = record(now_secs());
                r.peer.set_port(port);
                r.pongs = Pongs::Rtt(20_500);
                r.net_rtt_us = net_rtt_us(r.app_rtt_us, Some(20_500));
                r.syn = Some(syn);
                r.hello = Some(crate::bot_score::SiblingHello {
                    ja4: "t13d1517h1_8daaf6152771_c4cfe009c72a".into(),
                    grease: true,
                    marks: Some(crate::tls_fp::MARK_CC_BROTLI),
                    legacy: 0,
                    non_chromium_suites: false,
                    captured_at: now_secs() - hello_age,
                });
                state.app_rtt.insert("page".into(), r, &state.fp);
            }
            let addr: SocketAddr = format!("{from}:50000").parse().unwrap();
            let mut server = crate::bot_score::collect_server_signals(
                &state.fp,
                &state.geo,
                &state.asn,
                addr,
                version,
                None,
                // The hello stands in only under a UA it is judged for.
                Some(CHROME),
                false,
                Default::default(),
                String::new(),
            );
            crate::web_service::apply_app_rtt(&state, &mut server, Some("page"));
            let mut so = crate::web_service::server_observed(
                &state,
                addr,
                version,
                None,
                &Default::default(),
            );
            crate::web_service::apply_app_rtt_observed(&state, &mut so, Some("page"));
            // The label, the IP-layer bits, fragmentation and the RTTs come and go
            // together.
            let syn = server.fp_exact;
            assert_eq!(server.p0f_label == "UNIX_OK", syn);
            assert_eq!(server.syn_ip.is_some(), syn);
            assert_eq!(server.syn_ip_anomaly.is_some(), syn);
            assert_eq!(server.syn_fragmented, syn);
            assert_eq!(server.ws_tcp_rtt_ms.is_some(), syn);
            assert_eq!(
                (so.fp_exact, so.syn_ip, so.syn_fragmented, so.ws_tcp_rtt_ms),
                (syn, server.syn_ip, syn, server.ws_tcp_rtt_ms)
            );
            // The pairings go with the handshake RTTs they derive from; the
            // ping and net app RTTs stay with the record, like the JS RTT.
            if from == "192.0.2.1" {
                assert_eq!(server.ws_pair_gap_ms, syn.then_some(10.5));
                assert_eq!(server.ws_pair_ratio.is_some(), syn);
                assert_eq!(server.ws_stack_excess_ms, syn.then_some(0.5));
                assert_eq!(server.ws_ping, if syn { "near" } else { "nobase" });
                assert_eq!(
                    (server.ws_stack_rtt_ms, server.ws_net_rtt_ms),
                    (Some(20.5), Some(30.5))
                );
                assert_eq!(
                    (so.ws_net_rtt_ms, so.ws_pair_gap_ms, so.ws_pair_ratio),
                    (Some(30.5), server.ws_pair_gap_ms, server.ws_pair_ratio)
                );
            }
            (syn, server.sibling_hello.is_some())
        };
        let h3 = Version::HTTP_3;
        assert_eq!(stand_in(60, 60, "192.0.2.1", h3), (true, true));
        assert_eq!(stand_in(91, 60, "192.0.2.1", h3), (false, true));
        assert_eq!(stand_in(60, 91, "192.0.2.1", h3), (true, false));
        assert_eq!(stand_in(1, 1, "192.0.2.2", h3), (false, false));
        assert_eq!(stand_in(1, 1, "192.0.2.1", Version::HTTP_2), (true, false));
    }

    /// A first `POST /me` can come minutes after its `/ws` batch (the probe
    /// waits for a hidden tab to be shown). By then the handshake copies have
    /// aged out and whether they agreed is unknown, so the QUIC RTT must not
    /// judge in their place: here a TCP-terminating relay or PEP, whose three
    /// handshakes agree at 100 ms while QUIC runs end to end at 175 ms.
    #[test]
    fn the_quic_rtt_stands_in_only_for_handshakes_never_captured() {
        use crate::p0f_fp::{Label, Record};
        use axum::http::Version;
        const CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        // (batch age, handshakes captured) -> QUIC judged by (/me, v21)
        let judged = |age: u64, captured: bool| {
            let state = crate::web_service::AppState::for_tests();
            let at = now_secs() - age;
            for port in 40_000..40_003 {
                let mut r = record(at);
                r.peer.set_port(port);
                r.app_rtt_us = 180_000;
                r.net_rtt_us = 180_000;
                r.setup_us = Some(185_000);
                r.tcp_rtt_us = captured.then_some(100_000);
                r.syn = captured.then_some(Record {
                    label: Label::UnixOk,
                    ts: at - 1,
                    syn_us: 0,
                    rtt_us: 100_000,
                    mss: 1460,
                    ts_freq_hz: 0,
                    isn: 0,
                    acked: true,
                    accepted: false,
                    held_ack: None,
                    sig: Default::default(),
                });
                state.app_rtt.insert("page".into(), r, &state.fp);
            }
            state.app_rtt.sweep(&state.fp);
            let addr: SocketAddr = "192.0.2.1:50000".parse().unwrap();
            let mut quic = axum::http::Extensions::new();
            quic.insert(crate::h3_server::QuicRtt {
                min_us: 175_000,
                smoothed_us: 180_000,
            });
            let mut server = crate::bot_score::collect_server_signals(
                &state.fp,
                &state.geo,
                &state.asn,
                addr,
                Version::HTTP_3,
                None,
                Some(CHROME),
                false,
                Default::default(),
                String::new(),
            );
            server.geo_cc = Some("NL".into());
            crate::web_service::apply_app_rtt(&state, &mut server, Some("page"));
            crate::web_service::apply_quic_rtt(&mut server, &quic);
            let me = crate::bot_score::merge(server, None, false);
            let mut so = crate::web_service::server_observed(
                &state,
                addr,
                Version::HTTP_3,
                None,
                &Default::default(),
            );
            so.geo_bucket = Some("NL".into());
            crate::web_service::apply_app_rtt_observed(&state, &mut so, Some("page"));
            crate::web_service::apply_quic_rtt_observed(&mut so, &quic);
            let v21 = crate::fp_v21::score(&so, &Default::default());
            let quic = |reasons: &[String]| reasons.iter().any(|r| r.starts_with("QUIC "));
            (quic(&me.reasons), quic(&v21.reasons))
        };
        // Captured and agreeing: they judge, QUIC does not.
        assert_eq!(judged(10, true), (false, false));
        assert_eq!(judged(10, false), (true, true));
        // Aged out by the POST: unknown, so neither.
        assert_eq!(judged(120, true), (false, false));
        assert_eq!(judged(120, false), (false, false));
        // The window closes once the oldest SYN the batch can have had would
        // be past the sniffer's 90 s.
        let window = 90 - SYN_LEAD_SECS;
        assert_eq!(judged(window - 2, false), (true, true));
        assert_eq!(judged(window + 2, false), (false, false));
    }

    /// The sniffer copies leave memory at the sniffer TTL and the batch at
    /// `RECORD_TTL_SECS`, on the periodic sweep, not only at the store's cap.
    #[test]
    fn the_sweep_drops_sniffer_copies_at_the_sniffer_ttl_and_batches_at_theirs() {
        use crate::p0f_fp::{Label, Record};
        let (fp, store, now) = (P0fFp::detached(90), AppRttStore::new(), now_secs());
        // Each record's (SYN age, hello age, record age); no SYN at u64::MAX.
        let batch = |ages: &[(u64, u64, u64)]| -> Vec<AppRttRecord> {
            ages.iter()
                .copied()
                .enumerate()
                .map(|(i, (syn_age, hello_age, age))| {
                    let mut r = record(now - age);
                    r.peer.set_port(40_000 + i as u16);
                    r.syn = (syn_age != u64::MAX).then(|| Record {
                        label: Label::UnixOk,
                        ts: now - syn_age,
                        syn_us: 0,
                        rtt_us: 20_000,
                        mss: 1460,
                        ts_freq_hz: 0,
                        isn: 0,
                        acked: true,
                        accepted: false,
                        held_ack: None,
                        sig: Default::default(),
                    });
                    r.hello = Some(crate::bot_score::SiblingHello {
                        ja4: "t13d1517h1_8daaf6152771_c4cfe009c72a".into(),
                        grease: true,
                        marks: Some(0),
                        legacy: 0,
                        non_chromium_suites: false,
                        captured_at: now - hello_age,
                    });
                    r
                })
                .collect()
        };
        let page = |token: &str, ages: [(u64, u64, u64); 3]| {
            let batch = batch(&ages);
            store
                .records
                .insert(token.into(), PageRtt { batch, again: None });
        };
        page("fresh", [(60, 60, 58); 3]);
        page("old_syn", [(91, 60, 58), (60, 60, 58), (60, 60, 58)]);
        page("old_hello", [(60, 60, 58), (60, 91, 58), (60, 60, 58)]);
        page("old_rtt", [(u64::MAX, 60, 91), (60, 60, 58), (60, 60, 58)]);
        page("old_page", [(700, 700, RECORD_TTL_SECS + 1); 3]);
        // A batch measured again: complete, and filling beside the old one.
        let measured_again = |token: &str, old: &[(u64, u64, u64)], new: &[(u64, u64, u64)]| {
            let (batch, again) = (batch(old), Some(batch(new)));
            store.records.insert(token.into(), PageRtt { batch, again });
        };
        measured_again("again", &[], &[(91, 91, 89); 3]);
        measured_again(
            "again_filling",
            &[(150, 150, 140); 3],
            &[(91, 91, 50), (60, 60, 50)],
        );
        let count = |batch: &[AppRttRecord]| {
            let count = |f: fn(&AppRttRecord) -> bool| batch.iter().filter(|r| f(r)).count();
            (
                count(|r| r.syn.is_some()),
                count(|r| r.tcp_rtt_us.is_some()),
                count(|r| r.hello.is_some()),
            )
        };
        let left = |token: &str| count(&store.records.get(token).unwrap().batch);
        let left_again =
            |token: &str| count(store.records.get(token).unwrap().again.as_deref().unwrap());
        store.sweep(&fp);
        assert_eq!(left("fresh"), (3, 3, 3));
        let fresh = store.lookup("fresh").unwrap();
        assert!(fresh.tcp_fresh(&fp) && fresh.paired.is_some());
        // One stale SYN or RTT takes all three connections' SYNs and RTTs.
        assert_eq!(left("old_syn"), (0, 0, 3));
        assert_eq!(left("old_rtt"), (0, 0, 3));
        let rec = store.lookup("old_syn").unwrap();
        assert!(rec.syn.is_none() && rec.tcp_rtt_us.is_none() && rec.tcp_rtt_pair_us.is_none());
        // The pairings derive from the handshake RTTs: gone with them.
        assert_eq!(rec.paired, None);
        assert!(rec.is_valid() && rec.hello.is_some());
        // A stale hello goes alone.
        assert_eq!(left("old_hello"), (3, 3, 2));
        assert_eq!(store.lookup("old_hello").unwrap().hello, None);
        // The same ~90 s holds for a batch measured again too,
        // complete or still filling; its JS and ping RTTs stay.
        assert_eq!(left_again("again"), (0, 0, 0));
        let rec = store.lookup("again").unwrap();
        assert_eq!((rec.app_rtt_us, rec.samples), (42_000, 18));
        assert!(rec.syn.is_none() && rec.tcp_rtt_us.is_none() && rec.hello.is_none());
        assert_eq!(
            (left("again_filling"), left_again("again_filling")),
            ((0, 0, 0), (0, 0, 1))
        );
        assert!(!store.records.contains_key("old_page"));
        assert_eq!(store.records.len(), 6);
    }

    fn relay(gap_ms: u32, hidden_ms: u32, stamped: bool, at: u64) -> crate::p0f_fp::RelayTiming {
        crate::p0f_fp::RelayTiming {
            captured_at: at,
            hello_gap_us: Some(gap_ms * 1000),
            hidden_us: Some(hidden_ms * 1000),
            stamped,
        }
    }

    /// The page's TLS reply timing: each view's minimum over the three, and
    /// only when every one has both views.
    #[test]
    fn the_page_relay_takes_each_view_s_minimum_over_all_three() {
        let now = now_secs();
        let batch = |relays: [Option<crate::p0f_fp::RelayTiming>; 3]| {
            let batch: Vec<_> = relays
                .into_iter()
                .enumerate()
                .map(|(i, relay)| {
                    let mut r = record(now);
                    r.peer.set_port(41_000 + i as u16);
                    r.relay = relay;
                    r
                })
                .collect();
            aggregate(&batch).unwrap().relay
        };
        let page = batch([
            Some(relay(280, 300, true, now - 5)),
            Some(relay(2, 310, true, now - 3)),
            Some(relay(300, 290, true, now - 4)),
        ])
        .unwrap();
        assert_eq!(
            (page.hello_gap_us, page.hidden_us),
            (Some(2_000), Some(290_000))
        );
        assert!(page.stamped && page.captured_at == now - 5);
        assert_eq!(crate::geo_rtt::relay_class(Some(&page)), "tls_only");
        let far = relay(300, 300, true, now);
        assert_eq!(batch([None, Some(far), Some(far)]), None);
        let open = crate::p0f_fp::RelayTiming {
            hidden_us: None,
            ..far
        };
        assert_eq!(batch([Some(open), Some(far), Some(far)]), None);
        let nots = batch([Some(relay(300, 300, false, now)), Some(far), Some(far)]).unwrap();
        assert!(!nots.stamped);
        assert_eq!(crate::geo_rtt::relay_class(Some(&nots)), "nots_relay_far");
    }

    #[test]
    fn the_sweep_drops_relay_copies_at_the_sniffer_ttl() {
        let (fp, store, now) = (P0fFp::detached(90), AppRttStore::new(), now_secs());
        let batch = [60, 91, 60]
            .into_iter()
            .enumerate()
            .map(|(i, age)| {
                let mut r = record(now);
                r.peer.set_port(42_000 + i as u16);
                r.relay = Some(relay(300, 300, true, now - age));
                r
            })
            .collect();
        store
            .records
            .insert("page".into(), PageRtt { batch, again: None });
        store.sweep(&fp);
        let kept: Vec<bool> = store
            .records
            .get("page")
            .unwrap()
            .batch
            .iter()
            .map(|r| r.relay.is_some())
            .collect();
        assert_eq!(kept, [true, false, true]);
        assert_eq!(store.lookup("page").unwrap().relay, None);
    }

    /// Between two sweeps (5 s apart) a `/ws` relay copy can outlive the
    /// sniffer TTL: `apply_app_rtt` must not show it then, nor from a batch
    /// that is not valid.
    #[test]
    fn the_page_relay_reaches_me_only_while_fresh_and_valid() {
        use axum::http::Version;
        let page = |ages: [u64; 3], valid: bool| {
            let state = crate::web_service::AppState::for_tests();
            let now = now_secs();
            let batch = ages
                .into_iter()
                .enumerate()
                .map(|(i, age)| {
                    let mut r = record(now);
                    r.peer.set_port(43_000 + i as u16);
                    r.digest_ok = valid;
                    r.relay = Some(relay(300, 300, true, now - age));
                    r
                })
                .collect();
            // Not swept: the stale copy is still in the batch.
            state
                .app_rtt
                .records
                .insert("page".into(), PageRtt { batch, again: None });
            let mut server = crate::bot_score::collect_server_signals(
                &state.fp,
                &state.geo,
                &state.asn,
                "192.0.2.1:50000".parse().unwrap(),
                Version::HTTP_2,
                None,
                None,
                false,
                Default::default(),
                String::new(),
            );
            crate::web_service::apply_app_rtt(&state, &mut server, Some("page"));
            (
                server.ws_hello_gap_ms,
                server.ws_tls_hidden_rtt_ms,
                server.tls_relay_page,
            )
        };
        assert_eq!(
            page([60, 60, 60], true),
            (Some(300.0), Some(300.0), "relay_far")
        );
        assert_eq!(page([60, 91, 60], true), (None, None, "-"));
        assert_eq!(page([60, 60, 60], false), (None, None, "-"));
    }

    #[test]
    fn one_clock_sees_the_runtime_lag_for_every_round() {
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
        };
        let ms = Duration::from_millis;
        let clock = Arc::new(LagClock::new(ms(200)));
        runtime().block_on(async {
            clock.start();
            clock.start();
            let sent = Instant::now();
            tokio::time::sleep(ms(50)).await;
            assert!(!clock.lagged_since(sent));
            // The runtime stalls: the tick due now is overdue...
            std::thread::sleep(ms(10));
            // (a round that starts after that tick was due)
            let during = Instant::now();
            std::thread::sleep(ms(290));
            assert!(clock.lagged_since(sent));
            // A round that starts as the stall ends, before the tick runs.
            let after = Instant::now();
            // ...and once it ran, a late tick ran after the ping...
            tokio::time::sleep(ms(20)).await;
            assert!(clock.lagged_since(sent));
            // ...more than `max` of it after `during` too, though it was due
            // before; none of it after `after`.
            assert!(clock.lagged_since(during));
            assert!(!clock.lagged_since(after));
            assert!(!clock.lagged_since(Instant::now()));
        });
        // Its runtime is gone (a test's): the next pinged round starts it
        // on its own.
        assert!(!clock.running.load(Ordering::Acquire));
        runtime().block_on(async {
            clock.start();
            assert!(clock.running.load(Ordering::Acquire));
            let sent = Instant::now();
            tokio::time::sleep(ms(50)).await;
            assert!(!clock.lagged_since(sent));
        });
    }

    #[test]
    fn a_late_read_holds_its_longest_stalls_since_it_was_sent() {
        // The clock reads the stalls its late ticks end, not the time a read
        // waited: a 300 ms stall in a 500 ms wait is about 300 ms of lag.
        // `max` 100 ms keeps the suite's own load out of it.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let ms = Duration::from_millis;
        let about = |lag: Option<u64>, ms: u64| {
            lag.is_some_and(|us| (ms * 1000..ms * 1000 + 150_000).contains(&us))
        };
        let clock = Arc::new(LagClock::new(ms(100)));
        runtime.block_on(async {
            clock.start();
            tokio::time::sleep(ms(20)).await;
            let sent = Instant::now();
            tokio::time::sleep(ms(200)).await;
            assert_eq!(clock.lag_since(sent, READ_STALLS), None);
            std::thread::sleep(ms(300));
            // Read before the ticker ran: the tick due is overdue by it.
            let lag = clock.lag_since(sent, READ_STALLS);
            assert!(about(lag, 300), "{lag:?}");
            // Once it ran, the late tick noted it.
            tokio::time::sleep(ms(20)).await;
            let lag = clock.lag_since(sent, READ_STALLS);
            assert!(about(lag, 300), "{lag:?}");
            // None of it after the stall.
            let after = Instant::now();
            tokio::time::sleep(ms(20)).await;
            assert_eq!(clock.lag_since(after, READ_STALLS), None);
            // Two stalls in one wait: as many as the read has steps.
            let two = Instant::now();
            std::thread::sleep(ms(150));
            tokio::time::sleep(ms(200)).await;
            std::thread::sleep(ms(150));
            tokio::time::sleep(ms(20)).await;
            let lag = clock.lag_since(two, READ_STALLS);
            assert!(about(lag, 300), "{lag:?}");
            let lag = clock.lag_since(two, 1);
            assert!(about(lag, 150), "{lag:?}");
            // Never more than the read took, though the stall it sat in
            // began before it.
            tokio::time::sleep(ms(20)).await;
            std::thread::sleep(ms(150));
            let mid = Instant::now();
            std::thread::sleep(ms(150));
            let lag = clock.lag_since(mid, READ_STALLS);
            assert!(about(lag, 150), "{lag:?}");
            assert!(lag.unwrap() <= mid.elapsed().as_micros() as u64);
        });
    }

    #[test]
    fn a_busy_runtime_adds_a_few_stalls_to_a_read_not_its_whole_wait() {
        // Every tick runs more than `LAG_MAX` late while a task blocks the
        // runtime 20 ms at a time (a busy host): a 1 s wait holds one such
        // stall, two with its send, and is read late by a few of them, not by
        // the whole second the late ticks span.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let ms = Duration::from_millis;
        let clock = Arc::new(LagClock::new(LAG_MAX));
        runtime.block_on(async {
            clock.start();
            tokio::time::sleep(ms(20)).await;
            let stop = Arc::new(AtomicBool::new(false));
            let hog = tokio::spawn({
                let stop = stop.clone();
                async move {
                    while !stop.load(Ordering::Relaxed) {
                        std::thread::sleep(ms(20));
                        tokio::task::yield_now().await;
                    }
                }
            });
            tokio::time::sleep(ms(50)).await;
            for _ in 0..3 {
                let sent = Instant::now();
                tokio::time::sleep(ms(1000)).await;
                let over = sent.elapsed().saturating_sub(ms(1000)).as_micros() as u64;
                let lag = clock.lag_since(sent, READ_STALLS);
                assert!(
                    lag.is_some_and(|us| us >= over && us < 333_000),
                    "{lag:?} {over}"
                );
            }
            stop.store(true, Ordering::Relaxed);
            hog.await.unwrap();
        });
    }

    #[test]
    fn stack_is_the_fastest_of_five_usable_pongs() {
        let mut pongs = vec![
            (10_500, None),
            (10_200, Some(10_000)),
            (11_000, None),
            (10_900, None),
            (12_000, None),
            (10_700, None),
        ];
        // The fastest pong was read after a tick ran late: no sample.
        assert_eq!(pong_stack(true, &pongs), Pongs::Rtt(10_500));
        pongs[0].1 = Some(10_000);
        assert_eq!(pong_stack(true, &pongs), Pongs::Lagged);
        assert_eq!(pong_stack(true, &pongs[..4]), Pongs::Missing);
        assert_eq!(pong_stack(true, &[]), Pongs::Missing);
        assert_eq!(pong_stack(false, &pongs), Pongs::NotSent);
    }

    #[test]
    fn a_pong_read_late_still_caps_the_app_rtt() {
        // Server lag only delays a pong: the fastest of five or more caps the
        // app RTT, read late or not, also when too few were read in time to
        // stand for the stack RTT.
        let mut pongs = vec![
            (10_500, None),
            (10_200, Some(10_000)),
            (11_000, None),
            (10_900, None),
            (12_000, None),
            (10_700, None),
        ];
        assert_eq!(pong_cap(&pongs), Some(10_200));
        pongs.iter_mut().for_each(|p| p.1 = Some(10_000));
        assert_eq!(pong_stack(true, &pongs), Pongs::Lagged);
        assert_eq!(pong_cap(&pongs), Some(10_200));
        // Fewer than five (`Missing`) cap nothing.
        assert_eq!(pong_cap(&pongs[..4]), None);
        assert_eq!(pong_cap(&[]), None);
        // A slow renderer's JS time above the ping is the browser's.
        assert_eq!(net_rtt_us(143_600, Some(10_500)), 20_500);
        assert_eq!(net_rtt_us(51_100, Some(50_000)), 51_100);
        assert_eq!(net_rtt_us(143_600, None), 143_600);
    }

    #[test]
    fn a_connection_is_late_by_its_setup_or_two_late_replies() {
        // Five prompt replies of six bound the app RTT, the second-fastest.
        for pongs in [Pongs::NotSent, Pongs::Missing, Pongs::Lagged] {
            assert!(!connection_late(false, 6, pongs), "{pongs:?}");
            assert!(!connection_late(false, 5, pongs), "{pongs:?}");
            assert!(connection_late(false, 4, pongs), "{pongs:?}");
            assert!(connection_late(false, 0, pongs), "{pongs:?}");
            assert!(connection_late(true, 6, pongs), "{pongs:?}");
        }
        // A ping RTT caps the net app RTT at a pong read in time + 10 ms,
        // late replies or not; nothing caps the setup RTT.
        assert!(!connection_late(false, 0, Pongs::Rtt(10_000)));
        assert!(connection_late(true, 6, Pongs::Rtt(10_000)));
    }

    #[test]
    fn one_late_connection_makes_the_batch_late() {
        // A median or a pairing may rest on the late one: the batch is late,
        // and its median is read over each connection less its own lag.
        let mut batch = connections([
            (Some(20_000), 300_000, Pongs::NotSent),
            (Some(20_000), 330_000, Pongs::NotSent),
            (Some(20_000), 360_000, Pongs::NotSent),
        ]);
        assert_eq!(aggregate(&batch).unwrap().lag_us, None);
        // The median's own lag: 330 less 40.
        batch[1].lag_us = Some(40_000);
        assert_eq!(aggregate(&batch).unwrap().lag_us, Some(30_000));
        // Another's that leaves it the median: 330 less 15.
        batch[1].lag_us = Some(15_000);
        batch[2].lag_us = Some(20_000);
        assert_eq!(aggregate(&batch).unwrap().lag_us, Some(15_000));
        // Or not: 360 less 100 takes the median to the prompt 300.
        batch[2].lag_us = Some(100_000);
        assert_eq!(aggregate(&batch).unwrap().lag_us, Some(30_000));
        // A late setup with prompt replies: late, nothing off the app RTT.
        batch[1].lag_us = Some(0);
        batch[2].lag_us = None;
        assert_eq!(aggregate(&batch).unwrap().lag_us, Some(0));
        // The setup's own lag, over the same median.
        assert_eq!(aggregate(&batch).unwrap().setup_lag_us, 0);
        batch[0].setup_lag_us = 40_000;
        batch[1].setup_lag_us = 20_000;
        assert_eq!(aggregate(&batch).unwrap().setup_lag_us, 20_000);
        batch[2].setup_us = None;
        assert_eq!(aggregate(&batch).unwrap().setup_lag_us, 0);
    }

    #[test]
    fn each_read_is_taken_less_its_own_lag() {
        // A relay 300 ms away whose replies 0 and 2 the server's runtime held
        // 60 ms and whose reply 4 the client held 2.7 s, read while the runtime
        // lagged 40 ms: the app RTT, the second-fastest, is a prompt 302 ms;
        // less the lag it is 301, not 242 (less the most one read held).
        let replies = [
            (360_000, Some(60_000)),
            (302_000, None),
            (361_000, Some(60_000)),
            (305_000, None),
            (3_000_000, Some(40_000)),
            (301_000, None),
        ];
        assert_eq!(unlagged_net_rtt_us(&replies, &[]), Some(301_000));
        // Every read held: each less its own.
        let held = replies.map(|(us, _)| (us, Some(us.min(361_000) - 290_000)));
        assert_eq!(unlagged_net_rtt_us(&held, &[]), Some(290_000));
        // The pongs cap it less their own lag, read late or not.
        let pongs = [(250_000, Some(100_000)), (200_000, None)].repeat(3);
        assert_eq!(unlagged_net_rtt_us(&replies, &pongs), Some(160_000));
        assert_eq!(unlagged_net_rtt_us(&replies[..4], &pongs), None);
    }

    /// A jittery path (a multiplexed proxy tunnel, a radio link): every
    /// other pong comes 20 ms after a 330 ms reply. They are samples; the
    /// fastest is the stack RTT.
    #[test]
    fn late_pongs_are_samples() {
        let pongs = [
            (331_000, None),
            (352_000, None),
            (330_500, None),
            (353_000, None),
            (332_000, None),
            (351_000, None),
        ];
        assert_eq!(pong_stack(true, &pongs), Pongs::Rtt(330_500));
        // Unanswered pings only make it `Missing`.
        assert_eq!(pong_stack(true, &pongs[..4]), Pongs::Missing);

        let late = |counts: [Option<u8>; 3]| {
            let mut batch = connections([(Some(100_000), 330_000, Pongs::Rtt(330_500)); 3]);
            for (r, n) in batch.iter_mut().zip(counts) {
                r.late_pongs = n;
            }
            aggregate(&batch).unwrap().late_pongs
        };
        assert_eq!(late([Some(3), Some(0), Some(1)]), Some(3));
        assert_eq!(late([Some(0); 3]), Some(0));
        assert_eq!(late([Some(3), None, Some(1)]), None);
        assert_eq!(late([None; 3]), None);
    }

    /// Three connections: (handshake RTT, net app RTT, pongs) each.
    fn connections(conns: [(Option<u32>, u64, Pongs); 3]) -> Vec<AppRttRecord> {
        conns
            .into_iter()
            .enumerate()
            .map(|(i, (tcp, net, pongs))| {
                let mut r = record(now_secs());
                r.peer.set_port(40_000 + i as u16);
                r.tcp_rtt_us = tcp;
                r.net_rtt_us = net;
                r.pongs = pongs;
                r
            })
            .collect()
    }

    #[test]
    fn aggregate_pongs_take_the_weakest_connection() {
        use Pongs::*;
        let agg = |pongs: [Pongs; 3]| {
            let rec = aggregate(&connections(pongs.map(|p| (Some(20_000), 30_000, p)))).unwrap();
            rec.pongs
        };
        assert_eq!(agg([Rtt(1), Missing, NotSent]), NotSent);
        assert_eq!(agg([Lagged, Rtt(1), Missing]), Missing);
        assert_eq!(agg([Rtt(1), Lagged, Rtt(2)]), Lagged);
        assert_eq!(agg([Rtt(30_000), Rtt(10_000), Rtt(20_000)]), Rtt(20_000));
        let batch = connections([
            (Some(20_000), 20_500, Rtt(10_500)),
            (Some(20_000), 51_100, Rtt(50_000)),
            (Some(20_000), 30_000, Rtt(20_000)),
        ]);
        assert_eq!(aggregate(&batch).unwrap().net_rtt_us, 30_000);
    }

    #[test]
    fn paired_needs_three_exact_handshakes() {
        let with = |tcp: [Option<u32>; 3]| {
            let batch = connections(tcp.map(|t| (t, 30_000, Pongs::NotSent)));
            aggregate(&batch).unwrap().paired
        };
        // A pair (one missed or Karn-voided), a zero: no pairing.
        assert_eq!(with([Some(20_000), None, Some(20_000)]), None);
        assert_eq!(with([Some(20_000), Some(0), Some(20_000)]), None);
        let paired = with([Some(20_000); 3]).unwrap();
        assert_eq!((paired.gap_us, paired.excess_us), (10_000, None));
        assert_eq!(paired.ratio, 1.5);
    }

    #[test]
    fn paired_gap_uses_the_agreeing_handshakes() {
        let pair = |tcp: [u32; 3], net: [u64; 3]| {
            let mut conns = [(None, 0, Pongs::NotSent); 3];
            for (c, (t, n)) in conns.iter_mut().zip(tcp.into_iter().zip(net)) {
                *c = (Some(t * 1000), n * 1000, Pongs::NotSent);
            }
            paired(&connections(conns)).unwrap()
        };
        // A queue that built after the first two handshakes: the medians
        // say 362 − 51 = 311 ms, each connection against its own 1 ms.
        let queue = pair([51, 50, 241], [52, 362, 432]);
        assert_eq!(queue.gap_us, 1_000);
        assert!((queue.ratio - 52.0 / 51.0).abs() < 1e-9, "{queue:?}");
        // One inflated handshake does not hide a relay (the minimum over
        // all three would say −20 ms).
        let relay = pair([10, 10, 200], [180, 180, 180]);
        assert_eq!((relay.gap_us, relay.ratio), (170_000, 18.0));
        // Fewer than two within max(15 ms, m/5) of the median: all three.
        let spread = pair([249, 333, 607], [434, 967, 1250]);
        assert_eq!(spread.gap_us, 185_000);
        assert!((spread.ratio - 434.0 / 249.0).abs() < 1e-9, "{spread:?}");
    }

    #[test]
    fn paired_takes_each_connection_less_its_lag() {
        // The relay above, its first connection timed while the server's
        // runtime lagged up to 50 ms: that one pairs 130 ms against its 10 ms
        // handshake at most, the others as measured.
        let mut batch = connections([
            (Some(10_000), 180_000, Pongs::NotSent),
            (Some(10_000), 180_000, Pongs::NotSent),
            (Some(200_000), 180_000, Pongs::NotSent),
        ]);
        batch[0].lag_us = Some(50_000);
        let relay = paired(&batch).unwrap();
        assert_eq!((relay.gap_us, relay.ratio), (120_000, 13.0));
        // Lag past the whole round trip pairs nothing above the handshake.
        batch[1].lag_us = Some(400_000);
        assert_eq!(paired(&batch).unwrap().gap_us, -10_000);
    }

    #[test]
    fn stack_excess_needs_agreeing_handshakes() {
        let excess = |tcp: [u32; 3], pongs: [Pongs; 3]| {
            let mut conns = [(None, 0, Pongs::NotSent); 3];
            for (c, (t, p)) in conns.iter_mut().zip(tcp.into_iter().zip(pongs)) {
                *c = (Some(t), 60_000, p);
            }
            paired(&connections(conns)).unwrap().excess_us
        };
        let stacks = [48_900, 49_000, 50_600].map(Pongs::Rtt);
        assert_eq!(excess([10_600, 10_100, 10_500], stacks), Some(38_300));
        assert_eq!(excess([403_000, 547_000, 562_000], stacks), None);
        let mut lagged = stacks;
        lagged[1] = Pongs::Lagged;
        assert_eq!(excess([10_600, 10_100, 10_500], lagged), None);
    }

    #[test]
    fn ping_class_maps_every_case() {
        use Pongs::*;
        // (pongs, app, median handshake, paired excess, fresh handshakes)
        for (pongs, app_us, tcp_us, excess_us, fresh, class) in [
            (NotSent, 60_000, 10_000, Some(0), true, "-"),
            (Missing, 60_000, 10_000, Some(0), true, "nopong"),
            (Lagged, 60_000, 10_000, Some(0), true, "lag"),
            (Rtt(80_000), 60_000, 10_000, Some(0), true, "late"),
            // Late only past the JS round trip + 10 ms.
            (Rtt(70_001), 60_000, 10_000, Some(0), true, "late"),
            (Rtt(70_000), 60_000, 10_000, Some(0), true, "near"),
            (Rtt(10_200), 60_000, 10_000, None, true, "nobase"),
            (Rtt(10_200), 60_000, 10_000, Some(200), false, "nobase"),
            (Rtt(10_200), 60_000, 10_000, Some(200), true, "near"),
            (Rtt(48_000), 60_000, 10_000, Some(38_000), true, "relay"),
            (
                Rtt(175_000),
                180_000,
                10_000,
                Some(165_000),
                true,
                "relay_far",
            ),
            // Far needs 100 ms of excess and a ping RTT of 3 × TCP both.
            (Rtt(175_000), 180_000, 80_000, Some(100_000), true, "relay"),
            // The floor is max(25 ms, a quarter of the handshake).
            (Rtt(178_000), 180_000, 150_000, Some(28_000), true, "near"),
            (Rtt(190_000), 200_000, 150_000, Some(38_000), true, "relay"),
        ] {
            let mut r = record(now_secs());
            (r.pongs, r.app_rtt_us, r.tcp_rtt_us) = (pongs, app_us, Some(tcp_us));
            r.paired = excess_us.map(|excess_us| PairedRtt {
                gap_us: 0,
                ratio: 1.0,
                excess_us: Some(excess_us),
            });
            assert_eq!(r.ping_class(fresh), class, "{pongs:?} {excess_us:?}");
        }
    }

    #[test]
    fn invalid_digest_or_too_few_samples_is_not_valid() {
        let mut r = record(now_secs());
        r.digest_ok = false;
        assert!(!r.is_valid());
        r.digest_ok = true;
        r.samples = 4;
        assert!(!r.is_valid());
    }
}
