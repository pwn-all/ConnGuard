//! Behavioral request-timing anomaly detection — **no static lists**, purely the
//! shape of the traffic itself.
//!
//! Per page token (`s:<token>`: the page's delivered decoy tiles and its
//! admitted /me POSTs) a short ring of request timestamps yields:
//!   * **request rate** over sliding windows (sustained crawl / burst flood), and
//!   * **inter-arrival cadence regularity** — the coefficient of variation
//!     (stdev/mean) of the gaps between requests. Human/browser traffic is
//!     *bursty then idle* (high variation); an automated poller/beacon is
//!     *metronomic* (variation near zero). A low CV at human-scale spacing is a
//!     strong "scripted client" tell that page-load bursts don't trigger (those
//!     have tiny mean gaps, so they're excluded by the mean-gap floor).

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use dashmap::DashMap;

/// Keep at most this many recent request times per key.
const MAX_SAMPLES: usize = 128;
/// Drop samples older than this (sliding analysis window).
const WINDOW_SECS: u64 = 120;
/// Cap tracked page tokens (memory bound); past it, new tokens fail open until
/// idle ones are pruned.
const MAX_KEYS: usize = 100_000;

pub fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

struct Series {
    /// Request timestamps (µs), oldest→newest.
    times: VecDeque<u64>,
    last_touch: u64,
    /// Per-wall-second arrival counters (ring of 60), decoupled from the
    /// MAX_SAMPLES-capped `times` ring so a genuine sustained request rate is
    /// countable even when it exceeds MAX_SAMPLES. Each slot holds
    /// `(epoch_second_u32, count_in_that_second)`; a stale second is overwritten on
    /// next use, so old slots read as zero. `u32` seconds (valid until 2106) keep
    /// the slot at 8 bytes with no alignment padding — ~480 bytes/series.
    secs: [(u32, u32); 60],
}

#[derive(Default)]
pub struct BehaviorTracker {
    by_key: DashMap<String, Mutex<Series>>,
}

/// Behavioral summary for one page token at assessment time.
#[derive(Debug, Clone, Default)]
pub struct BehaviorStats {
    pub samples: u32,
    pub req_count_10s: u32,
    pub req_count_60s: u32,
    pub mean_gap_ms: f64,
    /// Coefficient of variation (stdev/mean) of inter-arrival gaps; `None` when
    /// there are too few samples to be meaningful.
    pub cadence_cv: Option<f64>,
    /// Robust dispersion: median-absolute-deviation ÷ median of the gaps. Unlike
    /// CV it ignores a few injected outlier gaps, so a mostly-metronomic beacon
    /// that pads its CV above 0.15 with occasional long gaps still reads as tight.
    pub mad_ratio: Option<f64>,
    /// Peak normalized autocorrelation of the gap series over lags 1..=20 — exposes
    /// a hidden period (scheduled/periodic automation) even when CV is moderate.
    pub autocorr_peak: Option<f64>,
    pub min_gap_ms: f64,
    /// Seconds spanned by the retained samples (first→last). Used to require a
    /// *sustained* cadence before flagging, so a one-page load + probe-poll burst
    /// (which finishes in a few seconds) is never mistaken for a beacon.
    pub span_secs: f64,
}

impl BehaviorTracker {
    /// Record a request for a server-issued page/session token. Risk scoring uses
    /// this scope so unrelated users behind NAT/CGNAT cannot contribute cadence
    /// or volume to one another. Nothing is keyed by IP: a per-IP series mixes
    /// NAT/CGNAT neighbours, and rotating IPv6 addresses could fill the map.
    pub fn record_session(&self, token: &str, now: u64) {
        if !token.is_empty() {
            self.record_key(format!("s:{token}"), now);
        }
    }

    fn record_key(&self, key: String, now: u64) {
        if self.by_key.len() >= MAX_KEYS && !self.by_key.contains_key(&key) {
            let cutoff = now.saturating_sub(WINDOW_SECS * 1_000_000);
            self.by_key
                .retain(|_, s| s.lock().map(|g| g.last_touch >= cutoff).unwrap_or(false));
            // Preserve the hard memory bound under a flood of concurrently-active
            // page tokens. New tokens fail open until capacity is available.
            if self.by_key.len() >= MAX_KEYS {
                return;
            }
        }
        let entry = self.by_key.entry(key).or_insert_with(|| {
            Mutex::new(Series {
                times: VecDeque::new(),
                last_touch: now,
                secs: [(0, 0); 60],
            })
        });
        let mut s = entry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Concurrent H2/H3 tasks can obtain a wall-clock timestamp before another
        // task acquires this lock, then append it later. Preserve the documented
        // oldest→newest invariant even in that ordering.
        let now = now.max(s.last_touch);
        s.last_touch = now;
        let cutoff = now.saturating_sub(WINDOW_SECS * 1_000_000);
        while s.times.front().is_some_and(|&t| t < cutoff) {
            s.times.pop_front();
        }
        s.times.push_back(now);
        while s.times.len() > MAX_SAMPLES {
            s.times.pop_front();
        }
        // Uncapped per-second arrival counter (feeds the sustained-rate rule; the
        // sample ring above saturates at MAX_SAMPLES and can't count a true rate).
        let sec = (now / 1_000_000) as u32;
        let slot = &mut s.secs[(sec % 60) as usize];
        if slot.0 != sec {
            *slot = (sec, 0);
        }
        slot.1 = slot.1.saturating_add(1);
    }

    pub fn assess_session(&self, token: &str, now: u64) -> BehaviorStats {
        if token.is_empty() {
            return BehaviorStats::default();
        }
        self.assess_key(&format!("s:{token}"), now)
    }

    fn assess_key(&self, key: &str, now: u64) -> BehaviorStats {
        let Some(entry) = self.by_key.get(key) else {
            return BehaviorStats::default();
        };
        let s = entry.lock().unwrap();
        let mut st = stats_from(&s.times, now);
        // Prefer the uncapped per-second counters for rate: the sample ring
        // caps at MAX_SAMPLES, below the sustained-rate threshold (>=240/60s).
        // `.max` keeps whichever is larger (they agree below the cap).
        let (c10, c60) = rate_from_secs(&s.secs, now);
        st.req_count_10s = st.req_count_10s.max(c10);
        st.req_count_60s = st.req_count_60s.max(c60);
        st
    }

    /// Drops what has left the analysis window, traffic or not
    /// (about 2 minutes): series last touched before it, and the
    /// older times and per-second counts of the others.
    pub fn sweep(&self, now: u64) {
        let cutoff = now.saturating_sub(WINDOW_SECS * 1_000_000);
        let cutoff_sec = (cutoff / 1_000_000) as u32;
        self.by_key.retain(|_, s| {
            let Ok(mut s) = s.lock() else {
                return false;
            };
            while s.times.front().is_some_and(|&t| t < cutoff) {
                s.times.pop_front();
            }
            for slot in s.secs.iter_mut().filter(|slot| slot.0 < cutoff_sec) {
                *slot = (0, 0);
            }
            !s.times.is_empty()
        });
    }

    #[cfg(test)]
    pub(crate) fn tracked_series(&self) -> usize {
        self.by_key.len()
    }
}

/// Sum the per-second arrival buckets over the last 10 s and 60 s. Each bucket is
/// `(epoch_second, count)`; empty (`0`) or stale seconds are ignored. Decoupled
/// from the MAX_SAMPLES-capped ring so a genuine high sustained rate is countable.
fn rate_from_secs(secs: &[(u32, u32); 60], now: u64) -> (u32, u32) {
    let sec = (now / 1_000_000) as u32;
    let (mut c10, mut c60) = (0u32, 0u32);
    for &(bsec, cnt) in secs {
        // Skip empty slots and future-dated ones (a backward clock step would
        // otherwise saturate their age to 0 and count them for up to 60 s).
        if bsec == 0 || bsec > sec {
            continue;
        }
        let age = sec - bsec;
        if age < 60 {
            c60 = c60.saturating_add(cnt);
        }
        if age < 10 {
            c10 = c10.saturating_add(cnt);
        }
    }
    (c10, c60)
}

/// Pure computation over a timestamp series (factored out for testing).
fn stats_from(times: &VecDeque<u64>, now: u64) -> BehaviorStats {
    let n = times.len();
    let count_within = |secs: u64| {
        let cutoff = now.saturating_sub(secs * 1_000_000);
        times.iter().filter(|&&t| t >= cutoff).count() as u32
    };
    let mut st = BehaviorStats {
        samples: n as u32,
        req_count_10s: count_within(10),
        req_count_60s: count_within(60),
        ..Default::default()
    };
    if n < 2 {
        return st;
    }
    st.span_secs = (times
        .back()
        .unwrap()
        .saturating_sub(*times.front().unwrap())) as f64
        / 1_000_000.0;
    // Inter-arrival gaps (ms).
    let mut gaps: Vec<f64> = Vec::with_capacity(n - 1);
    let mut prev = *times.front().unwrap();
    for &t in times.iter().skip(1) {
        gaps.push((t.saturating_sub(prev)) as f64 / 1000.0);
        prev = t;
    }
    let mean = gaps.iter().sum::<f64>() / gaps.len() as f64;
    st.mean_gap_ms = mean;
    st.min_gap_ms = gaps.iter().cloned().fold(f64::INFINITY, f64::min);
    if gaps.len() >= 5 && mean > 0.0 {
        let var = gaps.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / gaps.len() as f64;
        st.cadence_cv = Some(var.sqrt() / mean);

        // Robust dispersion (MAD ÷ median): resistant to injected outlier gaps.
        let mut sorted = gaps.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let median = sorted[sorted.len() / 2];
        if median > 0.0 {
            let mut devs: Vec<f64> = gaps.iter().map(|g| (g - median).abs()).collect();
            devs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let mad = devs[devs.len() / 2];
            st.mad_ratio = Some(mad / median);
        }

        // Peak normalized autocorrelation over lags 1..=min(n/2,20): a scheduled
        // period shows a high peak even when overall CV is moderate.
        let ss: f64 = gaps.iter().map(|g| (g - mean).powi(2)).sum();
        if ss > 0.0 {
            let n = gaps.len();
            let maxlag = (n / 2).min(20);
            let mut peak = 0.0f64;
            for lag in 1..=maxlag {
                let num: f64 = (lag..n)
                    .map(|i| (gaps[i] - mean) * (gaps[i - lag] - mean))
                    .sum();
                let r = num / ss; // normalized to [-1, 1]
                if r > peak {
                    peak = r;
                }
            }
            st.autocorr_peak = Some(peak);
        }
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;

    fn series(gaps_ms: &[u64]) -> VecDeque<u64> {
        let mut t = 1_000_000_000u64;
        let mut q = VecDeque::new();
        q.push_back(t);
        for &g in gaps_ms {
            t += g * 1000;
            q.push_back(t);
        }
        q
    }

    #[test]
    fn metronomic_cadence_has_low_cv() {
        // Exactly every 5s → CV ~0 (a poller/beacon).
        let q = series(&[5000, 5000, 5000, 5000, 5000, 5000]);
        let now = *q.back().unwrap();
        let st = stats_from(&q, now);
        assert!(st.cadence_cv.unwrap() < 0.05, "cv {:?}", st.cadence_cv);
        assert!(st.mean_gap_ms > 4000.0);
    }

    #[test]
    fn human_browsing_has_high_cv() {
        // Irregular human gaps → high CV.
        let q = series(&[1200, 8000, 300, 25000, 600, 4200]);
        let now = *q.back().unwrap();
        let st = stats_from(&q, now);
        assert!(st.cadence_cv.unwrap() > 0.5, "cv {:?}", st.cadence_cv);
    }

    #[test]
    fn page_load_burst_has_tiny_mean_gap() {
        // 20 requests ~40ms apart (a page load) → low CV but tiny mean gap, so the
        // scorer's mean-gap floor excludes it from "robotic cadence".
        let q = series(&[40; 20]);
        let now = *q.back().unwrap();
        let st = stats_from(&q, now);
        assert!(st.mean_gap_ms < 100.0);
    }

    #[test]
    fn rate_windows_count() {
        let now = 100_000_000u64;
        let mut q = VecDeque::new();
        for i in 0..50u64 {
            q.push_back(now - i * 1_000_000); // one per second, last 50s
        }
        let st = stats_from(&q, now);
        assert!((10..=11).contains(&st.req_count_10s)); // boundary-inclusive window
        assert!(st.req_count_60s >= 50);
    }

    #[test]
    fn sustained_rate_survives_sample_cap() {
        // 300 requests in one 60 s window — well past MAX_SAMPLES (128). The
        // per-second buckets must report the true rate: the sample ring alone
        // never reaches the sustained-rate rule's 240/60 s.
        let t = BehaviorTracker::default();
        let base = 20_000_000_000u64;
        for i in 0..300u64 {
            t.record_session("tok", base + i * 200_000); // 5 req/s
        }
        let st = t.assess_session("tok", base + 300 * 200_000);
        assert!(
            st.req_count_60s >= 240,
            "req_count_60s {}",
            st.req_count_60s
        );
        // The capped sample ring alone saturates at 128.
        assert!(st.samples <= MAX_SAMPLES as u32);
    }

    #[test]
    fn sessions_behind_one_ip_are_isolated() {
        let tracker = BehaviorTracker::default();
        let base = 30_000_000_000u64;
        for i in 0..12 {
            tracker.record_session("page-a", base + i * 5_000_000);
        }
        tracker.record_session("page-b", base + 55_000_000);
        let a = tracker.assess_session("page-a", base + 55_000_000);
        let b = tracker.assess_session("page-b", base + 55_000_000);
        assert_eq!(a.samples, 12);
        assert_eq!(b.samples, 1);
        assert!(a.cadence_cv.unwrap_or(1.0) < 0.01);
        assert!(b.cadence_cv.is_none());
    }

    #[test]
    fn tracker_records_and_assesses() {
        let t = BehaviorTracker::default();
        let base = 10_000_000_000u64;
        for i in 0..6 {
            t.record_session("tok", base + i * 5_000_000); // every 5s
        }
        let st = t.assess_session("tok", base + 30_000_000);
        assert_eq!(st.samples, 6);
        assert!(st.cadence_cv.unwrap() < 0.05);
    }

    #[test]
    fn the_sweep_keeps_nothing_past_the_window() {
        let t = BehaviorTracker::default();
        let base = 40_000_000_000u64;
        for i in 0..5 {
            t.record_session("old", base + i * 1_000_000);
        }
        t.record_session("both", base);
        t.record_session("both", base + 100_000_000);
        let later = base + 130_000_000;
        t.sweep(later);
        // "old" left the window with its last request; "both" keeps only
        // its recent time and that second's count.
        assert_eq!(t.tracked_series(), 1);
        assert_eq!(t.assess_session("old", later).samples, 0);
        {
            let entry = t.by_key.get("s:both").unwrap();
            let both = entry.lock().unwrap();
            assert_eq!(both.times, [base + 100_000_000]);
            let counted: Vec<(u32, u32)> =
                both.secs.iter().copied().filter(|s| *s != (0, 0)).collect();
            assert_eq!(counted, [((base / 1_000_000) as u32 + 100, 1)]);
        }
        // An hour on, nothing is left.
        t.sweep(base + 3_600_000_000);
        assert_eq!(t.tracked_series(), 0);
    }

    #[test]
    fn out_of_order_concurrent_timestamps_preserve_monotonic_series() {
        let t = BehaviorTracker::default();
        let base = 30_000_000_000u64;
        t.record_session("tok", base + 5_000_000);
        t.record_session("tok", base); // task sampled earlier but acquired the lock later
        let st = t.assess_session("tok", base + 6_000_000);
        assert_eq!(st.samples, 2);
        assert_eq!(st.span_secs, 0.0);
    }
}
