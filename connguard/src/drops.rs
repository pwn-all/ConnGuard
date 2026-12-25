//! Addresses that flood the site gate without ever passing it. They get a bare
//! 429, and with `XDP_DROP` an eBPF program (`ebpf/drop.bpf.c`) discards their
//! packets to ConnGuard's ports before the kernel's TCP/IP stack sees them.
//!
//! An address is blocked only for HTTP requests, so after a completed
//! handshake: a forged source address blocks nobody. One where a visitor passed
//! the check lately has a higher limit, because others may share it.
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

use axum_server::accept::Accept;
use aya::{
    Ebpf, EbpfLoader,
    maps::{HashMap, MapData},
    programs::{Xdp, XdpMode},
};
use dashmap::DashMap;
use tokio::net::TcpStream;

use crate::gate::Settings;

const MAX_SOURCES: usize = 100_000;
/// How long a passed check raises the limit of its address, and how far. The
/// check, not the clearance: one cookie would do for any number of addresses.
const SHARED_SECS: u64 = 3600;
const SHARED_FACTOR: u32 = 10;
/// What a wrong solution counts, as it costs a hash to check.
pub(crate) const WRONG_SOLUTION: u32 = 60;
const MAX_PORTS: usize = 8;
const TCP: u32 = 6 << 16;
const UDP: u32 = 17 << 16;

/// As in `drop.bpf.c`: `::ffff:a.b.c.d`, or the /64 of an IPv6 address.
pub(crate) type Key = [u8; 16];

pub(crate) fn key_of(ip: IpAddr) -> Key {
    match crate::web_service::canonical_ip(ip) {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => {
            let mut key = v6.octets();
            key[8..].fill(0);
            key
        }
    }
}

/// Not so behind a proxy, balancer or NAT: every visitor may come from it.
fn is_own_address(ip: IpAddr) -> bool {
    !*crate::web_service::TRUSTED_FRONT_PROXY
        && crate::bot_score::is_public_ip(crate::web_service::canonical_ip(ip))
}

/// What an address may have open at a time, a quarter of it once `crowded` are
/// open in all. Without it a few clients that never finish a request would use
/// up what all visitors share.
pub(crate) struct Stage {
    limit: usize,
    crowded: usize,
    total: AtomicUsize,
    open: LazyLock<DashMap<Key, usize>>,
}

/// HTTP/3 connections. One refused falls back to TCP, as many visitors behind
/// one carrier's address may be.
pub(crate) static CONNECTIONS: Stage = Stage::new(256, 512);

/// HTTP/3 streams whose request headers are still on their way, those for the
/// site too: one lost packet makes all of a page's streams wait.
pub(crate) static UNREAD: Stage = Stage::new(256, 2048);
/// Requests to ConnGuard's own endpoints. Crowded, like the connections and the
/// probes, once half of the places all share are taken: one check has ten open.
pub(crate) static REQUESTS: Stage = Stage::new(64, 512);
/// WebSocket RTT probes, apart from the requests the check itself needs.
pub(crate) static PROBES: Stage = Stage::new(64, 128);

/// An open request; dropping it ends it. None in it: an address not counted.
pub(crate) struct Open(Option<(&'static Stage, Key)>);

impl Stage {
    const fn new(limit: usize, crowded: usize) -> Self {
        Self {
            limit,
            crowded,
            total: AtomicUsize::new(0),
            open: LazyLock::new(DashMap::new),
        }
    }

    pub(crate) fn held(&self, ip: IpAddr) -> usize {
        self.open.get(&key_of(ip)).map_or(0, |count| *count)
    }

    /// None when `ip` is at the limit.
    pub(crate) fn enter(&'static self, ip: IpAddr) -> Option<Open> {
        self.enter_below(usize::MAX, ip)
    }

    fn enter_below(&'static self, most: usize, ip: IpAddr) -> Option<Open> {
        if !is_own_address(ip) {
            return Some(Open(None));
        }
        let key = key_of(ip);
        let crowded = self.total.load(Ordering::Relaxed) >= self.crowded;
        let limit = if crowded { self.limit / 4 } else { self.limit }.min(most);
        let mut count = self.open.entry(key).or_default();
        if *count >= limit {
            return None;
        }
        *count += 1;
        self.total.fetch_add(1, Ordering::Relaxed);
        Some(Open(Some((self, key))))
    }
}

/// TCP connections to HTTPS and to the redirect.
pub(crate) static SOCKETS: Stage = Stage::new(4096, 16_384);
/// Of them in all: an open one takes about 30 KB, and half of the memory is
/// theirs. Above it a new one is closed, else the kernel would end the service.
static MOST_SOCKETS: LazyLock<usize> = LazyLock::new(|| most_sockets(memory(), files()));
/// All of them, those of addresses without a limit too.
static OPEN_SOCKETS: AtomicUsize = AtomicUsize::new(0);

/// The place of a TCP connection.
pub(crate) struct Socket(Option<Open>);

impl Drop for Socket {
    fn drop(&mut self) {
        OPEN_SOCKETS.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) fn open_sockets() -> usize {
    OPEN_SOCKETS.load(Ordering::Relaxed)
}

/// The place of a connection, if there is one.
pub(crate) fn socket(stream: &TcpStream) -> Option<Arc<Socket>> {
    let peer = stream.peer_addr().ok()?.ip();
    let others = OPEN_SOCKETS.fetch_add(1, Ordering::Relaxed);
    let mut socket = Socket(None);
    socket.0 = Some(SOCKETS.enter_below(share(others, *MOST_SOCKETS)?, peer)?);
    Some(Arc::new(socket))
}

/// What one address may have with `open` in all. Once half are taken, 16 addresses
/// at least have to share the rest.
fn share(open: usize, most: usize) -> Option<usize> {
    (open < most).then_some(if open < most / 2 { most } else { most / 32 })
}

/// Each may need a file more, for its connection to the site.
fn most_sockets(memory: usize, files: usize) -> usize {
    (memory / 2 / 32_768).max(1024).min(files / 2)
}

fn files() -> usize {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one rlimit.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    if read == 0 {
        limit.rlim_cur as usize
    } else {
        usize::MAX
    }
}

/// What this process may use: the host's memory or its cgroup's limit, in bytes.
fn memory() -> usize {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let host = read("/proc/meminfo")
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:")?.split_whitespace().next())
        .and_then(|kb| kb.parse::<usize>().ok())
        .map_or(1 << 30, |kb| kb * 1024);
    let groups = read("/proc/self/cgroup");
    let group = groups.lines().find_map(|line| line.strip_prefix("0::"));
    // The capture's buffer is the kernel's: no group is charged for it.
    let host = host.saturating_sub(crate::p0f_fp::CAPTURE_BUFFER_BYTES as usize);
    host.min(group_limit(
        Path::new("/sys/fs/cgroup"),
        group.unwrap_or_default(),
    ))
}

/// A limit of a group above holds for the process too.
fn group_limit(root: &Path, group: &str) -> usize {
    let groups = Path::new(group.trim_start_matches('/')).ancestors();
    let limit = |group| std::fs::read_to_string(root.join(group).join("memory.max")).ok();
    groups
        .filter_map(|group| limit(group)?.trim().parse().ok())
        .min()
        .unwrap_or(usize::MAX)
}
/// Requests the site has not answered in full. Each needs one of about 28,000
/// local ports.
pub(crate) static SITE: Stage = Stage::new(1024, 8192);
/// WebSockets to the site, which stay open: apart, so that they leave an
/// address its requests.
pub(crate) static TUNNELS: Stage = Stage::new(1024, 8192);

/// An acceptor whose connections count until they end.
#[derive(Clone)]
pub(crate) struct Capped<A>(pub(crate) A);

/// A connection's service.
#[derive(Clone)]
pub(crate) struct Counted<S> {
    inner: S,
    socket: Arc<Socket>,
}

impl<A> Capped<A> {
    pub(crate) fn accept_in<S>(
        &self,
        socket: Arc<Socket>,
        stream: TcpStream,
        service: S,
    ) -> impl Future<Output = io::Result<(A::Stream, Counted<A::Service>)>> + Send + 'static
    where
        A: Accept<TcpStream, S>,
        A::Future: Send + 'static,
    {
        let accepted = self.0.accept(stream, service);
        async move {
            let (stream, inner) = accepted.await?;
            Ok((stream, Counted { inner, socket }))
        }
    }
}

impl<A, S> Accept<TcpStream, S> for Capped<A>
where
    A: Accept<TcpStream, S>,
    A::Future: Send + 'static,
{
    type Stream = A::Stream;
    type Service = Counted<A::Service>;
    type Future = Pin<Box<dyn Future<Output = io::Result<(A::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        match socket(&stream) {
            Some(socket) => Box::pin(self.accept_in(socket, stream, service)),
            None => Box::pin(async { Err(io::ErrorKind::ConnectionAborted.into()) }),
        }
    }
}

impl<S, B> tower::Service<http::Request<B>> for Counted<S>
where
    S: tower::Service<http::Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: http::Request<B>) -> S::Future {
        // A WebSocket outlives the connection's service (`waf::forward`).
        req.extensions_mut().insert(self.socket.clone());
        self.inner.call(req)
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        if let Some((stage, key)) = self.0 {
            stage.total.fetch_sub(1, Ordering::Relaxed);
            stage.open.remove_if_mut(&key, |_, count| {
                *count -= 1;
                *count == 0
            });
        }
    }
}

#[derive(Default)]
struct Source {
    minute: u64,
    refused: u32,
    passed: u64,
    cleared: u64,
    blocked_until: u64,
}

impl Source {
    fn shared(&self, now: u64) -> bool {
        self.passed != 0 && self.passed + SHARED_SECS > now
    }

    /// Whether a visitor uses it. The kernel drops requests with a clearance too.
    fn in_use(&self, now: u64) -> bool {
        self.shared(now) || self.cleared != 0 && self.cleared + SHARED_SECS > now
    }
}

#[derive(Default)]
pub(crate) struct Drops {
    sources: DashMap<Key, Source>,
    evicting: Mutex<()>,
    kernel: Option<Mutex<Kernel>>,
}

/// Where ConnGuard listens with TCP in front of a site: HTTPS, HTTP, the beacon.
fn listeners() -> [SocketAddr; 3] {
    let beacon = std::env::var("BEACON_PORT").ok();
    [
        bound("HTTPS_BIND_ADDR", 443),
        bound("HTTP_BIND_ADDR", 80),
        (
            Ipv6Addr::UNSPECIFIED,
            beacon.and_then(|v| v.parse().ok()).unwrap_or(8443),
        )
            .into(),
    ]
}

fn bound(name: &str, default: u16) -> SocketAddr {
    let value = std::env::var(name).ok();
    value
        .and_then(|v| v.parse().ok())
        .unwrap_or((Ipv4Addr::UNSPECIFIED, default).into())
}

/// The port of the site as its visitors see it, unless one is mapped to 443.
pub(crate) static HTTPS_PORT: LazyLock<u16> = LazyLock::new(|| listeners()[0].port());

/// Whether a count of `minute` goes on. The time of a request that waited for
/// DNS may be the last minute's; a count further ahead is from before the clock
/// was set back.
pub(crate) fn current(minute: u64, now: u64) -> bool {
    (now / 60..=now / 60 + 1).contains(&minute)
}

/// Whether one of the own listeners has this address of the host.
pub(crate) fn taken(address: SocketAddr) -> bool {
    listeners().iter().any(|own| {
        let all = own.ip().is_unspecified() && (own.is_ipv6() || address.is_ipv4());
        own.port() == address.port() && (all || own.ip() == address.ip())
    })
}

impl Drops {
    /// `XDP_DROP`: `generic` works on every Ethernet interface, `native` needs
    /// a driver with XDP support and is faster. ConnGuard also runs without it.
    pub(crate) fn from_env() -> Result<Self, String> {
        let mode = match std::env::var("XDP_DROP").as_deref() {
            Err(_) | Ok("" | "off") => return Ok(Self::default()),
            Ok("generic") => XdpMode::Skb,
            Ok("native") => XdpMode::Driver,
            Ok(_) => return Err("XDP_DROP must be off, generic or native".into()),
        };
        let iface = std::env::var("IFACE").unwrap_or_else(|_| "eth0".into());
        let [https, http, beacon] = listeners().map(|own| own.port());
        let ports = [
            TCP | u32::from(https),
            TCP | u32::from(http),
            TCP | u32::from(beacon),
            UDP | u32::from(https),
            UDP | u32::from(bound("TURN_BIND_ADDR", 3478).port()),
        ];
        let kernel = Kernel::load(&ports).and_then(|mut kernel| {
            kernel.attach(&iface, mode)?;
            Ok(kernel)
        });
        match &kernel {
            Ok(_) => println!("🧱 XDP drop attached to {iface} ({mode:?})"),
            Err(e) => eprintln!("XDP drop unavailable, floods end at a 429 instead: {e}"),
        }
        Ok(Self {
            kernel: kernel.ok().map(Mutex::new),
            ..Self::default()
        })
    }

    pub(crate) fn blocked(&self, ip: IpAddr, now: u64) -> bool {
        self.sources
            .get(&key_of(ip))
            .is_some_and(|s| s.blocked_until > now)
    }

    /// A visitor passed the check from `ip`. Its requests have an entry already.
    pub(crate) fn passed(&self, ip: IpAddr, now: u64) {
        if let Some(mut source) = self.sources.get_mut(&key_of(ip)) {
            source.passed = now;
        }
    }

    /// A request with a clearance came from the `ip` it was given to, or from its
    /// network. It raises no limit.
    pub(crate) fn cleared(&self, ip: IpAddr, now: u64) {
        let key = key_of(ip);
        if let Some(mut source) = self.sources.get_mut(&key) {
            source.cleared = now;
        } else if self.sources.len() < MAX_SOURCES {
            self.sources.entry(key).or_default().cleared = now;
        }
    }

    /// Counts `weight` requests without clearance. True when they blocked the
    /// address.
    pub(crate) fn unverified(
        &self,
        ip: IpAddr,
        weight: u32,
        settings: &Settings,
        now: u64,
    ) -> bool {
        let live = settings.live();
        // Dual-stack sockets report IPv4 as ::ffff:a.b.c.d.
        let ip = crate::web_service::canonical_ip(ip);
        if live.drop_after_per_minute == 0 || !is_own_address(ip) || live.allows_ip(ip) {
            return false;
        }
        let key = key_of(ip);
        if self.sources.len() >= MAX_SOURCES && !self.sources.contains_key(&key) {
            self.make_room(now);
            if self.sources.len() >= MAX_SOURCES {
                return false;
            }
        }
        let mut source = self.sources.entry(key).or_default();
        // Again, as `release()` follows new settings and waits for this entry.
        let live = settings.live();
        if live.drop_after_per_minute == 0 || live.allows_ip(ip) {
            return false;
        }
        if !current(source.minute, now) {
            source.minute = now / 60;
            source.refused = 0;
        }
        source.refused = source.refused.saturating_add(weight);
        let factor = if source.shared(now) { SHARED_FACTOR } else { 1 };
        if source.refused <= live.drop_after_per_minute.saturating_mul(factor) {
            return false;
        }
        source.refused = 0;
        source.blocked_until = now + live.drop_secs;
        // With the entry still held, for the same reason. Not where a visitor
        // is: a page elsewhere can make a browser send these requests.
        if !source.in_use(now)
            && let Some(Ok(mut kernel)) = self.kernel.as_ref().map(Mutex::lock)
        {
            kernel.block(key, live.drop_secs);
        }
        drop(source);
        println!(
            "waf: dropping {} for {} s, over {} unverified requests in a minute",
            crate::fp_v21::ip_prefix(ip),
            live.drop_secs,
            live.drop_after_per_minute
        );
        true
    }

    /// Takes out a tenth of the addresses, so that new ones are counted: those
    /// that asked longest ago and least, last those a visitor uses. Never a
    /// blocked one.
    fn make_room(&self, now: u64) {
        let Ok(_scan) = self.evicting.try_lock() else {
            return;
        };
        if self.sources.len() < MAX_SOURCES {
            return;
        }
        let mut idle: Vec<_> = self
            .sources
            .iter()
            .filter(|source| source.blocked_until == 0)
            .map(|s| (s.in_use(now), s.minute, s.refused, s.passed, *s.key()))
            .collect();
        idle.sort_unstable();
        for (_, minute, refused, passed, key) in idle.into_iter().take(MAX_SOURCES / 10) {
            // Unless it asked, passed or was blocked meanwhile.
            self.sources.remove_if(&key, |_, s| {
                (s.blocked_until, s.minute, s.refused, s.passed) == (0, minute, refused, passed)
            });
        }
    }

    /// Ends every block, so that new settings apply to blocked addresses too.
    pub(crate) fn release(&self) {
        for mut source in self.sources.iter_mut() {
            if std::mem::take(&mut source.blocked_until) != 0
                && let Some(Ok(mut kernel)) = self.kernel.as_ref().map(Mutex::lock)
            {
                kernel.unblock(source.key());
            }
        }
    }

    pub(crate) fn sweep(&self, now: u64) {
        self.sources.retain(|key, source| {
            if source.blocked_until != 0 && source.blocked_until <= now {
                source.blocked_until = 0;
                if let Some(Ok(mut kernel)) = self.kernel.as_ref().map(Mutex::lock) {
                    kernel.unblock(key);
                }
            }
            source.blocked_until > now || source.minute >= now / 60 || source.in_use(now)
        });
    }
}

/// The value of the BLOCKED map (`struct block`).
#[repr(C)]
#[derive(Clone, Copy)]
struct Block {
    until_ns: u64,
    dropped: u64,
}

// SAFETY: two u64 without padding, valid for any bit pattern.
unsafe impl aya::Pod for Block {}

struct Kernel {
    /// Owns the program and its link: dropping it detaches the program.
    ebpf: Ebpf,
    blocked: HashMap<MapData, Key, Block>,
}

impl Kernel {
    fn load(ports: &[u32]) -> Result<Self, String> {
        let mut padded = [0u32; MAX_PORTS];
        padded[..ports.len()].copy_from_slice(ports);
        let mut ebpf = EbpfLoader::new()
            .override_global("PORTS", &padded, true)
            .load(aya::include_bytes_aligned!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/ebpf/drop.bpf.o"
            )))
            .map_err(|e| format!("{e:?}"))?;
        let blocked = ebpf
            .take_map("BLOCKED")
            .and_then(|map| HashMap::try_from(map).ok())
            .ok_or("no BLOCKED map")?;
        let mut kernel = Self { ebpf, blocked };
        kernel.program()?.load().map_err(|e| format!("{e:?}"))?;
        Ok(kernel)
    }

    fn program(&mut self) -> Result<&mut Xdp, String> {
        self.ebpf
            .program_mut("connguard_drop")
            .and_then(|program| program.try_into().ok())
            .ok_or_else(|| "no connguard_drop program".into())
    }

    fn attach(&mut self, iface: &str, mode: XdpMode) -> Result<(), String> {
        // ARPHRD_ETHER or loopback: the program expects an Ethernet header.
        let kind = std::fs::read_to_string(format!("/sys/class/net/{iface}/type"))
            .map_err(|e| format!("{iface}: {e}"))?;
        if !matches!(kind.trim(), "1" | "772") {
            return Err(format!("{iface} is no Ethernet interface"));
        }
        let name = std::ffi::CString::new(iface).map_err(|e| e.to_string())?;
        self.program()?
            .attach(name.as_c_str(), mode)
            .map(drop)
            .map_err(|e| format!("{iface}: {e:?}"))
    }

    fn block(&mut self, key: Key, secs: u64) {
        let block = Block {
            until_ns: monotonic_ns().saturating_add(secs.saturating_mul(1_000_000_000)),
            dropped: 0,
        };
        if let Err(e) = self.blocked.insert(&key, &block, 0) {
            eprintln!("XDP drop: {e}");
        }
    }

    fn unblock(&mut self, key: &Key) {
        if let Ok(block) = self.blocked.get(key, 0) {
            println!("waf: a block ended, XDP dropped {} packets", block.dropped);
            let _ = self.blocked.remove(key);
        }
    }
}

/// The clock of the program's `bpf_ktime_get_ns`.
fn monotonic_ns() -> u64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid timespec to write to.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::Live;
    use aya::{TestRun, TestRunOptions};

    #[test]
    fn open_connections_take_half_of_the_memory_at_most() {
        assert_eq!(most_sockets(1 << 30, 1 << 20), 16_384);
        assert_eq!(most_sockets(0, 1 << 20), 1024);
        assert_eq!(most_sockets(1 << 40, 1 << 20), 1 << 19);
        assert!(files() > 0);
        assert!((1..1 << 50).contains(&memory()));
        let root = std::env::temp_dir().join(format!("connguard-group-{}", std::process::id()));
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        for (group, limit) in [("a/b", "max\n"), ("a", "4096\n"), ("", "8192\n")] {
            std::fs::write(root.join(group).join("memory.max"), limit).unwrap();
        }
        assert_eq!(group_limit(&root, "/a/b"), 4096);
        assert_eq!(group_limit(&root, "/"), 8192);
        assert_eq!(group_limit(&root.join("a/b"), "/none"), usize::MAX);
        std::fs::remove_dir_all(root).unwrap();
        // A few addresses do not take them all.
        let shares = [0, 511, 512, 1023, 1024].map(|open| share(open, 1024));
        assert_eq!(shares, [Some(1024), Some(1024), Some(32), Some(32), None]);
        static FEW: Stage = Stage::new(4, 100);
        let ip = IpAddr::from([9, 9, 9, 9]);
        let open: Vec<_> = (0..3).map_while(|_| FEW.enter_below(2, ip)).collect();
        assert_eq!((open.len(), FEW.held(ip)), (2, 2));
    }

    #[test]
    fn a_flood_is_blocked_for_a_while_a_shared_address_only_by_a_larger_one() {
        let live = Settings::of(Live {
            drop_after_per_minute: 10,
            drop_secs: 100,
            ..Live::default()
        });
        let drops = Drops::default();
        let flood = |ip: IpAddr, now| (0..11).any(|_| drops.unverified(ip, 1, &live, now));
        let bot: IpAddr = "9.9.9.9".parse().unwrap();
        assert!((0..10).all(|_| !drops.unverified(bot, 1, &live, 6000)));
        assert!((0..10).all(|_| !drops.unverified(bot, 1, &live, 6060)));
        assert!(!drops.blocked(bot, 6060));
        assert!(flood(bot, 6060));
        assert!(drops.blocked(bot, 6159) && !drops.blocked(bot, 6160));
        // The whole /64 of an IPv6 client, no neighbour of it.
        assert!(flood("2a00:1:2:3::1".parse().unwrap(), 6060));
        assert!(drops.blocked("2a00:1:2:3:ffff::9".parse().unwrap(), 6061));
        assert!(!drops.blocked("2a00:1:2:4::1".parse().unwrap(), 6061));

        let office: IpAddr = "8.8.8.8".parse().unwrap();
        drops.passed(office, 6000);
        assert!(drops.sources.get(&key_of(office)).is_none());
        assert!(!drops.unverified(office, 1, &live, 6000));
        drops.passed(office, 6000);
        assert!(!flood(office, 6060));
        drops.sweep(6120);
        assert!(!flood(office, 9599));
        assert!(flood(office, 9600));
        drops.passed(office, 12_000);
        assert!(drops.unverified(office, 101, &live, 12_000));
        drops.release();
        assert!(!drops.blocked(office, 12_000));
        // A clearance raises no limit, but keeps the kernel out.
        let visitor: IpAddr = "8.8.4.4".parse().unwrap();
        drops.cleared(visitor, 20_000);
        assert!(flood(visitor, 20_000));
        let in_use = |now| drops.sources.get(&key_of(visitor)).unwrap().in_use(now);
        assert!(in_use(23_599) && !in_use(23_600));
        for shared in ["10.0.0.1", "::ffff:10.0.0.1", "fd00::1"] {
            assert!(!flood(shared.parse().unwrap(), 6060), "private: {shared}");
        }
        drops.sweep(100_000);
        assert!(drops.sources.is_empty());
    }

    #[test]
    fn a_full_table_makes_room_and_keeps_the_blocks() {
        let live = Settings::of(Live {
            drop_after_per_minute: 10,
            allow_nets: vec!["8.8.8.0/24".to_owned().try_into().unwrap()],
            ..Live::default()
        });
        let drops = Drops::default();
        let (bot, office) = ("9.9.9.9".parse().unwrap(), "9.9.9.8".parse().unwrap());
        assert!(drops.unverified(bot, 11, &live, 6000));
        drops.unverified(office, 1, &live, 5000);
        drops.passed(office, 5000);
        for n in 0..MAX_SOURCES as u32 {
            let ip = IpAddr::from((0x0b00_0000 + n).to_be_bytes());
            drops.unverified(ip, 1, &live, 6000);
        }
        assert!(drops.sources.len() <= MAX_SOURCES);
        assert!(drops.unverified("9.9.9.10".parse().unwrap(), 11, &live, 6000));
        assert!(drops.blocked(bot, 6001));
        assert!(drops.sources.contains_key(&key_of(office)));
        // Neither its requests nor its wrong solutions count.
        assert!(!drops.unverified("8.8.8.8".parse().unwrap(), 11, &live, 6000));
    }

    #[test]
    fn an_address_has_less_once_many_are_open() {
        static STAGE: Stage = Stage::new(8, 16);
        let open = |n: u8| STAGE.enter(IpAddr::from([9, 9, 8, n]));
        let held: Vec<_> = (0..16).map(|n| open(n / 8).unwrap()).collect();
        let _two = [open(2).unwrap(), open(2).unwrap()];
        assert!(open(2).is_none() && open(3).is_some());
        drop(held);
        assert!(open(2).is_some());
    }

    #[test]
    fn an_address_has_a_share_of_the_open_requests() {
        let (one, other) = ("9.9.9.77".parse().unwrap(), "9.9.9.78".parse().unwrap());
        let open = |ip| REQUESTS.enter(ip);
        let mut held: Vec<_> = (0..64).map(|_| open(one).unwrap()).collect();
        assert!(open(one).is_none() && open(other).is_some());
        assert!(UNREAD.enter(one).is_some());
        let private: Vec<_> = (0..128)
            .map(|_| open("10.0.0.1".parse().unwrap()))
            .collect();
        assert!(private.iter().all(Option::is_some));
        held.pop();
        assert!(open(one).is_some());
        drop(held);
        assert!(!REQUESTS.open.contains_key(&key_of(one)));
    }

    fn packet(src: &str, protocol: u8, port: u16, extension: bool) -> Vec<u8> {
        let mut l4 = 40_000u16.to_be_bytes().to_vec();
        l4.extend(port.to_be_bytes());
        l4.extend([0; 60]);
        let mut out = vec![2; 12];
        match src.parse().unwrap() {
            IpAddr::V4(ip) => {
                out.extend([8, 0, 0x45, 0, 0, 84, 0, 0, 0, 0, 64, protocol, 0, 0]);
                out.extend(ip.octets());
                out.extend([192, 0, 2, 1]);
            }
            IpAddr::V6(ip) => {
                let next = if extension { 0 } else { protocol };
                out.extend([0x86, 0xdd, 0x60, 0, 0, 0, 0, 72, next, 64]);
                out.extend(ip.octets());
                out.extend([0xfe; 16]);
                if extension {
                    out.extend([protocol, 0, 1, 4, 0, 0, 0, 0]);
                }
            }
        }
        out.extend(l4);
        out
    }

    /// Runs packets through the program in the kernel, attached to nothing.
    #[test]
    #[ignore = "needs root: sudo -E cargo test -- --ignored xdp"]
    fn xdp_drops_blocked_addresses_on_our_ports_only() {
        let mut kernel = Kernel::load(&[TCP | 443, UDP | 443]).unwrap();
        kernel.block(key_of("9.9.9.9".parse().unwrap()), 60);
        kernel.block(key_of("2a00:1:2:3::1".parse().unwrap()), 60);
        kernel.block(key_of("8.8.4.4".parse().unwrap()), 0);
        const DROP: u32 = 1;
        const PASS: u32 = 2;
        for (src, protocol, port, extension, want) in [
            ("9.9.9.9", 6, 443, false, DROP),
            ("9.9.9.9", 17, 443, false, DROP),
            ("9.9.9.9", 6, 22, false, PASS),
            ("9.9.9.9", 17, 53, false, PASS),
            ("9.9.9.9", 1, 443, false, PASS),
            ("9.9.9.8", 6, 443, false, PASS),
            ("8.8.4.4", 6, 443, false, PASS),
            ("2a00:1:2:3:4::5", 6, 443, false, DROP),
            ("2a00:1:2:3:4::5", 6, 443, true, DROP),
            ("2a00:1:2:3:4::5", 6, 22, true, PASS),
            ("2a00:1:2:4::1", 6, 443, false, PASS),
        ] {
            let data = packet(src, protocol, port, extension);
            let run = kernel
                .program()
                .unwrap()
                .test_run(TestRunOptions {
                    data_in: Some(&data),
                    ..TestRunOptions::default()
                })
                .unwrap();
            assert_eq!(
                run.return_value, want,
                "{src} {protocol} {port} {extension}"
            );
        }
        let key = key_of("9.9.9.9".parse().unwrap());
        assert_eq!(kernel.blocked.get(&key, 0).unwrap().dropped, 2);
        kernel.unblock(&key);
        assert!(kernel.blocked.get(&key, 0).is_err());

        // A flooding address goes to the kernel, one a visitor uses does not.
        let drops = Drops {
            kernel: Some(Mutex::new(kernel)),
            ..Drops::default()
        };
        let live = Settings::of(Live {
            drop_after_per_minute: 10,
            ..Live::default()
        });
        drops.cleared("9.9.9.8".parse().unwrap(), 6000);
        for (ip, dropped) in [("9.9.9.9", true), ("9.9.9.8", false)] {
            let ip = ip.parse().unwrap();
            assert!(drops.unverified(ip, 11, &live, 6000));
            let kernel = drops.kernel.as_ref().unwrap().lock().unwrap();
            let blocked = kernel.blocked.get(&key_of(ip), 0).is_ok();
            assert_eq!(blocked, dropped, "{ip}");
        }
    }
}
