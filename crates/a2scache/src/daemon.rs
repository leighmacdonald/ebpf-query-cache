//! Refresh daemon (`a2scache serve`): keeps BPF cache entries warm.
//!
//! One thread per `[[server]]` backend performs the modern A2S challenge
//! dance (INFO plain → `41` → retry with challenge; PLAYER `0xFFFFFFFF` →
//! `41` → retry with challenge), reassembles split fragments, and writes the
//! resulting payloads into `CACHE_MAP` with `CLOCK_MONOTONIC` timestamps (the
//! same clock as `bpf_ktime_get_ns`). On a cache hit the backend sees
//! nothing; on failure the old entry is left in place so traffic passes
//! through to the backend until the next refresh.
//!
//! The challenge-dance loop here is separate from [`crate::query`]'s: the
//! daemon tolerates re-challenges (challenge rotation mid-cycle) and reports
//! which challenge the final payload was fetched with.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use a2s_protocol::{
    CACHE_MAX_ENTRIES, CacheEntry, Config, MAX_PAYLOAD, NO_CHALLENGE, Reassembler, TYPE_CHALLENGE,
    TYPE_INFO_RESP, TYPE_PLAYER_RESP, build_info_request, build_info_request_challenged,
    build_player_request, cache_key, is_fragment, response_type,
};
use aya::maps::{Array, HashMap, Map, MapData};
use serde::Deserialize;

use crate::bpf;
use crate::metrics;
use crate::rcon;
use crate::{Error, Result};

/// Set once SIGTERM/SIGINT arrives; all threads poll it.
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

const MAX_DGRAM: usize = 65535;
/// Cap on challenge round-trips per query so a wedged server cannot spin us.
const MAX_RECHALLENGE: u32 = 3;
/// Sleep granularity while waiting out the refresh interval.
const SLEEP_STEP: Duration = Duration::from_millis(250);

// ---------------------------------------------------------------------------
// TOML config
// ---------------------------------------------------------------------------

/// Top-level `a2scache.toml`.
#[derive(Debug, Deserialize)]
pub struct FileConfig {
    #[serde(default)]
    pub bpf: BpfSection,
    #[serde(default)]
    pub defaults: DefaultsSection,
    #[serde(default)]
    pub metrics: MetricsSection,
    #[serde(default)]
    pub server: Vec<ServerSection>,
}

/// Optional Prometheus endpoint; the whole section may be omitted, which
/// leaves the endpoint off (a `serve --metrics-listen` flag always wins).
#[derive(Debug, Default, Deserialize)]
pub struct MetricsSection {
    /// Listen address of the `/metrics` endpoint (e.g.
    /// `127.0.0.1:9103`).
    pub listen: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BpfSection {
    #[serde(default = "default_pin_dir")]
    pub pin_dir: PathBuf,
}

fn default_pin_dir() -> PathBuf {
    PathBuf::from(bpf::DEFAULT_PIN_DIR)
}

fn default_ttl_secs() -> u64 {
    bpf::DEFAULT_TTL_SEC
}
fn default_interval_secs() -> u64 {
    10
}
fn default_timeout_ms() -> u64 {
    2000
}
fn default_per_ip_capacity() -> u32 {
    10_000
}
fn default_per_ip_refill_per_s() -> u32 {
    2_000
}
fn default_global_capacity() -> u32 {
    200_000
}
fn default_global_refill_per_s() -> u32 {
    50_000
}
fn default_rcon_interval_secs() -> u64 {
    5
}
fn default_player_ttl_secs() -> u64 {
    30
}

/// Daemon-wide defaults; every field has a default so `[defaults]` may be
/// omitted or partial.
#[derive(Clone, Copy, Debug, Deserialize)]
pub struct DefaultsSection {
    /// How long BPF serves an entry before passing through (seconds).
    #[serde(default = "default_ttl_secs")]
    pub ttl_secs: u64,
    /// Time between refresh cycles per backend (seconds).
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
    /// Per-datagram receive timeout for the challenge dance (milliseconds).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_per_ip_capacity")]
    pub per_ip_capacity: u32,
    #[serde(default = "default_per_ip_refill_per_s")]
    pub per_ip_refill_per_s: u32,
    #[serde(default = "default_global_capacity")]
    pub global_capacity: u32,
    #[serde(default = "default_global_refill_per_s")]
    pub global_refill_per_s: u32,
    /// How often to poll each server's RCON `status` for connected players.
    #[serde(default = "default_rcon_interval_secs")]
    pub rcon_interval_secs: u64,
    /// How long a player IP stays in the BPF allowlist without being seen
    /// again in `status`. Should be a few times `rcon_interval_secs` so a
    /// transient RCON failure does not drop legitimate players.
    #[serde(default = "default_player_ttl_secs")]
    pub player_ttl_secs: u64,
}

impl Default for DefaultsSection {
    fn default() -> Self {
        Self {
            ttl_secs: default_ttl_secs(),
            interval_secs: default_interval_secs(),
            timeout_ms: default_timeout_ms(),
            per_ip_capacity: default_per_ip_capacity(),
            per_ip_refill_per_s: default_per_ip_refill_per_s(),
            global_capacity: default_global_capacity(),
            global_refill_per_s: default_global_refill_per_s(),
            rcon_interval_secs: default_rcon_interval_secs(),
            player_ttl_secs: default_player_ttl_secs(),
        }
    }
}

impl Default for BpfSection {
    fn default() -> Self {
        Self {
            pin_dir: default_pin_dir(),
        }
    }
}

/// One cached game server.
///
/// Every setting has an optional per-instance override that falls back to
/// `[defaults]`, so an instance can carry its own freshness window and
/// refresh cadence (e.g. a low-population instance refreshed slowly) without
/// tuning the whole daemon.
#[derive(Clone, Debug, Deserialize)]
pub struct ServerSection {
    /// Backend IPv4 address (the BPF program only handles IPv4).
    pub ip: String,
    /// Backend game port (e.g. 27015).
    pub port: u16,
    /// Optional source MAC for synthesized replies; overrides the MAC
    /// recorded by `attach` when set (first server wins, see [`serve`]).
    pub mac: Option<String>,
    /// Per-instance TTL override (seconds; falls back to `[defaults]`).
    pub ttl_secs: Option<u64>,
    /// Per-instance refresh period override (seconds; falls back to
    /// `[defaults]`).
    pub interval_secs: Option<u64>,
    /// Per-instance per-datagram receive timeout override (milliseconds;
    /// falls back to `[defaults]`).
    pub timeout_ms: Option<u64>,
    /// RCON password. When set, this server's `status` is polled and every
    /// connected player's IP is added to the BPF allowlist (all of that
    /// player's packets then pass through untouched). Omit to disable.
    /// Stored in plaintext — keep the config file root-only (0600).
    pub rcon_password: Option<String>,
    /// Per-instance RCON poll period override (seconds).
    pub rcon_interval_secs: Option<u64>,
    /// Per-instance player-IP expiry override (seconds).
    pub player_ttl_secs: Option<u64>,
}

/// Effective RCON polling settings for one backend.
#[derive(Clone, Debug)]
pub struct RconConfig {
    pub password: String,
    pub interval: Duration,
    pub player_ttl: Duration,
}

/// A validated backend: the per-thread refresh target.
#[derive(Clone, Debug)]
pub struct Backend {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub mac: Option<[u8; 6]>,
    /// `ip:port` label used in log lines.
    pub label: String,
    /// Effective freshness window in nanoseconds (per-instance override or
    /// `[defaults]`); written into every BPF cache entry on refresh.
    pub ttl_ns: u64,
    /// Effective per-instance refresh period.
    pub interval: Duration,
    /// Effective per-instance per-datagram receive timeout.
    pub timeout: Duration,
    /// RCON polling settings, when the backend opted in via `rcon_password`.
    pub rcon: Option<RconConfig>,
}

impl Backend {
    pub fn addr(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.ip, self.port)
    }
}

/// Resolve the per-instance overrides of one `[[server]]` against
/// `[defaults]`, enforcing the same floors as the global values.
fn effective(d: &DefaultsSection, s: &ServerSection, label: &str) -> Result<(u64, u64, u64)> {
    let ttl_secs = s.ttl_secs.unwrap_or(d.ttl_secs);
    let interval_secs = s.interval_secs.unwrap_or(d.interval_secs);
    let timeout_ms = s.timeout_ms.unwrap_or(d.timeout_ms);
    if ttl_secs == 0 {
        return Err(Error::Bad(format!("[{label}] ttl_secs must be >= 1")));
    }
    if interval_secs == 0 {
        return Err(Error::Bad(format!("[{label}] interval_secs must be >= 1")));
    }
    if timeout_ms < 100 {
        return Err(Error::Bad(format!("[{label}] timeout_ms must be >= 100")));
    }
    Ok((ttl_secs, interval_secs, timeout_ms))
}

/// Resolve RCON allowlist settings. Only called when the backend supplied a
/// password; absent password means no polling and no allowlist updates.
fn rcon_config(d: &DefaultsSection, s: &ServerSection, label: &str) -> Result<Option<RconConfig>> {
    let Some(password) = s.rcon_password.clone() else {
        return Ok(None);
    };
    let interval_secs = s.rcon_interval_secs.unwrap_or(d.rcon_interval_secs);
    let ttl_secs = s.player_ttl_secs.unwrap_or(d.player_ttl_secs);
    if interval_secs == 0 {
        return Err(Error::Bad(format!(
            "[{label}] rcon_interval_secs must be >= 1"
        )));
    }
    if ttl_secs == 0 {
        return Err(Error::Bad(format!(
            "[{label}] player_ttl_secs must be >= 1"
        )));
    }
    Ok(Some(RconConfig {
        password,
        interval: Duration::from_secs(interval_secs),
        player_ttl: Duration::from_secs(ttl_secs),
    }))
}

/// Read and validate the daemon config file.
pub fn load_config(path: &Path) -> Result<(FileConfig, Vec<Backend>)> {
    let raw = fs::read_to_string(path)
        .map_err(|e| Error::Bad(format!("read {}: {e}", path.display())))?;
    let cfg: FileConfig = toml::from_str(&raw)?;
    if cfg.server.is_empty() {
        return Err(Error::Bad(format!(
            "no [[server]] entries in {}",
            path.display()
        )));
    }
    if cfg.defaults.ttl_secs == 0 {
        return Err(Error::Bad("defaults.ttl_secs must be >= 1".into()));
    }
    if cfg.defaults.interval_secs == 0 {
        return Err(Error::Bad("defaults.interval_secs must be >= 1".into()));
    }
    if cfg.defaults.timeout_ms < 100 {
        return Err(Error::Bad("defaults.timeout_ms must be >= 100".into()));
    }

    let mut backends = Vec::with_capacity(cfg.server.len());
    for s in &cfg.server {
        let ip: Ipv4Addr =
            s.ip.parse()
                .map_err(|_| Error::Bad(format!("bad server ip `{}` (want IPv4)", s.ip)))?;
        let label = format!("{}:{}", s.ip, s.port);
        let mac = s
            .mac
            .as_deref()
            .map(bpf::parse_mac)
            .transpose()
            .map_err(|_| {
                Error::Bad(format!(
                    "bad mac `{}` for server {}",
                    s.mac.as_deref().unwrap_or(""),
                    label
                ))
            })?;
        let (ttl_secs, interval_secs, timeout_ms) = effective(&cfg.defaults, s, &label)?;
        let rcon = rcon_config(&cfg.defaults, s, &label)?;
        backends.push(Backend {
            ip,
            port: s.port,
            mac,
            label,
            ttl_ns: ttl_secs.saturating_mul(1_000_000_000),
            interval: Duration::from_secs(interval_secs),
            timeout: Duration::from_millis(timeout_ms),
            rcon,
        });
    }
    validate_backends(&backends, CACHE_MAX_ENTRIES)?;
    Ok((cfg, backends))
}

/// Fail fast on a config that cannot be honoured: duplicate `(ip, port)`
/// pairs (each maps to the same BPF cache key, so at least one entry is
/// redundant) or more instances than the BPF cache map can ever hold
/// (`CACHE_MAX_ENTRIES` is a compile-time map parameter).
pub fn validate_backends(backends: &[Backend], capacity: u32) -> Result<()> {
    let mut seen = HashSet::<(u32, u16)>::new();
    let mut dups = Vec::<String>::new();
    for b in backends {
        if !seen.insert((u32::from(b.ip), b.port)) {
            dups.push(b.label.clone());
        }
    }
    if !dups.is_empty() {
        return Err(Error::Bad(format!(
            "duplicate [[server]] (ip, port): {}; every instance needs a unique key",
            dups.join(", ")
        )));
    }
    if backends.len() > capacity as usize {
        return Err(Error::Bad(format!(
            "{} instances configured, but the BPF cache map holds at most {} \
             (a2s_protocol::CACHE_MAX_ENTRIES); trim [[server]] entries or \
             rebuild with a larger capacity",
            backends.len(),
            capacity
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Challenge dance + fragment reassembly (daemon variant)
// ---------------------------------------------------------------------------

/// One fetched query response.
pub struct DanceResult {
    /// Challenge the payload was fetched with; `None` if the server answered
    /// the unchallenged request directly.
    pub challenge: Option<u32>,
    pub payload: Vec<u8>,
}

/// What a refresh cycle learned about a backend.
#[derive(Debug, Default)]
pub struct RefreshData {
    /// Newest challenge observed (PLAYER result preferred: it ran last).
    pub challenge: Option<u32>,
    pub info: Option<Vec<u8>>,
    pub player: Option<Vec<u8>>,
}

/// Run one request/challenge/fragment exchange until the expected response
/// type arrives. `first` is the initial request; `rechallenge` rebuilds it
/// carrying the given challenge.
fn dance(
    sock: &UdpSocket,
    target: SocketAddr,
    first: Vec<u8>,
    rechallenge: &dyn Fn(u32) -> Vec<u8>,
    expect: u8,
) -> Result<DanceResult> {
    let mut reasm = Reassembler::new();
    let mut challenge = None;
    let mut rechallenges = 0u32;

    sock.send_to(&first, target)?;
    loop {
        let mut buf = vec![0u8; MAX_DGRAM];
        let n = match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                if from != target {
                    continue;
                }
                n
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                return Err(Error::Bad("no response (timeout)".into()));
            }
            Err(e) => return Err(e.into()),
        };
        buf.truncate(n);
        let d = buf.as_slice();

        if is_fragment(d) {
            reasm
                .push(d)
                .map_err(|e| Error::Bad(format!("fragment: {e:?}")))?;
            if reasm.is_complete() {
                let payload = reasm.reassembled().unwrap().to_vec();
                return Ok(DanceResult { challenge, payload });
            }
            continue;
        }

        match response_type(d) {
            Some(TYPE_CHALLENGE) if d.len() >= 9 => {
                rechallenges += 1;
                if rechallenges > MAX_RECHALLENGE {
                    return Err(Error::Bad("too many challenges; aborting".into()));
                }
                let ch = u32::from_le_bytes([d[5], d[6], d[7], d[8]]);
                challenge = Some(ch);
                sock.send_to(&rechallenge(ch), target)?;
            }
            Some(t) if t == expect => {
                return Ok(DanceResult {
                    challenge,
                    payload: d.to_vec(),
                });
            }
            Some(t) => {
                return Err(Error::Bad(format!("unexpected response type {t:#04x}")));
            }
            None => return Err(Error::Bad("malformed response (bad magic)".into())),
        }
    }
}

fn bad(e: a2s_protocol::Error) -> Error {
    Error::Bad(format!("protocol: {e:?}"))
}

/// Keep a fetched payload only if it is a well-formed, cacheable response.
fn validated(payload: Vec<u8>, expect: u8, what: &str, label: &str) -> Option<Vec<u8>> {
    if response_type(&payload) != Some(expect) {
        log::warn!("[{label}] {what}: bad magic/type, not caching");
        return None;
    }
    if payload.len() > MAX_PAYLOAD {
        log::warn!(
            "[{label}] {what}: {} B exceeds {MAX_PAYLOAD} B, not caching",
            payload.len()
        );
        return None;
    }
    Some(payload)
}

/// Query INFO and PLAYER on an already-bound socket with the read timeout
/// set. A failed PLAYER still yields the INFO half (partial merge); a failed
/// INFO fails the cycle since no challenge is known.
pub fn refresh_once(sock: &UdpSocket, target: SocketAddrV4, label: &str) -> Result<RefreshData> {
    let target_sa = SocketAddr::V4(target);

    let mut first = [0u8; 33];
    let n = build_info_request(&mut first).map_err(bad)?;
    let info = dance(
        sock,
        target_sa,
        first[..n].to_vec(),
        &|ch| {
            let mut b = [0u8; 33];
            build_info_request_challenged(&mut b, ch)
                .map(|m| b[..m].to_vec())
                .unwrap()
        },
        TYPE_INFO_RESP,
    )?;

    let mut preq = [0u8; 9];
    let m = build_player_request(&mut preq, info.challenge.unwrap_or(NO_CHALLENGE)).map_err(bad)?;
    let player = match dance(
        sock,
        target_sa,
        preq[..m].to_vec(),
        &|ch| {
            let mut b = [0u8; 9];
            build_player_request(&mut b, ch)
                .map(|m| b[..m].to_vec())
                .unwrap()
        },
        TYPE_PLAYER_RESP,
    ) {
        Ok(p) => Some(p),
        Err(e) => {
            log::warn!("[{label}] PLAYER refresh failed ({e}); keeping old entry");
            None
        }
    };
    // Newest challenge wins (PLAYER ran last); the payloads themselves carry
    // no challenge bytes, so both stay servable under it.
    let challenge = player.as_ref().and_then(|p| p.challenge).or(info.challenge);

    Ok(RefreshData {
        challenge,
        info: validated(info.payload, TYPE_INFO_RESP, "INFO", label),
        player: player.and_then(|p| validated(p.payload, TYPE_PLAYER_RESP, "PLAYER", label)),
    })
}

/// Merge a refresh into the previous entry. Successful halves replace the
/// cached bytes (tails zeroed — BPF checksums the payload view rounded up to
/// a 4-byte multiple); failed halves keep their old bytes. `ttl_ns` is the
/// per-instance freshness window (BPF falls back to the global TTL when an
/// entry has never been refreshed and still carries 0).
pub fn merge_entry(old: &CacheEntry, data: &RefreshData, now: u64, ttl_ns: u64) -> CacheEntry {
    let mut e = *old;
    if let Some(ch) = data.challenge {
        e.challenge = ch;
        e.ts_challenge = now;
    }
    if let Some(info) = &data.info {
        e.info.fill(0);
        e.info[..info.len()].copy_from_slice(info);
        e.info_len = info.len() as u16;
        e.ts_info = now;
    }
    if let Some(player) = &data.player {
        e.player.fill(0);
        e.player[..player.len()].copy_from_slice(player);
        e.player_len = player.len() as u16;
        e.ts_player = now;
    }
    e.ttl_ns = ttl_ns;
    e
}

// ---------------------------------------------------------------------------
// Map handling
// ---------------------------------------------------------------------------

/// Open a pinned map, retrying with backoff until it appears or we are asked
/// to shut down (covers `serve` starting before `attach`).
fn open_pinned(pin_dir: &Path, name: &str) -> Result<MapData> {
    let mut wait = Duration::from_millis(200);
    loop {
        match MapData::from_pin(bpf::pin_path(pin_dir, name)) {
            Ok(m) => return Ok(m),
            Err(e) => {
                if SHUTDOWN.load(Ordering::SeqCst) {
                    return Err(Error::Bad("shutting down".into()));
                }
                log::warn!(
                    "cannot open {}: {e}; retrying in {} ms",
                    bpf::pin_path(pin_dir, name).display(),
                    wait.as_millis()
                );
                if sleep_shutdown(wait) {
                    return Err(Error::Bad("shutting down".into()));
                }
                wait = (wait * 2).min(Duration::from_secs(5));
            }
        }
    }
}

fn open_cache(pin_dir: &Path) -> Result<HashMap<MapData, u64, CacheEntry>> {
    let data = open_pinned(pin_dir, bpf::MAP_CACHE)?;
    Ok(Map::from_map_data(data)?.try_into()?)
}

/// Write the global [`Config`] from the daemon config, preserving the
/// attach-time egress interface/MAC unless the backend list overrides the
/// MAC.
fn write_config(pin_dir: &Path, cfg: &FileConfig, backends: &[Backend]) -> Result<()> {
    let data = open_pinned(pin_dir, bpf::MAP_CONFIG)?;
    let mut array: Array<MapData, Config> = Map::from_map_data(data)?.try_into()?;
    let zero = 0u32;
    let old: Config = array.get(&zero, 0).unwrap_or_default();
    let d = cfg.defaults;

    let mut mac = old.backend_mac;
    let mut mac_from = None;
    for b in backends {
        if let Some(m) = b.mac {
            if mac_from.is_none() {
                mac = m;
                mac_from = Some(b.label.clone());
            } else if m != mac {
                log::warn!(
                    "[{}] mac differs from [{}]; BPF holds a single global MAC, ignoring",
                    b.label,
                    mac_from.as_deref().unwrap_or("")
                );
            }
        }
    }
    if let Some(src) = mac_from {
        log::info!("using backend_mac from [{src}] for synthesized replies");
    }

    let new = Config {
        enabled: 1,
        ifindex_out: old.ifindex_out,
        ttl_ns: d.ttl_secs.saturating_mul(1_000_000_000),
        max_payload: MAX_PAYLOAD as u32,
        // Picked by `attach` from the interface topology; `Config::default`
        // would reset it to PEER, breaking reply delivery on real NICs.
        redirect_mode: old.redirect_mode,
        per_ip_capacity: d.per_ip_capacity,
        per_ip_refill_per_s: d.per_ip_refill_per_s,
        global_capacity: d.global_capacity,
        global_refill_per_s: d.global_refill_per_s,
        backend_mac: mac,
    };
    array.set(0, new, 0)?;
    if new.ifindex_out == 0 {
        log::warn!("config.ifindex_out is 0 (attach first?); replies cannot redirect yet");
    }
    log::info!(
        "config: ttl {}s, max_payload {MAX_PAYLOAD}B, per_ip {}/{}/s, global {}/{}/s",
        d.ttl_secs,
        d.per_ip_capacity,
        d.per_ip_refill_per_s,
        d.global_capacity,
        d.global_refill_per_s
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Threads + signals
// ---------------------------------------------------------------------------

/// Sleep `dur` in slices so shutdown is noticed promptly. Returns true when
/// shutdown was requested.
fn sleep_shutdown(dur: Duration) -> bool {
    let mut left = dur;
    while left > Duration::ZERO {
        let step = left.min(SLEEP_STEP);
        thread::sleep(step);
        if SHUTDOWN.load(Ordering::SeqCst) {
            return true;
        }
        left -= step;
    }
    false
}

/// Block SIGTERM/SIGINT process-wide (inherited by threads spawned later) so
/// delivery goes through the sigwait thread below instead of killing us.
fn block_signals() -> Result<()> {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            return Err(Error::Bad("pthread_sigmask failed".into()));
        }
    }
    Ok(())
}

fn spawn_signal_thread() -> thread::JoinHandle<()> {
    thread::spawn(|| unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        let mut sig = 0;
        libc::sigwait(&set, &mut sig);
        log::info!("received signal {sig}, shutting down");
        SHUTDOWN.store(true, Ordering::SeqCst);
    })
}

/// Unix time now (seconds); 0 if the clock is before the epoch.
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Refresh loop for one backend. Reopens the cache map on failure so a single
/// wedged backend (or map hiccup) never kills the daemon. The per-instance
/// TTL/interval/timeout come from `backend`, not the global defaults. Every
/// completed cycle records its outcome in the shared [`metrics`] state.
fn backend_loop(pin_dir: PathBuf, backend: Backend, states: metrics::BackendStates) {
    let key = cache_key(u32::from(backend.ip), backend.port);
    let timeout = backend.timeout;
    let interval = backend.interval;
    log::info!(
        "[{}] watching (ttl {}s, interval {}s)",
        backend.label,
        backend.ttl_ns / 1_000_000_000,
        interval.as_secs()
    );

    loop {
        if SHUTDOWN.load(Ordering::SeqCst) {
            break;
        }
        let mut cache = match open_cache(&pin_dir) {
            Ok(c) => c,
            Err(e) => {
                if SHUTDOWN.load(Ordering::SeqCst) {
                    break;
                }
                log::error!("[{}] bad {} map: {e}", backend.label, bpf::MAP_CACHE);
                if sleep_shutdown(interval) {
                    break;
                }
                continue;
            }
        };

        let started = Instant::now();
        let cycle = (|| -> Result<()> {
            let sock = UdpSocket::bind("0.0.0.0:0")?;
            sock.set_read_timeout(Some(timeout))?;
            let data = refresh_once(&sock, backend.addr(), &backend.label)?;
            if data.info.is_none() && data.player.is_none() {
                return Err(Error::Bad("no cacheable payload".into()));
            }
            let now = bpf::now_ns()?;
            let old = cache.get(&key, 0).unwrap_or_default();
            let entry = merge_entry(&old, &data, now, backend.ttl_ns);
            cache.insert(key, entry, 0)?;
            log::info!(
                "[{}] refreshed: challenge {} info={}B player={}B",
                backend.label,
                entry.challenge,
                entry.info_len,
                entry.player_len
            );
            Ok(())
        })();
        // Record the cycle in the shared metrics state (poisoned lock:
        // take ownership; the state is plain data, nothing is corrupted).
        {
            let mut guard = states.lock().unwrap_or_else(|p| p.into_inner());
            let s = guard.entry(backend.label.clone()).or_default();
            s.up = cycle.as_ref().is_ok();
            if s.up {
                s.refreshes_success += 1;
                s.last_success_unix = unix_now();
            } else {
                s.refreshes_failure += 1;
            }
            s.last_refresh = started.elapsed();
        }
        if let Err(e) = cycle {
            log::warn!(
                "[{}] refresh failed ({e}); retrying in {}s",
                backend.label,
                interval.as_secs()
            );
        }

        if sleep_shutdown(interval) {
            break;
        }
    }
    log::info!("[{}] stopped", backend.label);
}

/// Poll one backend's RCON `status` and refresh its connected players in
/// `PLAYER_MAP`. Runs alongside the A2S refresh loop for the same backend.
///
/// Each poll uses a fresh connection: a stale or half-dead TCP session can
/// never leave the allowlist unfreshed, and re-authenticating every few
/// seconds is cheap. Every IP seen in `status` gets its expiry pushed into
/// the future; IPs that disappear simply lapse after `player_ttl`, so we
/// never have to explicitly delete entries (and a transient RCON failure
/// does not drop legitimate players).
fn rcon_loop(pin_dir: PathBuf, backend: Backend, states: metrics::BackendStates) {
    let Some(rcfg) = backend.rcon.clone() else {
        return;
    };
    let label = backend.label.clone();
    let target = backend.addr();
    let timeout = backend.timeout;
    log::info!(
        "[{}] RCON polling every {}s (player ttl {}s)",
        label,
        rcfg.interval.as_secs(),
        rcfg.player_ttl.as_secs()
    );
    let mut first_success = true;

    loop {
        if SHUTDOWN.load(Ordering::SeqCst) {
            break;
        }

        let poll = (|| -> Result<Vec<Ipv4Addr>> {
            let mut conn = rcon::Rcon::connect(target, timeout)?;
            conn.authenticate(&rcfg.password)?;
            let status = conn.command("status")?;
            Ok(rcon::parse_status(&status))
        })();

        let mut ok = false;
        match poll {
            Ok(ips) => {
                let write = (|| -> Result<()> {
                    let mut map = bpf::open_player_map(&pin_dir)?;
                    let now = bpf::now_ns()?;
                    let expiry = now.saturating_add(rcfg.player_ttl.as_secs() * 1_000_000_000);
                    for ip in &ips {
                        // `to_bits()` is `u32::from_be_bytes(octets)` — the
                        // same host-order key the BPF program derives from
                        // the packet's source address.
                        map.insert(ip.to_bits(), expiry, 0)?;
                    }
                    Ok(())
                })();
                match write {
                    Ok(()) => {
                        ok = true;
                        if first_success {
                            log::info!(
                                "[{label}] RCON: first player list received ({} IP(s))",
                                ips.len()
                            );
                            first_success = false;
                        }
                        log::debug!("[{label}] RCON: {} player IP(s) refreshed", ips.len());
                    }
                    Err(e) => log::warn!("[{label}] cannot update PLAYER_MAP: {e}"),
                }
            }
            Err(e) => log::warn!("[{label}] RCON poll failed ({e}); keeping current allowlist"),
        }

        {
            let mut guard = states.lock().unwrap_or_else(|p| p.into_inner());
            let s = guard.entry(label.clone()).or_default();
            s.rcon_up = ok;
            if ok {
                s.rcon_last_success_unix = unix_now();
            }
        }

        if sleep_shutdown(rcfg.interval) {
            break;
        }
    }
    log::info!("[{label}] RCON polling stopped");
}

/// Run the refresh daemon until SIGTERM/SIGINT.
///
/// `metrics_listen` is the resolved `/metrics` listen address (the CLI
/// flag already wins over the config's `[metrics] listen`); `None` runs
/// without an endpoint.
pub fn serve(
    config_path: &Path,
    pin_dir_override: Option<&Path>,
    metrics_listen: Option<SocketAddr>,
) -> Result<()> {
    let (cfg, backends) = load_config(config_path)?;
    log::info!(
        "loaded {} ({} backends)",
        config_path.display(),
        backends.len()
    );

    block_signals()?;
    let _signals = spawn_signal_thread();

    let pin_dir = match pin_dir_override {
        Some(p) => p.to_path_buf(),
        None => cfg.bpf.pin_dir.clone(),
    };
    if let Err(e) = write_config(&pin_dir, &cfg, &backends) {
        if SHUTDOWN.load(Ordering::SeqCst) {
            log::info!("shutdown complete");
            return Ok(());
        }
        return Err(e);
    }

    // The CLI flag takes precedence over the config's [metrics] listen.
    let metrics_listen = match metrics_listen {
        Some(addr) => Some(addr),
        None => cfg
            .metrics
            .listen
            .as_deref()
            .map(|s| s.parse().map_err(|_| Error::Addr(s.to_string())))
            .transpose()?,
    };

    let states = metrics::new_backend_states();
    let mut handles = Vec::with_capacity(backends.len());
    for b in &backends {
        let backend_pin_dir = pin_dir.clone();
        let backend = b.clone();
        let backend_states = states.clone();
        handles.push(thread::spawn(move || {
            backend_loop(backend_pin_dir, backend, backend_states)
        }));
        if b.rcon.is_some() {
            let rcon_pin_dir = pin_dir.clone();
            let rcon_backend = b.clone();
            let rcon_states = states.clone();
            handles.push(thread::spawn(move || {
                rcon_loop(rcon_pin_dir, rcon_backend, rcon_states)
            }));
        }
    }

    if let Some(addr) = metrics_listen {
        // The updater thread owns the exporter for the process lifetime;
        // a bind failure logs inside start() and the daemon runs on
        // without metrics.
        metrics::start(addr, pin_dir.clone(), backends, states);
    }

    // Park the main thread until a signal arrives; the waiter sets SHUTDOWN
    // and backend loops (plus the map-open retry) notice it promptly.
    while !SHUTDOWN.load(Ordering::SeqCst) {
        thread::sleep(SLEEP_STEP);
    }
    log::info!("waiting for backends to stop");
    for h in handles {
        let _ = h.join();
    }
    log::info!("shutdown complete");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn load_str(raw: &str) -> Result<(FileConfig, Vec<Backend>)> {
        // Scratch files go to the workspace ./.tmp (never the source tree):
        // derive it from the crate location, independent of CWD/TMPDIR.
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.tmp/test-tmp");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!(
            "a2scache-test-{}-{}.toml",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        fs::write(&path, raw).unwrap();
        let r = load_config(&path);
        let _ = fs::remove_file(&path);
        r
    }

    const MINIMAL: &str = r#"
[[server]]
ip = "10.0.0.1"
port = 27015
"#;

    #[test]
    fn defaults_fill_in() {
        let (cfg, backends) = load_str(MINIMAL).unwrap();
        assert_eq!(backends.len(), 1);
        assert_eq!(backends[0].ip, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(backends[0].port, 27015);
        assert_eq!(backends[0].mac, None);
        // `[defaults]` fallbacks applied to the instance.
        assert_eq!(backends[0].ttl_ns, 30 * 1_000_000_000);
        assert_eq!(backends[0].interval, Duration::from_secs(10));
        assert_eq!(backends[0].timeout, Duration::from_millis(2000));
        assert_eq!(cfg.bpf.pin_dir, PathBuf::from(bpf::DEFAULT_PIN_DIR));
        let d = cfg.defaults;
        assert_eq!(d.ttl_secs, 30);
        assert_eq!(d.interval_secs, 10);
        assert_eq!(d.timeout_ms, 2000);
        assert_eq!(d.per_ip_capacity, 10_000);
        assert_eq!(d.per_ip_refill_per_s, 2_000);
        assert_eq!(d.global_capacity, 200_000);
        assert_eq!(d.global_refill_per_s, 50_000);
    }

    #[test]
    fn per_instance_overrides_apply() {
        let (cfg, backends) = load_str(
            r#"
[[server]]
ip = "10.0.0.1"
port = 27015

[[server]]
ip = "10.0.0.1"
port = 27016
ttl_secs = 5
interval_secs = 15
timeout_ms = 900
"#,
        )
        .unwrap();
        assert_eq!(backends[0].ttl_ns, 30 * 1_000_000_000); // default
        assert_eq!(backends[0].interval, Duration::from_secs(10));
        assert_eq!(backends[0].timeout, Duration::from_millis(2000));
        assert_eq!(backends[1].ttl_ns, 5 * 1_000_000_000); // overridden
        assert_eq!(backends[1].interval, Duration::from_secs(15));
        assert_eq!(backends[1].timeout, Duration::from_millis(900));
        assert_eq!(cfg.defaults.interval_secs, 10);
    }

    #[test]
    fn per_instance_overrides_respect_floors() {
        for raw in [
            "[[server]]\nip = \"10.0.0.1\"\nport = 27015\nttl_secs = 0\n",
            "[[server]]\nip = \"10.0.0.1\"\nport = 27015\ninterval_secs = 0\n",
            "[[server]]\nip = \"10.0.0.1\"\nport = 27015\ntimeout_ms = 50\n",
        ] {
            assert!(
                load_str(raw).is_err(),
                "accepted per-instance override below the floor: {raw}"
            );
        }
    }

    #[test]
    fn rcon_config_defaults_and_overrides() {
        let (cfg, backends) = load_str(
            r#"
[defaults]
rcon_interval_secs = 7
player_ttl_secs = 45

[[server]]
ip = "10.0.0.1"
port = 27015
rcon_password = "secret"

[[server]]
ip = "10.0.0.2"
port = 27015
rcon_password = "secret2"
rcon_interval_secs = 2
player_ttl_secs = 90

[[server]]
ip = "10.0.0.3"
port = 27015
"#,
        )
        .unwrap();
        assert_eq!(cfg.defaults.player_ttl_secs, 45);
        let r = backends[0].rcon.as_ref().expect("rcon enabled");
        assert_eq!(r.password, "secret");
        assert_eq!(r.interval, Duration::from_secs(7));
        assert_eq!(r.player_ttl, Duration::from_secs(45));
        let r = backends[1].rcon.as_ref().expect("rcon enabled");
        assert_eq!(r.interval, Duration::from_secs(2));
        assert_eq!(r.player_ttl, Duration::from_secs(90));
        assert!(backends[2].rcon.is_none(), "no password -> no polling");
    }

    #[test]
    fn rcon_disabled_by_default_and_floors_enforced() {
        let (_, backends) = load_str("[[server]]\nip=\"10.0.0.1\"\nport=27015\n").unwrap();
        assert!(backends[0].rcon.is_none());
        for raw in [
            "[[server]]\nip=\"10.0.0.1\"\nport=27015\nrcon_password=\"x\"\nrcon_interval_secs=0\n",
            "[[server]]\nip=\"10.0.0.1\"\nport=27015\nrcon_password=\"x\"\nplayer_ttl_secs=0\n",
        ] {
            assert!(load_str(raw).is_err(), "accepted bad RCON config: {raw}");
        }
    }

    #[test]
    fn rejects_duplicate_keys_and_overfull_config() {
        // Direct unit test of validate_backends with a tiny capacity, since
        // CACHE_MAX_ENTRIES itself is far too high to fill in a test.
        let backend = |ip: u32, port: u16| Backend {
            ip: Ipv4Addr::from(ip),
            port,
            mac: None,
            label: format!("{}:{port}", Ipv4Addr::from(ip)),
            ttl_ns: 1_000_000_000,
            interval: Duration::from_secs(1),
            timeout: Duration::from_millis(100),
            rcon: None,
        };
        validate_backends(&[backend(1, 1)], 2).unwrap();
        validate_backends(&[backend(1, 1), backend(1, 2)], 2).unwrap();

        let dup = backend(1, 1);
        let err = validate_backends(&[dup.clone(), dup], 8).unwrap_err();
        assert!(err.to_string().contains("duplicate [[server]]"), "{err}");

        let over = [backend(1, 1), backend(1, 2), backend(1, 3)];
        let err = validate_backends(&over, 2).unwrap_err();
        assert!(
            err.to_string().contains("cache map holds at most 2"),
            "{err}"
        );
    }

    #[test]
    fn full_config_parses() {
        let (cfg, backends) = load_str(
            r#"
[bpf]
pin_dir = "/tmp/pins"

[defaults]
ttl_secs = 60
interval_secs = 5
timeout_ms = 500
per_ip_capacity = 1
per_ip_refill_per_s = 2
global_capacity = 3
global_refill_per_s = 4

[[server]]
ip = "192.168.1.10"
port = 27015
mac = "AA:bb:CC:dd:EE:ff"

[[server]]
ip = "192.168.1.11"
port = 27016
"#,
        )
        .unwrap();
        assert_eq!(cfg.bpf.pin_dir, PathBuf::from("/tmp/pins"));
        assert_eq!(cfg.defaults.ttl_secs, 60);
        assert_eq!(backends.len(), 2);
        assert_eq!(backends[0].mac, Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]));
        assert_eq!(backends[1].mac, None);
    }

    #[test]
    fn rejects_bad_servers() {
        for raw in [
            // No backends at all.
            "[defaults]\nttl_secs = 30\n",
            // Hostname instead of IPv4.
            "[[server]]\nip = \"example.com\"\nport = 27015\n",
            // IPv6 is not served by the BPF program.
            "[[server]]\nip = \"::1\"\nport = 27015\n",
            // Malformed MAC.
            "[[server]]\nip = \"10.0.0.1\"\nport = 27015\nmac = \"not-a-mac\"\n",
            "[[server]]\nip = \"10.0.0.1\"\nport = 27015\nmac = \"aa:bb:cc:dd:ee:ff:00\"\n",
            // Timing floors.
            "[[server]]\nip = \"10.0.0.1\"\nport = 27015\n[defaults]\nttl_secs = 0\n",
            "[[server]]\nip = \"10.0.0.1\"\nport = 27015\n[defaults]\ninterval_secs = 0\n",
            "[[server]]\nip = \"10.0.0.1\"\nport = 27015\n[defaults]\ntimeout_ms = 50\n",
        ] {
            assert!(load_str(raw).is_err(), "accepted bad config: {raw}");
        }
    }

    #[test]
    fn cache_key_matches_bpf_byte_order() {
        // BPF decodes the IPv4 header with u32::from_be_bytes over the wire
        // octets; the daemon must pack the same numeric value.
        let ip = Ipv4Addr::new(192, 168, 1, 100);
        assert_eq!(u32::from(ip), 0xC0A8_0164);
        let (back, _) = cache_key_parts_for_test();
        assert_eq!(back, cache_key(0xC0A8_0164, 27015));
    }

    fn cache_key_parts_for_test() -> (u64, SocketAddrV4) {
        let b = Backend {
            ip: Ipv4Addr::new(192, 168, 1, 100),
            port: 27015,
            mac: None,
            label: "x".into(),
            ttl_ns: 30 * 1_000_000_000,
            interval: Duration::from_secs(10),
            timeout: Duration::from_millis(2000),
            rcon: None,
        };
        (cache_key(u32::from(b.ip), b.port), b.addr())
    }
}
