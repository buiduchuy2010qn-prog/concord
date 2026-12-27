use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::time::{Duration, Instant};

use concord_common::sync::lock;
use concord_platform::decoy::DecoyDrop;

const TTL_LIFETIME: Duration = Duration::from_secs(6 * 3600);
const TTL_RETRY: Duration = Duration::from_secs(30);
const TTL_NEAREST: i32 = 4;
const TTL_MARGIN: i32 = 2;
const TTL_MAX_MARGIN: i32 = 8;
const TTL_FAIL_LIMIT: u32 = 2;
const TTL_STRIKE_LIMIT: u32 = 2;
const TTL_WAIT: Duration = Duration::from_secs(4);

#[derive(Default)]
struct Inflight {
    done: Mutex<bool>,
    cvar: Condvar,
}

impl Inflight {
    fn finish(&self) {
        let mut done = lock(&self.done);
        *done = true;
        self.cvar.notify_all();
    }

    fn wait(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut done = lock(&self.done);
        while !*done {
            let remain = deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                return;
            }
            let Ok((next, _)) = self.cvar.wait_timeout(done, remain) else {
                return;
            };
            done = next;
        }
    }
}

struct TtlEntry {
    hop: i32,
    margin: i32,
    max_margin_reaches: u32,
    fails: u32,
    strikes: u32,
    struck: bool,
    guessed: bool,
    bad: [bool; DecoyDrop::KIND_COUNT],
    gone: [bool; DecoyDrop::KIND_COUNT],
    at: Instant,
    until: Instant,
    busy: Option<Arc<Inflight>>,
}

impl TtlEntry {
    fn ttl(&self) -> u8 {
        if self.hop < TTL_NEAREST || self.hop - self.margin < 1 {
            return 0;
        }
        u8::try_from(self.hop - self.margin).unwrap_or(0)
    }
}

struct NetHop {
    hop: i32,
    at: Instant,
}

struct CacheState {
    entries: HashMap<String, TtlEntry>,
    nets: HashMap<String, NetHop>,
}

enum MeasureStep {
    Ready(u8),
    Wait(Arc<Inflight>),
    Probe(Arc<Inflight>),
}

pub(crate) struct TtlCache {
    state: Mutex<CacheState>,
    wait: Duration,
}

pub(crate) static GLOBAL_TTLS: LazyLock<TtlCache> = LazyLock::new(|| TtlCache::new(TTL_WAIT));

pub(crate) fn ttl_key(local: SocketAddr, remote: SocketAddr) -> String {
    format!("{}>{}", local.ip(), remote.ip())
}

fn net_of(key: &str) -> String {
    let (local, server) = key.split_once('>').unwrap_or(("", key));
    let Ok(ip) = server.parse::<IpAddr>() else {
        return String::new();
    };
    let remote_net = match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let [a, b, c, ..] = v6.segments();
            format!("{a:x}:{b:x}:{c:x}::/48")
        }
    };
    if local.is_empty() {
        remote_net
    } else {
        format!("{local}>{remote_net}")
    }
}

impl TtlCache {
    pub(crate) fn new(wait: Duration) -> Self {
        Self {
            state: Mutex::new(CacheState {
                entries: HashMap::new(),
                nets: HashMap::new(),
            }),
            wait,
        }
    }

    pub(crate) fn clear(&self) {
        let mut state = lock(&self.state);
        state.entries.clear();
        state.nets.clear();
    }

    fn prune(state: &mut CacheState, now: Instant) {
        state.entries.retain(|_, e| {
            e.busy.is_some() || now.saturating_duration_since(e.at) <= TTL_LIFETIME * 2
        });
        state
            .nets
            .retain(|_, h| now.saturating_duration_since(h.at) <= TTL_LIFETIME);
    }

    fn begin_measure(&self, key: &str, network: &str, now: Instant) -> MeasureStep {
        let mut state = lock(&self.state);
        if let Some(prev) = state.entries.get(key) {
            if let Some(busy) = &prev.busy {
                return MeasureStep::Wait(Arc::clone(busy));
            }
            if now <= prev.until {
                return MeasureStep::Ready(prev.ttl());
            }
        }
        let mut margin = TTL_MARGIN;
        let mut max_margin_reaches = 0;
        let mut strikes = 0;
        let mut bad = [false; DecoyDrop::KIND_COUNT];
        let mut gone = [false; DecoyDrop::KIND_COUNT];
        let existed = state.entries.contains_key(key);
        if let Some(prev) = state.entries.get(key) {
            margin = prev.margin;
            if now.saturating_duration_since(prev.at) < TTL_LIFETIME {
                bad = prev.bad;
                gone = prev.gone;
                strikes = prev.strikes;
                max_margin_reaches = prev.max_margin_reaches;
            }
        }
        Self::prune(&mut state, now);
        if !existed
            && !network.is_empty()
            && let Some(h) = state.nets.get(network)
        {
            let entry = TtlEntry {
                hop: h.hop,
                margin: TTL_MARGIN,
                max_margin_reaches: 0,
                fails: 0,
                strikes: 0,
                struck: false,
                guessed: true,
                bad: [false; DecoyDrop::KIND_COUNT],
                gone: [false; DecoyDrop::KIND_COUNT],
                at: now,
                until: now + TTL_LIFETIME,
                busy: None,
            };
            let ttl = entry.ttl();
            state.entries.insert(key.to_string(), entry);
            return MeasureStep::Ready(ttl);
        }
        let inflight = Arc::new(Inflight::default());
        state.entries.insert(
            key.to_string(),
            TtlEntry {
                hop: 0,
                margin,
                max_margin_reaches,
                fails: 0,
                strikes,
                struck: false,
                guessed: false,
                bad,
                gone,
                at: now,
                until: now,
                busy: Some(Arc::clone(&inflight)),
            },
        );
        MeasureStep::Probe(inflight)
    }

    fn finish_measure(&self, key: &str, network: String, hop: i32, inflight: &Inflight) -> u8 {
        let finished = Instant::now();
        let ttl = {
            let mut state = lock(&self.state);
            let ttl = if let Some(e) = state.entries.get_mut(key) {
                e.hop = hop.max(0);
                e.at = finished;
                e.until = if hop < 0 {
                    finished
                } else if hop == 0 {
                    finished + TTL_RETRY
                } else {
                    finished + TTL_LIFETIME
                };
                e.busy = None;
                e.ttl()
            } else {
                0
            };
            if hop > 0 && !network.is_empty() {
                state.nets.insert(network, NetHop { hop, at: finished });
            }
            ttl
        };
        inflight.finish();
        ttl
    }

    pub(crate) fn decoy_ttl(&self, key: &str, now: Instant, measure: impl FnOnce() -> i32) -> u8 {
        let network = net_of(key);
        match self.begin_measure(key, &network, now) {
            MeasureStep::Ready(ttl) => ttl,
            MeasureStep::Wait(busy) => {
                busy.wait(self.wait);
                let state = lock(&self.state);
                state.entries.get(key).map_or(0, TtlEntry::ttl)
            }
            MeasureStep::Probe(inflight) => {
                let hop = measure();
                self.finish_measure(key, network, hop, &inflight)
            }
        }
    }

    pub(crate) fn works(&self, key: &str, kind: usize) -> bool {
        let state = lock(&self.state);
        let Some(e) = state.entries.get(key) else {
            return true;
        };
        let bad = e.bad.get(kind).copied().unwrap_or(false);
        let gone = e.gone.get(kind).copied().unwrap_or(false);
        !bad && !gone
    }

    pub(crate) fn reached(&self, key: &str, drop: DecoyDrop) {
        let mut state = lock(&self.state);
        let Some(e) = state.entries.get_mut(key).filter(|e| e.busy.is_none()) else {
            return;
        };
        match drop {
            DecoyDrop::Ttl(ttl) => {
                if e.ttl() > 0 {
                    let cap = TTL_MAX_MARGIN.min(e.hop - 1);
                    if e.margin >= cap {
                        e.max_margin_reaches = e.max_margin_reaches.saturating_add(1);
                        if e.max_margin_reaches == 1 {
                            e.margin = TTL_MARGIN;
                            e.until = e.at.checked_sub(Duration::from_secs(1)).unwrap_or(e.at);
                        } else {
                            e.bad[DecoyDrop::KIND_TTL] = true;
                        }
                    } else {
                        let bump = (e.hop - i32::from(ttl) + 1).min(cap);
                        e.margin = e.margin.max(bump);
                    }
                }
            }
            other => {
                if let Some(slot) = e.bad.get_mut(other.kind_index()) {
                    *slot = true;
                }
            }
        }
    }

    pub(crate) fn failed(&self, key: &str, drop: DecoyDrop) {
        let mut state = lock(&self.state);
        let Some(e) = state.entries.get_mut(key).filter(|e| e.busy.is_none()) else {
            return;
        };
        if let DecoyDrop::Ttl(ttl) = drop
            && ttl != e.ttl()
        {
            return;
        }
        e.fails = e.fails.saturating_add(1);
        if e.fails < TTL_FAIL_LIMIT {
            return;
        }
        e.fails = 0;
        if let DecoyDrop::Ttl(_) = drop {
            if e.struck {
                return;
            }
            e.struck = true;
            e.margin = (e.margin - 1).max(TTL_MARGIN);
            if e.guessed {
                e.until = e.at.checked_sub(Duration::from_secs(1)).unwrap_or(e.at);
            } else {
                let retry = e.at + TTL_RETRY;
                if retry < e.until {
                    e.until = retry;
                }
            }
            e.strikes = e.strikes.saturating_add(1);
            if e.strikes < TTL_STRIKE_LIMIT {
                return;
            }
            e.strikes = 0;
        }
        if let Some(slot) = e.gone.get_mut(drop.kind_index()) {
            *slot = true;
        }
        tracing::warn!("decoy222: no answer after decoys with {drop:?}, trying another drop");
    }

    pub(crate) fn worked(&self, key: &str) {
        let mut state = lock(&self.state);
        if let Some(e) = state.entries.get_mut(key).filter(|e| e.busy.is_none()) {
            e.fails = 0;
            e.strikes = 0;
            e.max_margin_reaches = 0;
        }
    }

    pub(crate) fn forgive(&self, key: &str) {
        let mut state = lock(&self.state);
        if let Some(e) = state.entries.get_mut(key) {
            e.gone = [false; DecoyDrop::KIND_COUNT];
            e.strikes = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_cache_guesses_neighbour_adjusts_margin_and_cycles_drops() {
        let cache = TtlCache::new(Duration::from_millis(500));
        let now = Instant::now();
        let k1 = "10.0.0.1>198.51.100.10";
        let k2 = "10.0.0.1>198.51.100.20";

        let t1 = cache.decoy_ttl(k1, now, || 10);
        assert_eq!(t1, 8);
        // Neighbour in same /24 reuses hop 10 without calling measure.
        let t2 = cache.decoy_ttl(k2, now, || panic!("should reuse neighbour"));
        assert_eq!(t2, 8);

        cache.reached(k1, DecoyDrop::Ttl(8));
        assert_eq!(cache.decoy_ttl(k1, now, || 10), 7);

        // Two failed bursts give up ttl drop after second measurement strikes.
        cache.failed(k1, DecoyDrop::Ttl(7));
        assert!(cache.works(k1, DecoyDrop::KIND_TTL));
        cache.failed(k1, DecoyDrop::Ttl(7));
        assert!(cache.works(k1, DecoyDrop::KIND_TTL));
        // Re-measure after retry window expires, strike again -> ttl marked gone.
        let later = now + Duration::from_secs(60);
        let t3 = cache.decoy_ttl(k1, later, || 10);
        assert_eq!(t3, 8);
        cache.failed(k1, DecoyDrop::Ttl(8));
        cache.failed(k1, DecoyDrop::Ttl(8));
        assert!(!cache.works(k1, DecoyDrop::KIND_TTL));
        cache.forgive(k1);
        assert!(cache.works(k1, DecoyDrop::KIND_TTL));
    }

    #[test]
    fn ttl_cache_isolates_local_networks_and_escapes_max_margin_lockout() {
        let cache = TtlCache::new(Duration::from_millis(500));
        let now = Instant::now();
        let wifi = "192.168.1.5>198.51.100.10";
        let cellular = "10.20.30.40>198.51.100.10";

        assert_eq!(cache.decoy_ttl(wifi, now, || 30), 28);
        // Different local interface must NOT inherit stale Wi-Fi hop guess.
        assert_eq!(cache.decoy_ttl(cellular, now, || 12), 10);

        // Repeated reached() past TTL_MAX_MARGIN triggers re-probe instead of 6h lockout,
        // and if re-probe still reaches at max margin it marks TTL bad for fallback.
        for _ in TTL_MARGIN..=TTL_MAX_MARGIN {
            let ttl = cache.decoy_ttl(wifi, now, || panic!("should not re-probe early"));
            cache.reached(wifi, DecoyDrop::Ttl(ttl));
        }
        // Entry expired -> re-probes fresh hop (14 -> ttl 12).
        assert_eq!(cache.decoy_ttl(wifi, now, || 14), 12);
        // Push re-probed entry to max margin again -> marks KIND_TTL bad.
        for _ in TTL_MARGIN..=TTL_MAX_MARGIN {
            let ttl = cache.decoy_ttl(wifi, now, || panic!("should not re-probe twice"));
            cache.reached(wifi, DecoyDrop::Ttl(ttl));
        }
        assert!(!cache.works(wifi, DecoyDrop::KIND_TTL));
    }

    #[test]
    fn bad_flags_expire_after_ttl_lifetime_and_clear_empties_entries_and_nets() {
        let cache = TtlCache::new(Duration::from_millis(500));
        let now = Instant::now();
        let key = "192.168.1.5>198.51.100.10";
        let neighbour = "192.168.1.5>198.51.100.20";

        assert_eq!(cache.decoy_ttl(key, now, || 12), 10);
        for _ in TTL_MARGIN..=TTL_MAX_MARGIN {
            let ttl = cache.decoy_ttl(key, now, || panic!("should not re-probe early"));
            cache.reached(key, DecoyDrop::Ttl(ttl));
        }
        assert_eq!(cache.decoy_ttl(key, now, || 12), 10);
        for _ in TTL_MARGIN..=TTL_MAX_MARGIN {
            let ttl = cache.decoy_ttl(key, now, || panic!("should not re-probe twice"));
            cache.reached(key, DecoyDrop::Ttl(ttl));
        }
        assert!(!cache.works(key, DecoyDrop::KIND_TTL));

        // After TTL_LIFETIME, bad[KIND_TTL] must expire cleanly on re-measure.
        let expired = now + TTL_LIFETIME + Duration::from_secs(1);
        assert!(cache.decoy_ttl(key, expired, || 12) > 0);
        assert!(cache.works(key, DecoyDrop::KIND_TTL));

        // clear() must remove both entries and cached subnet hop guesses.
        cache.clear();
        {
            let state = lock(&cache.state);
            assert!(state.entries.is_empty());
            assert!(state.nets.is_empty());
        }
        assert_eq!(cache.decoy_ttl(neighbour, expired, || 20), 18);
    }
}
