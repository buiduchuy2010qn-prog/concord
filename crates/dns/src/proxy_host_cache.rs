use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use concord_common::addr::unmap;
use concord_common::sync::lock;
use concord_common::{IpVersion, LookupIps, Tasks};
use concord_platform::HomeDir;
use hickory_proto::op::Message;

const CACHE_FILENAME: &str = "proxy_host_cache.json";
const MAX_CACHE_ENTRIES: usize = 512;

const NON_PUBLIC_SUFFIXES: &[&str] = &[
    ".local",
    ".lan",
    ".localhost",
    ".test",
    ".invalid",
    ".internal",
    ".home",
    ".arpa",
    ".example",
];

pub(crate) fn normalize_host_key(host: &str) -> String {
    host.trim()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_owned()
}

pub(crate) fn is_public_domain_host(host: &str) -> bool {
    let key = normalize_host_key(host);
    if key.is_empty() {
        return false;
    }
    let bare = key.trim_matches(['[', ']']);
    if bare.parse::<IpAddr>().is_ok() {
        return false;
    }
    if !key.contains('.') {
        return false;
    }
    !NON_PUBLIC_SUFFIXES
        .iter()
        .any(|suffix| key.ends_with(suffix))
}

pub(crate) fn is_usable_public_ip(ip: IpAddr) -> bool {
    match unmap(ip) {
        IpAddr::V4(v4) => {
            if v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
            {
                return false;
            }
            let [a, b, _, _] = v4.octets();
            let is_this_network = a == 0;
            let is_cgnat = a == 100 && (b & 0xc0) == 64;
            let is_fake_ip = a == 198 && (b == 18 || b == 19);
            let is_reserved = a >= 240;
            !(is_this_network || is_cgnat || is_fake_ip || is_reserved)
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let [s0, s1, s2, s3, s4, s5, _, _] = v6.segments();
            let is_unique_local = (s0 & 0xfe00) == 0xfc00;
            let is_link_local = (s0 & 0xffc0) == 0xfe80;
            let is_nat64_well_known = (s0, s1, s2, s3, s4, s5) == (0x0064, 0xff9b, 0, 0, 0, 0);
            let is_nat64_local = (s0, s1, s2) == (0x0064, 0xff9b, 0x0001);
            let is_discard = (s0, s1, s2, s3) == (0x0100, 0, 0, 0);
            let is_documentation = (s0, s1) == (0x2001, 0x0db8);
            !(is_unique_local
                || is_link_local
                || is_nat64_well_known
                || is_nat64_local
                || is_discard
                || is_documentation)
        }
    }
}

/// Returns `true` when `domain` is a public hostname and `msg` carries A/AAAA answers where every
/// single record fails [`is_usable_public_ip`] or matches `is_fake_ip`, so [`crate::resolver::Group`]
/// never caches or serves that poisoned answer for proxy server dials.
pub(crate) fn is_poisoned_proxy_message(
    domain: &str,
    msg: &Message,
    is_fake_ip: impl Fn(IpAddr) -> bool,
) -> bool {
    if !is_public_domain_host(domain) {
        return false;
    }
    let mut has_ip = false;
    for raw in crate::msg::ips_in(msg) {
        let ip = unmap(raw);
        has_ip = true;
        if is_usable_public_ip(ip) && !is_fake_ip(ip) {
            return false;
        }
    }
    has_ip
}

pub(crate) fn filter_lookup(host: &str, found: LookupIps) -> LookupIps {
    if !is_public_domain_host(host) {
        return LookupIps {
            v4: found.v4.into_iter().map(unmap).collect(),
            v6: found.v6.into_iter().map(unmap).collect(),
        };
    }
    let mut seen = HashSet::with_capacity(found.v4.len() + found.v6.len());
    let mut v4 = Vec::with_capacity(found.v4.len());
    let mut v6 = Vec::with_capacity(found.v6.len());
    for raw in found.v4.into_iter().chain(found.v6) {
        let ip = unmap(raw);
        if !is_usable_public_ip(ip) || !seen.insert(ip) {
            continue;
        }
        if ip.is_ipv4() {
            v4.push(ip);
        } else {
            v6.push(ip);
        }
    }
    LookupIps { v4, v6 }
}

#[derive(Clone, Debug)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    updated_at_ms: u64,
    last_used_seq: u64,
}

#[derive(Default)]
struct CacheState {
    v4: HashMap<String, CacheEntry>,
    v6: HashMap<String, CacheEntry>,
    seq: u64,
    dirty_version: u64,
    persisted_version: u64,
    home: Option<Arc<HomeDir>>,
}

impl CacheState {
    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn snapshot_json(&self) -> String {
        let mut combined: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for (host, entry) in &self.v4 {
            let list = combined.entry(host.as_str()).or_default();
            for ip in &entry.ips {
                list.push(ip.to_string());
            }
        }
        for (host, entry) in &self.v6 {
            let list = combined.entry(host.as_str()).or_default();
            for ip in &entry.ips {
                list.push(ip.to_string());
            }
        }
        encode_cache_json(&combined)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn evict_lru(map: &mut HashMap<String, CacheEntry>) {
    if map.len() < MAX_CACHE_ENTRIES {
        return;
    }
    let oldest = map
        .iter()
        .min_by_key(|(_, entry)| entry.last_used_seq)
        .map(|(key, _)| key.clone());
    if let Some(key) = oldest {
        map.remove(&key);
    }
}

fn upsert(map: &mut HashMap<String, CacheEntry>, key: &str, ips: &[IpAddr], seq: u64) -> bool {
    if ips.is_empty() {
        return false;
    }
    let now = now_ms();
    if let Some(existing) = map.get_mut(key) {
        let changed = existing.ips.as_slice() != ips;
        if changed {
            existing.ips = ips.to_vec();
        }
        existing.updated_at_ms = now;
        existing.last_used_seq = seq;
        return changed;
    }
    evict_lru(map);
    map.insert(
        key.to_owned(),
        CacheEntry {
            ips: ips.to_vec(),
            updated_at_ms: now,
            last_used_seq: seq,
        },
    );
    true
}

/// Thread-safe LRU cache of last-known-good public proxy server IPs, optionally persisted as
/// `proxy_host_cache.json` under the core's home directory.
#[derive(Default)]
pub(crate) struct ProxyHostCache {
    state: Mutex<CacheState>,
    persist_lock: Mutex<()>,
}

impl ProxyHostCache {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn attach_home(&self, home: Arc<HomeDir>) {
        {
            let state = lock(&self.state);
            if state
                .home
                .as_ref()
                .is_some_and(|existing| existing.root() == home.root())
            {
                return;
            }
        }
        let loaded = home
            .read(CACHE_FILENAME)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .map(|text| decode_cache_json(&text))
            .unwrap_or_default();
        let mut state = lock(&self.state);
        if state
            .home
            .as_ref()
            .is_some_and(|existing| existing.root() == home.root())
        {
            return;
        }
        for (host, ips) in loaded {
            let key = normalize_host_key(&host);
            if !is_public_domain_host(&key) {
                continue;
            }
            let filtered = filter_lookup(
                &key,
                LookupIps {
                    v4: ips.iter().copied().filter(IpAddr::is_ipv4).collect(),
                    v6: ips.iter().copied().filter(IpAddr::is_ipv6).collect(),
                },
            );
            if !filtered.v4.is_empty() && !state.v4.contains_key(&key) {
                let seq = state.next_seq();
                let _ = upsert(&mut state.v4, &key, &filtered.v4, seq);
            }
            if !filtered.v6.is_empty() && !state.v6.contains_key(&key) {
                let seq = state.next_seq();
                let _ = upsert(&mut state.v6, &key, &filtered.v6, seq);
            }
        }
        state.home = Some(home);
    }

    pub(crate) fn record(self: &Arc<Self>, host: &str, found: &LookupIps, tasks: Option<&Tasks>) {
        let key = normalize_host_key(host);
        if !is_public_domain_host(&key) || (found.v4.is_empty() && found.v6.is_empty()) {
            return;
        }
        // Only update families that actually resolved public IPs: do not evict cached v6 when an
        // AAAA query missed `ipv6-timeout` (or one family was poisoned), nor evict v4 on v6-only.
        let should_persist = {
            let mut state = lock(&self.state);
            let mut changed = false;
            if !found.v4.is_empty() {
                let seq = state.next_seq();
                changed |= upsert(&mut state.v4, &key, &found.v4, seq);
            }
            if !found.v6.is_empty() {
                let seq = state.next_seq();
                changed |= upsert(&mut state.v6, &key, &found.v6, seq);
            }
            if changed {
                state.dirty_version = state.dirty_version.saturating_add(1);
                state.home.is_some()
            } else {
                false
            }
        };
        if should_persist {
            if let Some(tasks) = tasks
                && concord_common::task::in_runtime()
            {
                let cache = Arc::clone(self);
                drop(tasks.spawn_blocking(move || cache.persist_latest()));
            } else {
                self.persist_latest();
            }
        }
    }

    fn persist_latest(&self) {
        let _guard = lock(&self.persist_lock);
        loop {
            let snapshot = {
                let state = lock(&self.state);
                if state.dirty_version <= state.persisted_version {
                    return;
                }
                let Some(home) = state.home.as_ref().cloned() else {
                    return;
                };
                (home, state.dirty_version, state.snapshot_json())
            };
            let (home, version, json) = snapshot;
            match home.write_atomic(CACHE_FILENAME, json.as_bytes()) {
                Ok(()) => {
                    let mut state = lock(&self.state);
                    if state.persisted_version < version {
                        state.persisted_version = version;
                    }
                    if state.dirty_version <= state.persisted_version {
                        return;
                    }
                }
                Err(err) => {
                    tracing::debug!("[DNS] failed to persist {CACHE_FILENAME}: {err}");
                    return;
                }
            }
        }
    }

    pub(crate) fn get(&self, host: &str, version: IpVersion, ipv6: bool) -> Option<LookupIps> {
        let key = normalize_host_key(host);
        if !is_public_domain_host(&key) {
            return None;
        }
        let mut state = lock(&self.state);
        let seq = state.next_seq();
        let v4 = state
            .v4
            .get_mut(&key)
            .map(|entry| {
                entry.last_used_seq = seq;
                entry.ips.clone()
            })
            .unwrap_or_default();
        let v6 = state
            .v6
            .get_mut(&key)
            .map(|entry| {
                entry.last_used_seq = seq;
                entry.ips.clone()
            })
            .unwrap_or_default();
        let found = match version {
            IpVersion::Ipv4 => LookupIps { v4, v6: Vec::new() },
            IpVersion::Ipv6 => LookupIps { v4: Vec::new(), v6 },
            _ if ipv6 => LookupIps { v4, v6 },
            _ => LookupIps { v4, v6: Vec::new() },
        };
        (!found.v4.is_empty() || !found.v6.is_empty()).then_some(found)
    }
}

fn push_json_str(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
}

fn encode_cache_json(map: &BTreeMap<&str, Vec<String>>) -> String {
    let mut out = String::from("{");
    for (idx, (host, ips)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("\n  ");
        push_json_str(&mut out, host);
        out.push_str(": [");
        for (i, ip) in ips.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            push_json_str(&mut out, ip);
        }
        out.push(']');
    }
    if !map.is_empty() {
        out.push('\n');
    }
    out.push_str("}\n");
    out
}

fn parse_json_str(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<String> {
    skip_ws(chars);
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => out.push(chars.next()?),
            other => out.push(other),
        }
    }
    None
}

fn skip_ws(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while chars.peek().is_some_and(|ch| ch.is_ascii_whitespace()) {
        chars.next();
    }
}

fn decode_cache_json(text: &str) -> Vec<(String, Vec<IpAddr>)> {
    let mut chars = text.chars().peekable();
    skip_ws(&mut chars);
    if chars.next() != Some('{') {
        return Vec::new();
    }
    let mut out = Vec::new();
    loop {
        skip_ws(&mut chars);
        if chars.peek() == Some(&'}') {
            break;
        }
        let Some(host) = parse_json_str(&mut chars) else {
            break;
        };
        skip_ws(&mut chars);
        if chars.next() != Some(':') {
            break;
        }
        skip_ws(&mut chars);
        if chars.next() != Some('[') {
            break;
        }
        let mut ips = Vec::new();
        loop {
            skip_ws(&mut chars);
            if chars.peek() == Some(&']') {
                chars.next();
                break;
            }
            let Some(item) = parse_json_str(&mut chars) else {
                return out;
            };
            if let Ok(ip) = item.trim().parse::<IpAddr>() {
                ips.push(ip);
            }
            skip_ws(&mut chars);
            if chars.peek() == Some(&',') {
                chars.next();
            }
        }
        out.push((host, ips));
        skip_ws(&mut chars);
        if chars.peek() == Some(&',') {
            chars.next();
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test fixtures and assertions")]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn public_domain_classification_excludes_private_and_reserved_suffixes() {
        assert!(is_public_domain_host("edge.cloudflare.com"));
        assert!(is_public_domain_host("Sub.Proxy.VN."));
        assert!(!is_public_domain_host(""));
        assert!(!is_public_domain_host("localhost"));
        assert!(!is_public_domain_host("router.lan"));
        assert!(!is_public_domain_host("host.local"));
        assert!(!is_public_domain_host("g.test"));
        assert!(!is_public_domain_host("control.example"));
        assert!(!is_public_domain_host("1.1.1.1"));
        assert!(!is_public_domain_host("[::1]"));
    }

    #[test]
    fn poisoned_ips_are_rejected_and_public_ips_accepted() {
        for poisoned in [
            "127.0.0.1",
            "0.0.0.0",
            "0.0.0.1",
            "0.255.255.255",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "198.18.0.1",
            "198.19.255.254",
            "224.0.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12::1",
            "64:ff9b::104.18.1.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
            "64:ff9b:1:abcd::1",
            "100::1",
            "100::ffff:ffff:ffff:ffff",
            "2001:db8::1",
            "2001:db8:ffff::1",
            "::ffff:0.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:198.18.0.1",
        ] {
            assert!(
                !is_usable_public_ip(ip(poisoned)),
                "expected poisoned: {poisoned}"
            );
        }
        for public in [
            "1.1.1.1",
            "104.18.1.1",
            "8.8.8.8",
            "100.63.255.254",
            "100.128.0.1",
            "198.20.0.1",
            "2606:4700:4700::1111",
            "::ffff:104.18.1.1",
        ] {
            assert!(is_usable_public_ip(ip(public)), "expected public: {public}");
        }
    }

    #[test]
    fn filter_strips_poisoned_ips_for_public_host_and_keeps_private_for_local_host() {
        let mixed = LookupIps {
            v4: vec![
                ip("10.0.0.1"),
                ip("100.64.0.1"),
                ip("198.18.0.1"),
                ip("127.0.0.1"),
                ip("104.18.1.1"),
                ip("1.1.1.1"),
            ],
            v6: vec![ip("fe80::1"), ip("::1"), ip("2606:4700:4700::1111")],
        };
        let filtered = filter_lookup("node.example.com", mixed.clone());
        assert_eq!(filtered.v4, vec![ip("104.18.1.1"), ip("1.1.1.1")]);
        assert_eq!(filtered.v6, vec![ip("2606:4700:4700::1111")]);

        let local = filter_lookup("proxy.lan", mixed);
        assert_eq!(local.v4.len(), 6);
        assert_eq!(local.v6.len(), 3);
    }

    #[test]
    fn cache_persists_and_reloads_valid_public_ips_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));

        let first = ProxyHostCache::new();
        first.attach_home(Arc::clone(&home));
        first.record(
            "vpn.carrier-node.com",
            &LookupIps {
                v4: vec![ip("104.18.1.1"), ip("1.1.1.1")],
                v6: vec![ip("2606:4700:4700::1111")],
            },
            None,
        );

        let reloaded = ProxyHostCache::new();
        reloaded.attach_home(Arc::clone(&home));
        let found = reloaded
            .get("VPN.CARRIER-NODE.COM.", IpVersion::Dual, true)
            .unwrap();
        assert_eq!(found.v4, vec![ip("104.18.1.1"), ip("1.1.1.1")]);
        assert_eq!(found.v6, vec![ip("2606:4700:4700::1111")]);

        let v4_only = reloaded
            .get("vpn.carrier-node.com", IpVersion::Ipv4, true)
            .unwrap();
        assert_eq!(v4_only.v4, vec![ip("104.18.1.1"), ip("1.1.1.1")]);
        assert!(v4_only.v6.is_empty());

        // Re-attaching the same home does not resurrect disk entries prematurely.
        std::fs::write(
            dir.path().join(CACHE_FILENAME),
            "{\n  \"stale-disk.carrier-node.com\": [\"8.8.8.8\"]\n}\n",
        )
        .unwrap();
        reloaded.attach_home(Arc::clone(&home));
        assert!(
            reloaded
                .get("stale-disk.carrier-node.com", IpVersion::Dual, true)
                .is_none(),
            "attach_home with identical root must skip re-reading proxy_host_cache.json"
        );

        // A partial lookup (e.g. ipv6-timeout returning empty v6 or A poisoned while AAAA survives)
        // must update the resolved family without evicting the opposite cached family.
        reloaded.record(
            "vpn.carrier-node.com",
            &LookupIps {
                v4: vec![ip("1.0.0.1")],
                v6: Vec::new(),
            },
            None,
        );
        let after_v4_only = reloaded
            .get("vpn.carrier-node.com", IpVersion::Dual, true)
            .unwrap();
        assert_eq!(after_v4_only.v4, vec![ip("1.0.0.1")]);
        assert_eq!(after_v4_only.v6, vec![ip("2606:4700:4700::1111")]);

        reloaded.record(
            "vpn.carrier-node.com",
            &LookupIps {
                v4: Vec::new(),
                v6: vec![ip("2606:4700:4700::1001")],
            },
            None,
        );
        let after_v6_only = reloaded
            .get("vpn.carrier-node.com", IpVersion::Dual, true)
            .unwrap();
        assert_eq!(after_v6_only.v4, vec![ip("1.0.0.1")]);
        assert_eq!(after_v6_only.v6, vec![ip("2606:4700:4700::1001")]);
    }

    #[test]
    fn poisoned_proxy_message_detects_custom_fake_ip_and_mapped_poison() {
        use concord_config::net::IpCidr;
        let fake_cidr = IpCidr::parse("28.0.0.1/8").unwrap();
        let req =
            crate::msg::build_query("node.example.com", hickory_proto::rr::RecordType::A).unwrap();
        let mut fake_msg = crate::msg::empty_answer(&req);
        fake_msg.answers.push(crate::msg::a_record(
            &req.queries[0].name,
            60,
            std::net::Ipv4Addr::new(28, 0, 1, 5),
        ));
        assert!(is_poisoned_proxy_message(
            "node.example.com",
            &fake_msg,
            |ip| fake_cidr.contains(ip)
        ));

        let mut clean_msg = crate::msg::empty_answer(&req);
        clean_msg.answers.push(crate::msg::a_record(
            &req.queries[0].name,
            60,
            std::net::Ipv4Addr::new(104, 18, 1, 1),
        ));
        assert!(!is_poisoned_proxy_message(
            "node.example.com",
            &clean_msg,
            |ip| fake_cidr.contains(ip)
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_async_records_coalesce_and_never_overwrite_newer_snapshot() {
        use tokio_util::sync::CancellationToken;
        use tokio_util::task::TaskTracker;

        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        let tracker = TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), CancellationToken::new());

        let cache = ProxyHostCache::new();
        cache.attach_home(Arc::clone(&home));
        for i in 1..=20u8 {
            cache.record(
                &format!("n{i}.carrier-node.com"),
                &LookupIps {
                    v4: vec![IpAddr::from([104, 18, 1, i])],
                    v6: Vec::new(),
                },
                Some(&tasks),
            );
        }
        tracker.close();
        tracker.wait().await;

        let reloaded = ProxyHostCache::new();
        reloaded.attach_home(home);
        for i in 1..=20u8 {
            let got = reloaded
                .get(&format!("n{i}.carrier-node.com"), IpVersion::Ipv4, false)
                .unwrap();
            assert_eq!(got.v4, vec![IpAddr::from([104, 18, 1, i])]);
        }
    }
}
