use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use concord_common::addr::unmap;
use concord_common::sync::lock;
use concord_config::hosts::{HostValue as ConfigValue, HostsConfig};
use rand::RngExt;

use crate::DnsError;
use crate::trie::{DomainTrie, ascii_lowercase};

const SYSTEM_HOSTS_TTL: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostValue {
    pub is_domain: bool,
    pub ips: Vec<IpAddr>,
    pub domain: String,
    /// The `dns` script that answers in place of the entry.
    pub script: Option<Arc<str>>,
}

impl HostValue {
    pub fn from_ips(ips: Vec<IpAddr>) -> Option<Self> {
        (!ips.is_empty()).then(|| HostValue {
            is_domain: false,
            ips: ips.into_iter().map(unmap).collect(),
            domain: String::new(),
            script: None,
        })
    }

    pub fn from_domain(domain: &str) -> Option<Self> {
        let domain = domain.trim_matches('.');
        (domain.split('.').count() >= 2).then(|| HostValue {
            is_domain: true,
            ips: Vec::new(),
            domain: domain.to_string(),
            script: None,
        })
    }

    pub fn rand_ip(&self) -> Option<IpAddr> {
        if self.is_domain || self.ips.is_empty() {
            return None;
        }
        let pick = rand::rng().random_range(0..self.ips.len());
        self.ips.get(pick).copied()
    }
}

type HostTable = HashMap<String, Vec<IpAddr>>;

struct SystemHosts {
    path: PathBuf,
    cache: Mutex<Option<Loaded>>,
}

struct Loaded {
    checked: Instant,
    /// `None` after a failed read, so that the next check reads again.
    stamp: Option<Stamp>,
    table: HostTable,
}

/// Modification time and length, which Go's `net` and mihomo compare before parsing again.
type Stamp = (SystemTime, u64);

fn stamp(path: &Path) -> Option<Stamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

impl SystemHosts {
    fn new() -> Self {
        let path = match std::env::var_os("SystemRoot") {
            Some(root) => PathBuf::from(root).join(r"System32\drivers\etc\hosts"),
            None => PathBuf::from("/etc/hosts"),
        };
        SystemHosts::at(path)
    }

    fn at(path: PathBuf) -> Self {
        SystemHosts {
            path,
            cache: Mutex::new(None),
        }
    }

    fn refresh(&self, cache: &mut Option<Loaded>) {
        // Stamped before the read, so that a change in between shows at the next check.
        let found = stamp(&self.path);
        let checked = Instant::now();
        if let Some(loaded) = cache
            && found.is_some()
            && loaded.stamp == found
        {
            loaded.checked = checked;
            return;
        }
        let bytes = std::fs::read(&self.path);
        *cache = Some(Loaded {
            checked,
            stamp: found.filter(|_| bytes.is_ok()),
            table: bytes
                .map(|bytes| Self::parse(&String::from_utf8_lossy(&bytes)))
                .unwrap_or_default(),
        });
    }

    fn key(name: &str) -> Cow<'_, str> {
        let name = name
            .strip_suffix('.')
            .filter(|bare| bare.contains('.') && !bare.ends_with('.'))
            .unwrap_or(name);
        ascii_lowercase(name)
    }

    fn parse(text: &str) -> HashMap<String, Vec<IpAddr>> {
        let mut table: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or_default();
            let mut fields = line.split_whitespace();
            let Some(ip) = fields.next().and_then(|field| {
                field
                    .split('%')
                    .next()
                    .and_then(|bare| bare.parse::<IpAddr>().ok())
            }) else {
                continue;
            };
            for name in fields {
                table
                    .entry(Self::key(name).into_owned())
                    .or_default()
                    .push(unmap(ip));
            }
        }
        table
    }

    fn lookup(&self, domain: &str) -> Vec<IpAddr> {
        let mut cache = lock(&self.cache);
        let stale = cache
            .as_ref()
            .is_none_or(|loaded| loaded.checked.elapsed() > SYSTEM_HOSTS_TTL);
        if stale {
            self.refresh(&mut cache);
        }
        cache
            .as_ref()
            .and_then(|loaded| loaded.table.get(Self::key(domain).as_ref()))
            .cloned()
            .unwrap_or_default()
    }
}

/// `resolver.DefaultHosts`: the `hosts` map plus, with `use-system-hosts`, the
/// operating system's hosts file.
pub struct Hosts {
    trie: DomainTrie<HostValue>,
    system: Option<SystemHosts>,
}

impl Default for Hosts {
    fn default() -> Self {
        Hosts {
            trie: DomainTrie::new(),
            system: None,
        }
    }
}

/// mihomo's `lan`: the host's addresses that are neither loopback nor link-local.
fn lan_addrs() -> Vec<IpAddr> {
    let mut addrs = concord_platform::interface_addrs();
    addrs.retain(|addr| {
        !addr.is_loopback()
            && match addr {
                IpAddr::V4(v4) => !v4.is_link_local(),
                IpAddr::V6(v6) => !v6.is_unicast_link_local(),
            }
    });
    addrs
}

impl Hosts {
    pub fn from_config(config: &HostsConfig, use_system_hosts: bool) -> Result<Self, DnsError> {
        let mut hosts = Hosts {
            trie: DomainTrie::new(),
            system: use_system_hosts.then(SystemHosts::new),
        };
        for entry in &config.entries {
            let value = match &entry.value {
                ConfigValue::Ips(ips) => HostValue::from_ips(ips.clone()),
                ConfigValue::Domain(domain) => HostValue::from_domain(domain),
                ConfigValue::Lan => HostValue::from_ips(lan_addrs()),
                ConfigValue::Script(name) => Some(HostValue {
                    is_domain: false,
                    ips: Vec::new(),
                    domain: String::new(),
                    script: Some(name.as_str().into()),
                }),
            }
            .ok_or_else(|| DnsError::config(format!("hosts[{}]: invalid value", entry.domain)))?;
            hosts
                .trie
                .insert(&entry.domain, value)
                .map_err(|err| DnsError::config(format!("hosts[{}]: {err}", entry.domain)))?;
        }
        Ok(hosts)
    }

    pub fn insert_ips(&mut self, domain: &str, ips: Vec<IpAddr>) -> Result<(), DnsError> {
        let value = HostValue::from_ips(ips)
            .ok_or_else(|| DnsError::config(format!("hosts[{domain}]: no address")))?;
        self.trie
            .insert(domain, value)
            .map_err(|err| DnsError::config(format!("hosts[{domain}]: {err}")))
    }

    pub fn insert_alias(&mut self, domain: &str, target: &str) -> Result<(), DnsError> {
        let value = HostValue::from_domain(target)
            .ok_or_else(|| DnsError::config(format!("hosts[{domain}]: invalid domain")))?;
        self.trie
            .insert(domain, value)
            .map_err(|err| DnsError::config(format!("hosts[{domain}]: {err}")))
    }

    /// Mirrors `Hosts.Search`: the value found and whether it has the shape
    /// the caller asked for. `is_domain` asks for an alias, otherwise for
    /// addresses; an alias is followed until the shape matches.
    pub fn search(&self, domain: &str, is_domain: bool) -> (Option<HostValue>, bool) {
        if let Some(found) = self
            .trie
            .search(domain)
            .filter(|found| found.script.is_none())
        {
            let mut value = found.clone();
            let mut visited = std::collections::HashSet::new();
            visited.insert(domain.to_ascii_lowercase());
            loop {
                if is_domain && value.is_domain {
                    return (Some(value), true);
                }
                if !value.is_domain || !visited.insert(value.domain.to_ascii_lowercase()) {
                    break;
                }
                match self.trie.search(&value.domain) {
                    Some(next) if next.script.is_none() => value = next.clone(),
                    _ => break,
                }
            }
            let shaped = value.is_domain == is_domain;
            return (Some(value), shaped);
        }
        if !is_domain && let Some(system) = &self.system {
            let ips = system.lookup(domain);
            if let Some(value) = HostValue::from_ips(ips) {
                return (Some(value), true);
            }
        }
        (None, false)
    }

    /// The `dns` script an entry names for `domain`; `search` passes such an entry over.
    pub fn script_for(&self, domain: &str) -> Option<Arc<str>> {
        self.trie.search(domain)?.script.clone()
    }

    /// The addresses for `domain`, when `search` finds some.
    pub fn lookup_ips(&self, domain: &str) -> Option<Vec<IpAddr>> {
        match self.search(domain, false) {
            (Some(value), true) => Some(value.ips),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts() -> Hosts {
        let mut hosts = Hosts::default();
        hosts
            .insert_ips("a.example", vec!["1.2.3.4".parse().unwrap()])
            .unwrap();
        hosts.insert_alias("b.example", "a.example").unwrap();
        hosts.insert_alias("c.example", "b.example").unwrap();
        hosts
            .insert_ips(
                "+.wild.example",
                vec!["::1".parse().unwrap(), "9.9.9.9".parse().unwrap()],
            )
            .unwrap();
        hosts
    }

    #[test]
    fn lan_takes_the_addresses_that_are_neither_loopback_nor_link_local() {
        let config = HostsConfig {
            entries: vec![concord_config::hosts::HostEntry {
                domain: "router.lan".into(),
                value: ConfigValue::Lan,
            }],
        };
        let expected = lan_addrs();
        assert!(expected.iter().all(|ip| !ip.is_loopback()));
        match Hosts::from_config(&config, false) {
            Ok(hosts) => assert_eq!(hosts.lookup_ips("router.lan").unwrap().to_vec(), expected),
            Err(err) => assert!(expected.is_empty(), "{err}"),
        }
    }

    #[test]
    fn address_search_follows_aliases() {
        let hosts = hosts();
        let (value, ok) = hosts.search("c.example", false);
        assert!(ok);
        assert_eq!(
            value.unwrap().ips,
            vec!["1.2.3.4".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(hosts.lookup_ips("A.EXAMPLE").unwrap().len(), 1);
    }

    #[test]
    fn alias_search_returns_the_first_alias_and_flags_a_mismatch() {
        let hosts = hosts();
        let (value, ok) = hosts.search("c.example", true);
        assert!(ok);
        assert_eq!(value.unwrap().domain, "b.example");
        let (value, ok) = hosts.search("a.example", true);
        assert!(!ok);
        assert!(!value.unwrap().is_domain);
    }

    #[test]
    fn wildcards_and_misses() {
        let hosts = hosts();
        assert_eq!(hosts.lookup_ips("x.y.wild.example").unwrap().len(), 2);
        assert_eq!(hosts.search("nothing.example", false), (None, false));
        assert!(hosts.lookup_ips("c.example.org").is_none());
    }

    fn recheck(system: &SystemHosts) -> Vec<IpAddr> {
        if let Some(loaded) = lock(&system.cache).as_mut() {
            loaded.checked = Instant::now().checked_sub(SYSTEM_HOSTS_TTL * 2).unwrap();
        }
        system.lookup("a.test")
    }

    fn write_at(path: &Path, text: &[u8], modified: SystemTime) {
        std::fs::write(path, text).unwrap();
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(modified)
            .unwrap();
    }

    #[test]
    fn the_system_hosts_file_is_parsed_again_only_when_it_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        let first = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let later = first + Duration::from_secs(1);
        let ip = |text: &str| vec![text.parse::<IpAddr>().unwrap()];
        let system = SystemHosts::at(path.clone());

        write_at(&path, b"10.0.0.1 a.test\n", first);
        assert_eq!(system.lookup("A.Test"), ip("10.0.0.1"));
        write_at(&path, b"10.0.0.2 a.test\n", first);
        assert_eq!(recheck(&system), ip("10.0.0.1"), "same time and length");
        write_at(&path, b"10.0.0.2 a.test\n", later);
        assert_eq!(system.lookup("a.test"), ip("10.0.0.1"), "checked just now");
        assert_eq!(recheck(&system), ip("10.0.0.2"), "a new time");
        write_at(&path, b"10.0.0.33 a.test\n", later);
        assert_eq!(recheck(&system), ip("10.0.0.33"), "a new length");

        std::fs::remove_file(&path).unwrap();
        assert!(recheck(&system).is_empty(), "removed");
        write_at(&path, b"10.0.0.33 a.test\n", later);
        assert_eq!(recheck(&system), ip("10.0.0.33"), "back again");
    }

    #[cfg(unix)]
    #[test]
    fn a_system_hosts_file_that_failed_to_read_is_read_again() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let system = SystemHosts::at(path.clone());

        write_at(&path, b"10.0.0.1 a.test\n", at);
        let allow = |mode| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        allow(0o000);
        // Root reads it all the same.
        if std::fs::read(&path).is_ok() {
            return;
        }
        assert!(system.lookup("a.test").is_empty());
        allow(0o600);
        assert_eq!(recheck(&system).len(), 1);
    }

    #[test]
    fn a_system_hosts_file_that_is_not_utf8_is_still_parsed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, b"# \xd6\xd0\xce\xc4\n10.0.0.1 a.test # \xff\n").unwrap();
        assert_eq!(SystemHosts::at(path).lookup("a.test").len(), 1);
    }

    #[test]
    fn rand_ip_only_for_addresses() {
        let alias = HostValue::from_domain("x.example").unwrap();
        assert!(alias.rand_ip().is_none());
        let ips = HostValue::from_ips(vec!["::ffff:1.2.3.4".parse().unwrap()]).unwrap();
        assert_eq!(ips.rand_ip(), Some("1.2.3.4".parse().unwrap()));
    }

    #[test]
    fn system_hosts_match_absolute_names_and_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hosts");
        std::fs::write(
            &file,
            "192.0.2.1 Main.Test. Alias.Test localhost\n192.0.2.2 main.test ALIAS.TEST. other.test\n",
        )
        .unwrap();
        let system = SystemHosts::at(file);
        let first = IpAddr::from([192, 0, 2, 1]);
        let second = IpAddr::from([192, 0, 2, 2]);
        for name in ["main.test", "MAIN.TEST.", "Alias.Test.", "alias.test"] {
            assert_eq!(system.lookup(name), [first, second], "{name}");
        }
        assert_eq!(system.lookup("other.test."), [second]);
        assert_eq!(system.lookup("localhost"), [first]);
        for name in ["localhost.", "main.test..", "missing.test"] {
            assert!(system.lookup(name).is_empty(), "{name}");
        }
    }

    #[test]
    fn system_hosts_file_format() {
        let table = SystemHosts::parse(
            "127.0.0.1 localhost lo # note\n::1 localhost\n# skip\n10.0.0.1 NAS.lan\nbad line\n",
        );
        assert_eq!(table.get("localhost").map(Vec::len), Some(2));
        assert!(table.contains_key("nas.lan"));
        assert!(table.contains_key("lo"));
    }

    #[test]
    fn alias_search_follows_long_chains_and_stops_on_cycles() {
        let mut hosts = Hosts::default();
        hosts
            .insert_ips("h0.example", vec!["1.2.3.4".parse().unwrap()])
            .unwrap();
        for i in 1..=80 {
            hosts
                .insert_alias(&format!("h{i}.example"), &format!("h{}.example", i - 1))
                .unwrap();
        }
        assert_eq!(
            hosts.lookup_ips("h80.example"),
            Some(vec!["1.2.3.4".parse().unwrap()])
        );

        let mut cyclic = Hosts::default();
        cyclic.insert_alias("a.example", "b.example").unwrap();
        cyclic.insert_alias("b.example", "a.example").unwrap();
        assert_eq!(cyclic.lookup_ips("a.example"), None);
    }

    #[test]
    fn alias_search_stops_before_a_script_entry() {
        let config = HostsConfig {
            entries: vec![
                concord_config::hosts::HostEntry {
                    domain: "alias.example".into(),
                    value: ConfigValue::Domain("scripted.example".into()),
                },
                concord_config::hosts::HostEntry {
                    domain: "scripted.example".into(),
                    value: ConfigValue::Script("custom-dns".into()),
                },
            ],
        };
        let hosts = Hosts::from_config(&config, false).unwrap();
        let (value, shaped) = hosts.search("alias.example", false);
        assert!(!shaped);
        let value = value.expect("alias entry should be returned unshaped");
        assert!(value.is_domain);
        assert_eq!(value.domain, "scripted.example");
        assert!(value.script.is_none());
        assert_eq!(hosts.lookup_ips("alias.example"), None);
        assert_eq!(
            hosts.script_for("scripted.example").as_deref(),
            Some("custom-dns")
        );
    }
}
