use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use concord_common::query_trail::traced;
use concord_common::scripts::DnsScriptAnswer;
use concord_common::sync::lock;
use concord_common::{DnsMode, Host, Initiator};
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::RecordType;

use crate::engine::Resolver;
use crate::fakeip::FakeIpPool;
use crate::hosts::HostValue;
use crate::lru::LruCache;
use crate::matchers::Skipper;
use crate::msg;
use crate::resolver::{Asked, Group};
use std::sync::Arc;

const MAPPING_SIZE: usize = 4096;
const FAKE_RECORD_TTL: u32 = 600;
const HOSTS_TTL: u32 = 10;

/// The name each answered address was asked for, and the record that answered it.
type Mapping = LruCache<IpAddr, (Host, Option<u64>)>;

/// What fake-ip and redir-host add on top of the plain resolver: the pools, the
/// address-to-name memory the tunnel reads, and the filter.
pub(crate) struct Enhancer {
    pub mode: DnsMode,
    pub pool4: Option<Arc<FakeIpPool>>,
    pub pool6: Option<Arc<FakeIpPool>>,
    pub skipper: Option<Skipper>,
    pub fake_ttl: u32,
    pub mapping: Option<Mutex<Mapping>>,
    pub use_hosts: bool,
    pub config_ipv6: bool,
    pub ipv6: Arc<AtomicBool>,
}

impl Enhancer {
    pub(crate) fn plain(use_hosts: bool, config_ipv6: bool, ipv6: Arc<AtomicBool>) -> Self {
        Enhancer {
            mode: DnsMode::Normal,
            pool4: None,
            pool6: None,
            skipper: None,
            fake_ttl: 1,
            mapping: None,
            use_hosts,
            config_ipv6,
            ipv6,
        }
    }

    pub(crate) fn ipv6_enabled(&self) -> bool {
        self.config_ipv6 && self.ipv6.load(Ordering::Relaxed)
    }

    pub(crate) fn with_mapping(mut self) -> Self {
        self.mapping = Some(Mutex::new(LruCache::new(MAPPING_SIZE)));
        self
    }

    pub(crate) fn insert_mapping(&self, ip: IpAddr, host: &str, query: Option<u64>) {
        self.insert_mappings([ip], host, query);
    }

    fn insert_mappings(
        &self,
        ips: impl IntoIterator<Item = IpAddr>,
        host: &str,
        query: Option<u64>,
    ) {
        if let Some(mapping) = &self.mapping {
            let mut mapping = lock(mapping);
            for ip in ips {
                mapping.insert(ip, (Host::from(host), query));
            }
        }
    }

    pub(crate) fn fake_ip_enabled(&self) -> bool {
        self.mode == DnsMode::FakeIp
    }

    pub(crate) fn pools(&self) -> impl Iterator<Item = &FakeIpPool> {
        self.pool4.iter().chain(self.pool6.iter()).map(Arc::as_ref)
    }

    pub(crate) fn fake_ip_nets(&self) -> Vec<concord_config::net::IpCidr> {
        if !self.fake_ip_enabled() {
            return Vec::new();
        }
        self.pools().map(FakeIpPool::network).collect()
    }

    /// Returns the pools of this one that `old` handed nothing to.
    pub(crate) fn patch_from(&self, old: &Enhancer) -> Vec<&FakeIpPool> {
        if let (Some(mine), Some(theirs)) = (&self.mapping, &old.mapping)
            && !std::ptr::eq(mine, theirs)
        {
            let mut mine = lock(mine);
            let theirs = lock(theirs);
            for (ip, entry) in theirs.entries_oldest_first() {
                mine.insert(ip, entry.clone());
            }
        }
        [(&self.pool4, &old.pool4), (&self.pool6, &old.pool6)]
            .into_iter()
            .filter_map(|(mine, theirs)| {
                let mine = mine.as_deref()?;
                let took = theirs.as_deref().is_some_and(|theirs| mine.adopt(theirs));
                (!took).then_some(mine)
            })
            .collect()
    }
}

impl Resolver {
    /// The server-side handler chain of mihomo: hosts, mesh, fake-ip, mapping, then
    /// the resolver.
    pub(crate) async fn serve(&self, req: &Message, initiator: Initiator) -> io::Result<Message> {
        let asked = Asked::of(req)?;
        let query = asked.query();
        let hosted = self.enhancer.use_hosts && msg::is_ip_request(query);
        let host = if hosted || self.enhancer.mode != DnsMode::Normal {
            msg::query_domain(query)
        } else {
            String::new()
        };
        if !hosted {
            return self.serve_past_hosts(&asked, &host, initiator).await;
        }
        if let Some(script) = self.hosts.script_for(&host) {
            // Boxed, as is the mesh below: neither should size the future of every query.
            let answer = Box::pin(self.script_reply(&script, &host, &asked, initiator)).await?;
            return match answer {
                Some(resp) => Ok(resp),
                None => self.serve_past_hosts(&asked, &host, initiator).await,
            };
        }
        let want_domain = !matches!(query.query_type, RecordType::A | RecordType::AAAA);
        match self.hosts.search(&host, want_domain) {
            (Some(record), false) if record.is_domain => {
                return self.serve_alias(&asked, &record.domain, initiator).await;
            }
            (Some(record), true) => {
                if let Some(resp) = self.hosts_reply(&asked, &host, &record) {
                    return Ok(resp);
                }
            }
            _ => {}
        }
        self.serve_past_hosts(&asked, &host, initiator).await
    }

    /// `None` when the script leaves the question to the rest of the chain.
    async fn script_reply(
        &self,
        script: &Arc<str>,
        host: &str,
        asked: &Asked<'_>,
        initiator: Initiator,
    ) -> io::Result<Option<Message>> {
        let req = asked.message();
        let query = asked.query();
        if let Some(mut resp) = self.scripts.kept_reply(script, host, query.query_type) {
            resp.metadata.id = req.metadata.id;
            resp.queries = req.queries.clone();
            return Ok(Some(resp));
        }
        let generation = self.scripts.generation();
        let mut resp = msg::empty_answer(req);
        match self.scripts.answer(script, host).await {
            DnsScriptAnswer::Addresses { ips, ttl } => {
                let ttl = ttl.map_or(HOSTS_TTL, |ttl| {
                    u32::try_from(ttl.as_secs()).unwrap_or(u32::MAX)
                });
                self.push_ips(&mut resp, query, host, &ips, ttl);
            }
            DnsScriptAnswer::Servers(servers) => {
                resp = self
                    .ask_script_servers(script, host, generation, &servers, req, initiator)
                    .await?;
            }
            DnsScriptAnswer::Resolve => return Ok(None),
        }
        Ok(Some(resp))
    }

    async fn serve_alias(
        &self,
        asked: &Asked<'_>,
        target: &str,
        initiator: Initiator,
    ) -> io::Result<Message> {
        let rewritten = match msg::fqdn_name(target) {
            Some(name) => asked.renamed(name),
            None => asked.to_owned(),
        };
        let host = msg::query_domain(rewritten.query());
        let mut resp = self.serve_past_hosts(&rewritten, &host, initiator).await?;
        let req = asked.message();
        resp.metadata.id = req.metadata.id;
        resp.queries.clone_from(&req.queries);
        if let Some(cname) = msg::cname_record(&asked.query().name, HOSTS_TTL, target) {
            resp.answers.insert(0, cname);
        }
        Ok(resp)
    }

    fn hosts_reply(&self, asked: &Asked<'_>, host: &str, record: &HostValue) -> Option<Message> {
        let query = asked.query();
        let mut resp = msg::empty_answer(asked.message());
        match query.query_type {
            RecordType::A | RecordType::AAAA => {
                self.push_ips(&mut resp, query, host, &record.ips, HOSTS_TTL);
            }
            RecordType::CNAME => {
                if let Some(cname) = msg::cname_record(&query.name, HOSTS_TTL, &record.domain) {
                    resp.answers.insert(0, cname);
                }
            }
            _ => return None,
        }
        Some(resp)
    }

    fn push_ips(&self, resp: &mut Message, query: &Query, host: &str, ips: &[IpAddr], ttl: u32) {
        for ip in ips {
            match (ip, query.query_type) {
                (IpAddr::V4(v4), RecordType::A) => {
                    resp.answers.push(msg::a_record(&query.name, ttl, *v4));
                }
                (IpAddr::V6(v6), RecordType::AAAA) => {
                    resp.answers.push(msg::aaaa_record(&query.name, ttl, *v6));
                }
                _ => continue,
            }
            self.enhancer.insert_mapping(*ip, host, None);
        }
    }

    /// `host` is the asked name when the mode keeps names, and unread otherwise.
    async fn serve_past_hosts(
        &self,
        asked: &Asked<'_>,
        host: &str,
        initiator: Initiator,
    ) -> io::Result<Message> {
        if self.mesh.is_some()
            && let Some(answer) = Box::pin(self.mesh_answer(asked.message())).await
        {
            return answer;
        }
        let en = &self.enhancer;
        let mut strip_hints = false;
        if en.mode == DnsMode::FakeIp {
            if en
                .skipper
                .as_ref()
                .is_some_and(|skipper| skipper.should_skip(host))
            {
                strip_hints = matches!(
                    asked.query().query_type,
                    RecordType::HTTPS | RecordType::SVCB
                );
            } else if let Some(resp) = self.fake_reply(asked, host) {
                return Ok(resp);
            }
        }
        let mut resp = if en.mode == DnsMode::Normal {
            self.resolve_asked(asked, initiator).await?
        } else {
            self.resolve_mapped(asked, host, initiator).await?
        };
        if strip_hints {
            msg::strip_ip_hints(&mut resp);
        }
        Ok(resp)
    }

    /// `None` for a record type fake-ip does not answer.
    fn fake_reply(&self, asked: &Asked<'_>, host: &str) -> Option<Message> {
        let en = &self.enhancer;
        let query = asked.query();
        let req = asked.message();
        let record = match query.query_type {
            RecordType::A => {
                let Some(IpAddr::V4(ip)) = en.pool4.as_ref().and_then(|pool| pool.lookup(host))
                else {
                    return Some(msg::empty_answer(req));
                };
                msg::a_record(&query.name, FAKE_RECORD_TTL, ip)
            }
            RecordType::AAAA => {
                if !en.ipv6_enabled() {
                    return Some(msg::empty_answer(req));
                }
                let Some(IpAddr::V6(ip)) = en.pool6.as_ref().and_then(|pool| pool.lookup(host))
                else {
                    return Some(msg::empty_answer(req));
                };
                msg::aaaa_record(&query.name, FAKE_RECORD_TTL, ip)
            }
            RecordType::SVCB | RecordType::HTTPS => return Some(msg::empty_answer(req)),
            _ => return None,
        };
        let mut resp = msg::empty_answer(req);
        resp.answers.push(record);
        msg::set_msg_ttl(&mut resp, en.fake_ttl);
        Some(resp)
    }

    async fn resolve_mapped(
        &self,
        asked: &Asked<'_>,
        host: &str,
        initiator: Initiator,
    ) -> io::Result<Message> {
        let (resp, queries) = traced(self.resolve_asked(asked, initiator)).await;
        let resp = resp?;
        if msg::is_ip_request(asked.query()) {
            let ips = msg::ips_in(&resp).filter(|ip| concord_platform::is_global_unicast(*ip));
            self.enhancer
                .insert_mappings(ips, host, queries.last().copied());
        }
        Ok(resp)
    }

    async fn resolve_asked(&self, asked: &Asked<'_>, initiator: Initiator) -> io::Result<Message> {
        let req = asked.message();
        let qtype = asked.query().query_type;
        if !self.enhancer.ipv6_enabled() && qtype == RecordType::AAAA {
            return Ok(msg::empty_answer(req));
        }
        let group: &Arc<Group> = &self.main;
        let mut resp = group.exchange_asked(asked, initiator).await?;
        let rcode = resp.metadata.response_code;
        msg::set_reply(&mut resp, req, rcode);
        resp.metadata.authoritative = true;
        if !self.enhancer.ipv6_enabled() && matches!(qtype, RecordType::HTTPS | RecordType::SVCB) {
            msg::strip_ipv6_hints(&mut resp);
        }
        Ok(resp)
    }

    pub(crate) async fn answer(&self, req: &Message, initiator: Initiator) -> Message {
        match self.serve(req, initiator).await {
            Ok(mut resp) => {
                msg::echo_edns(req, &mut resp);
                resp
            }
            Err(err) => {
                tracing::debug!("[DNS Server] exchange failed: {err}");
                let mut resp = msg::error_reply(req, ResponseCode::ServFail);
                msg::echo_edns(req, &mut resp);
                resp
            }
        }
    }

    pub(crate) fn host_for(&self, ip: IpAddr) -> Option<(Host, Option<u64>)> {
        if let Some(host) = self.fake_ip_host(ip) {
            return Some((host, None));
        }
        let mapping = self.enhancer.mapping.as_ref()?;
        let mut mapping = lock(mapping);
        mapping.get(&ip).map(|(host, query)| (host.clone(), *query))
    }

    pub(crate) fn fake_ip_host(&self, ip: IpAddr) -> Option<Host> {
        self.enhancer.pools().find_map(|pool| pool.name_of(ip))
    }
}
