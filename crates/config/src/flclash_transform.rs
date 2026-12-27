use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value};

pub const TRANSFORM_KEY: &str = "x-flclash-transform";

const ANDROID_DOT_HOSTS: &[&str] = &[
    "1dot1dot1dot1.cloudflare-dns.com",
    "one.one.one.one",
    "dns.cloudflare.com",
    "dns.google",
    "dns.google.com",
    "dns.quad9.net",
    "dns.adguard-dns.com",
    "dns.adguard.com",
    "dns.alidns.com",
    "common.dot.dns.yandex.net",
];

const SENSITIVE_HOST_KEYWORDS: &[&str] = &[
    "vietcombank",
    "techcombank",
    "mbbank",
    "bidv",
    "vpbank",
    "acb",
    "tpbank",
    "vib",
    "sacombank",
    "agribank",
    "momo",
    "zalopay",
    "vnpay",
    "vneid",
    "dichvucong",
    "gov.vn",
    "paypal",
    "binance",
    "okx",
    "coinbase",
    "google.com",
    "accounts.google",
    "icloud.com",
    "appleid.apple.com",
    "apple.com",
    "microsoft.com",
    "live.com",
    "facebook.com",
    "telegram.org",
    "zalo.me",
    "github.com",
];

const ELIGIBLE_DECOY_TYPES: &[&str] = &[
    "vless", "vmess", "trojan", "anytls", "http", "socks5", "ss", "naive", "snell",
];

const ALWAYS_TLS_TYPES: &[&str] = &["trojan", "anytls", "naive"];

const NON_TCP_NETWORKS: &[&str] = &["kcp", "quic", "hysteria", "hysteria2"];

const CARRIER_ZERO_RATED_KEYWORDS: &[&str] = &[
    "tiktok",
    "bytedance",
    "byteoversea",
    "ttlivecdn",
    "musical.ly",
    "garenanow",
    "kgvn",
    "lienquan",
    "youtube",
    "googlevideo",
    "ytimg",
    "ggpht",
    "facebook",
    "fbcdn",
    "fbsbx",
    "instagram",
    "cdninstagram",
    "zalo",
    "zadn",
    "tv360",
    "mytv",
    "vieon",
    "cliptv",
    "fptplay",
    "spotify",
    "scdn.co",
    "netflix",
    "nflxvideo",
    "viettel",
    "vinaphone",
    "mobifone",
];

const DEFAULT_DECOY_METHOD: &str = "hello";
const DEFAULT_DECOY_DROP_MODE: &str = "auto";
const DEFAULT_FRAGMENT_LENGTH: &str = "50-100";
const DEFAULT_FRAGMENT_INTERVAL: &str = "10-20";

#[derive(Clone, Debug)]
struct TlsEvasionSpec {
    auto_decoy_sni: bool,
    custom_decoy_sni: String,
    decoy_method: String,
    decoy_ttl: u64,
    decoy_drop_mode: String,
    decoy_hex: String,
    tls_fragment: bool,
    fragment_length: String,
    fragment_interval: String,
    fragment_max_split: u64,
    raw_tcp_split: bool,
}

impl TlsEvasionSpec {
    fn from_map(map: &Map<String, Value>) -> Option<Self> {
        let auto_decoy_sni = map
            .get("auto-decoy-sni")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let custom_decoy_sni = map
            .get("custom-decoy-sni")
            .and_then(Value::as_str)
            .map(sanitize_domain)
            .unwrap_or_default();
        let decoy_method = sanitize_decoy_method(
            map.get("decoy-method")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_DECOY_METHOD),
        )
        .to_string();
        let decoy_ttl = map
            .get("decoy-ttl")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(255);
        let decoy_drop_mode = sanitize_decoy_drop_mode(
            map.get("decoy-drop-mode")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_DECOY_DROP_MODE),
        )
        .to_string();
        let decoy_hex = map
            .get("decoy-hex")
            .and_then(Value::as_str)
            .map(sanitize_decoy_hex)
            .unwrap_or_default();
        let tls_fragment = map
            .get("tls-fragment")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let fragment_length = sanitize_fragment_range(
            map.get("fragment-length")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_FRAGMENT_LENGTH),
            DEFAULT_FRAGMENT_LENGTH,
        );
        let fragment_interval = sanitize_fragment_range(
            map.get("fragment-interval")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_FRAGMENT_INTERVAL),
            DEFAULT_FRAGMENT_INTERVAL,
        );
        let fragment_max_split = map
            .get("fragment-max-split")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(65535);
        let raw_tcp_split = map
            .get("raw-tcp-split")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let has_any = auto_decoy_sni
            || !custom_decoy_sni.is_empty()
            || (decoy_method == "hex" && !decoy_hex.is_empty())
            || tls_fragment
            || raw_tcp_split;
        if !has_any {
            return None;
        }
        Some(Self {
            auto_decoy_sni,
            custom_decoy_sni,
            decoy_method,
            decoy_ttl,
            decoy_drop_mode,
            decoy_hex,
            tls_fragment,
            fragment_length,
            fragment_interval,
            fragment_max_split,
            raw_tcp_split,
        })
    }
}

/// Applies and strips FlClash's compact `x-flclash-transform` directive directly in Rust so
/// profiles exceeding Dart's 4 MiB YAML limit still receive Android hygiene, smart group
/// upgrades, Anti-DPI evasion, and SNI overrides without loading the whole YAML into Dart.
pub fn apply(root: &mut Map<String, Value>) {
    let Some(spec_val) = root.shift_remove(TRANSFORM_KEY) else {
        return;
    };
    let Some(spec) = spec_val.as_object() else {
        return;
    };

    let android_hygiene = spec
        .get("android-hygiene")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let smart_group_upgrade = spec
        .get("smart-group-upgrade")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let optimize_4g_nodes = spec
        .get("optimize-4g-nodes")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let optimize_4g_active = spec
        .get("optimize-4g-active")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let allow_ipv6 = spec
        .get("allow-ipv6")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let tls_evasion = spec
        .get("tls-evasion")
        .and_then(Value::as_object)
        .and_then(TlsEvasionSpec::from_map);
    let sni_override = spec
        .get("sni-override")
        .and_then(Value::as_str)
        .map(sanitize_domain)
        .filter(|s| !s.is_empty());

    if android_hygiene {
        sanitize_untrusted_hosts(root);
        reorder_dummy_selector_proxies(root);
    }
    if smart_group_upgrade {
        upgrade_proxy_groups_to_smart(root);
    }
    if optimize_4g_nodes {
        optimize_proxy_nodes(root, allow_ipv6);
    }
    if optimize_4g_active {
        disable_proxy_provider_health_checks(root);
    }
    if let Some(sni) = sni_override.as_deref() {
        apply_sni_override(root, sni);
    }
    if let Some(evasion) = tls_evasion.as_ref() {
        apply_tls_evasion(root, evasion);
    }
}

fn rate_bps_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(\d+(?:\.\d+)?)\s*([kmgt]?)(bps|b/s)?$").ok())
        .as_ref()
}

fn parse_rate_bps(raw: Option<&Value>) -> u64 {
    let text = match raw {
        Some(Value::String(s)) => s.trim().to_ascii_lowercase(),
        Some(Value::Number(n)) => n.to_string(),
        _ => return 0,
    };
    if text.is_empty() {
        return 0;
    }
    let Some(caps) = rate_bps_regex().and_then(|re| re.captures(&text)) else {
        return 0;
    };
    let num_val = caps
        .get(1)
        .and_then(|m| m.as_str().parse::<f64>().ok())
        .unwrap_or(0.0);
    let unit = caps.get(2).map_or("", |m| m.as_str());
    let suffix = caps.get(3).map_or("", |m| m.as_str());
    let factor = match unit {
        "k" => 1_000.0,
        "m" => 1_000_000.0,
        "g" => 1_000_000_000.0,
        "t" => 1_000_000_000_000.0,
        // Per Clash / Mihomo / Concord spec, bare numbers mean Mbps.
        _ if suffix.is_empty() => 1_000_000.0,
        _ => 1.0,
    };
    let rounded = (num_val * factor / 8.0).round();
    if !rounded.is_finite() || rounded <= 0.0 {
        return 0;
    }
    rounded.min(u64::MAX as f64) as u64
}

fn optimize_proxy_nodes(root: &mut Map<String, Value>, allow_ipv6: bool) {
    let Some(proxies) = root.get_mut("proxies").and_then(Value::as_array_mut) else {
        return;
    };
    for entry in proxies.iter_mut() {
        let Some(item) = entry.as_object_mut() else {
            continue;
        };
        let ptype = item
            .get("type")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        match ptype.as_str() {
            "vless" | "vmess" | "trojan" | "anytls" | "ss" => {
                optimize_stream_proxy(item, &ptype);
            }
            "hysteria2" => optimize_hysteria2_proxy(item),
            "wireguard" => {
                if let Some(mtu) = item.get("mtu").and_then(Value::as_i64)
                    && mtu > 1280
                {
                    item.insert("mtu".to_string(), Value::Number(1280.into()));
                }
            }
            "tuic" => {
                item.entry("recv-window-conn".to_string())
                    .or_insert_with(|| Value::Number((16 * 1024 * 1024u64).into()));
                item.entry("recv-window".to_string())
                    .or_insert_with(|| Value::Number((48 * 1024 * 1024u64).into()));
            }
            _ => {}
        }
        let server = item
            .get("server")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let is_ipv6_addr = server.parse::<Ipv6Addr>().is_ok();
        if !allow_ipv6 && !is_ipv6_addr && item.get("ip-version").is_none_or(Value::is_null) {
            item.insert("ip-version".to_string(), Value::String("ipv4".to_string()));
        }
    }
}

fn optimize_stream_proxy(item: &mut Map<String, Value>, ptype: &str) {
    item.entry("udp".to_string()).or_insert(Value::Bool(true));
    if matches!(ptype, "vless" | "vmess")
        && item.get("packet-encoding").is_none_or(Value::is_null)
        && item.get("udp") != Some(&Value::Bool(false))
    {
        item.insert(
            "packet-encoding".to_string(),
            Value::String("xudp".to_string()),
        );
    }
    let has_reality = item.get("reality-opts").is_some_and(|v| !v.is_null());
    let is_tls_node = ptype != "ss"
        && item.get("tls") != Some(&Value::Bool(false))
        && (matches!(ptype, "trojan" | "anytls")
            || item.get("tls") == Some(&Value::Bool(true))
            || has_reality);
    if is_tls_node {
        let fp = item
            .get("client-fingerprint")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if fp.is_empty() {
            item.insert(
                "client-fingerprint".to_string(),
                Value::String(if has_reality { "chrome" } else { "chrome120" }.to_string()),
            );
        }
    }
    let network = item
        .get("network")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !is_tls_node
        && ptype != "ss"
        && network == "ws"
        && let Some(ws_opts) = item.get_mut("ws-opts").and_then(Value::as_object_mut)
    {
        if !matches!(ws_opts.get("headers"), Some(Value::Object(_))) {
            ws_opts.insert("headers".to_string(), Value::Object(Map::new()));
        }
        if let Some(headers) = ws_opts.get_mut("headers").and_then(Value::as_object_mut)
            && !headers
                .keys()
                .any(|k| k.trim().eq_ignore_ascii_case("user-agent"))
        {
            headers.insert(
                "User-Agent".to_string(),
                Value::String(
                    "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 \
                     (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
                        .to_string(),
                ),
            );
        }
    }
    if ptype != "ss" && network == "grpc" {
        if !matches!(item.get("grpc-opts"), Some(Value::Object(_))) {
            item.insert("grpc-opts".to_string(), Value::Object(Map::new()));
        }
        if let Some(grpc_opts) = item.get_mut("grpc-opts").and_then(Value::as_object_mut)
            && grpc_opts
                .get("ping-interval")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                <= 0
        {
            grpc_opts.insert("ping-interval".to_string(), Value::Number(25.into()));
        }
    }
}

fn optimize_hysteria2_proxy(item: &mut Map<String, Value>) {
    item.entry("udp".to_string()).or_insert(Value::Bool(true));
    let up_bps = parse_rate_bps(item.get("up"));
    let down_bps = parse_rate_bps(item.get("down"));
    let max_cap = 300 * 1000 * 1000 / 8;
    let low_up = up_bps > 0 && up_bps <= max_cap;
    let low_down = down_bps > 0 && down_bps <= max_cap;
    let is_low_cap = if up_bps > 0 && down_bps > 0 {
        low_up && low_down
    } else {
        low_up || low_down
    };
    if is_low_cap {
        item.shift_remove("up");
        item.shift_remove("down");
    }
    item.entry("initial-stream-receive-window".to_string())
        .or_insert_with(|| Value::Number((8 * 1024 * 1024u64).into()));
    item.entry("max-stream-receive-window".to_string())
        .or_insert_with(|| Value::Number((16 * 1024 * 1024u64).into()));
    item.entry("initial-connection-receive-window".to_string())
        .or_insert_with(|| Value::Number((24 * 1024 * 1024u64).into()));
    item.entry("max-connection-receive-window".to_string())
        .or_insert_with(|| Value::Number((48 * 1024 * 1024u64).into()));
}

fn disable_proxy_provider_health_checks(root: &mut Map<String, Value>) {
    let Some(providers) = root
        .get_mut("proxy-providers")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    for provider in providers.values_mut() {
        if let Some(hc) = provider
            .as_object_mut()
            .and_then(|p| p.get_mut("health-check"))
            .and_then(Value::as_object_mut)
        {
            hc.insert("enable".to_string(), Value::Bool(false));
            hc.shift_remove("interval");
        }
    }
}

fn dummy_proxy_name_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(剩余流量|套餐到期|距离下次重置|官网|群组|频道|traffic\s*[:：]|expire\s*[:：]|dung\s*lượng\s*[:：]|hạn\s*(?:sử\s*)?d[uùụ]ng\s*[:：])",
        )
        .ok()
    })
    .as_ref()
}

fn is_dummy_info_proxy_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    dummy_proxy_name_regex().is_some_and(|re| re.is_match(trimmed))
}

fn is_dummy_proxy_map(map: &Map<String, Value>) -> bool {
    if let Some(name) = map.get("name").and_then(Value::as_str)
        && is_dummy_info_proxy_name(name)
    {
        return true;
    }
    let server = map
        .get("server")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(
        server.as_str(),
        "127.0.0.1" | "0.0.0.0" | "localhost" | "::1" | "::" | "example.com"
    ) || server.ends_with(".invalid")
        || server.ends_with(".local")
    {
        return true;
    }
    if let Some(port_val) = map.get("port") {
        let port = port_val
            .as_u64()
            .or_else(|| port_val.as_str().and_then(|s| s.trim().parse::<u64>().ok()));
        if let Some(p) = port
            && p <= 1
        {
            return true;
        }
    }
    false
}

fn collect_dummy_proxy_names(root: &Map<String, Value>) -> HashSet<String> {
    let mut names = HashSet::new();
    let Some(proxies) = root.get("proxies").and_then(Value::as_array) else {
        return names;
    };
    for item in proxies {
        if let Some(map) = item.as_object()
            && is_dummy_proxy_map(map)
            && let Some(name) = map.get("name").and_then(Value::as_str)
        {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                names.insert(trimmed.to_string());
            }
        }
    }
    names
}

fn is_sensitive_host_domain(domain: &str) -> bool {
    let lower = domain.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".local")
        || lower.ends_with(".lan")
        || ANDROID_DOT_HOSTS.contains(&lower.as_str())
    {
        return false;
    }
    SENSITIVE_HOST_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn is_safe_loopback_value(value: &Value) -> bool {
    let is_safe_scalar = |v: &Value| {
        v.as_str().is_some_and(|s| {
            matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "127.0.0.1" | "::1" | "0.0.0.0" | "localhost"
            )
        })
    };
    match value {
        Value::Array(items) => !items.is_empty() && items.iter().all(is_safe_scalar),
        other => is_safe_scalar(other),
    }
}

fn sanitize_untrusted_hosts(root: &mut Map<String, Value>) {
    let Some(hosts) = root.get_mut("hosts").and_then(Value::as_object_mut) else {
        return;
    };
    hosts.retain(|domain, value| {
        !(is_sensitive_host_domain(domain) && !is_safe_loopback_value(value))
    });
}

const BUILTIN_PROXY_TARGETS: &[&str] = &["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"];

fn reorder_dummy_selector_proxies(root: &mut Map<String, Value>) {
    let dummy_names = collect_dummy_proxy_names(root);
    let Some(groups) = root.get_mut("proxy-groups").and_then(Value::as_array_mut) else {
        return;
    };
    for group_val in groups.iter_mut() {
        let Some(group) = group_val.as_object_mut() else {
            continue;
        };
        let group_type = group
            .get("type")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if group_type != "select" {
            continue;
        }
        let Some(members) = group.get_mut("proxies").and_then(Value::as_array_mut) else {
            continue;
        };
        if members.len() < 2 {
            continue;
        }
        let is_dummy_member = |val: &Value| {
            val.as_str().is_some_and(|s| {
                let t = s.trim();
                dummy_names.contains(t) || is_dummy_info_proxy_name(t)
            })
        };
        if !members.iter().any(is_dummy_member) {
            continue;
        }
        let mut regular = Vec::with_capacity(members.len());
        let mut dummy = Vec::new();
        let mut builtins = Vec::new();
        for item in members.drain(..) {
            if item
                .as_str()
                .is_some_and(|s| BUILTIN_PROXY_TARGETS.contains(&s.trim()))
            {
                builtins.push(item);
            } else if is_dummy_member(&item) {
                dummy.push(item);
            } else {
                regular.push(item);
            }
        }
        regular.extend(dummy);
        regular.extend(builtins);
        *members = regular;
    }
}

fn upgrade_proxy_groups_to_smart(root: &mut Map<String, Value>) {
    let dummy_names = collect_dummy_proxy_names(root);
    let Some(groups) = root.get_mut("proxy-groups").and_then(Value::as_array_mut) else {
        return;
    };
    for group_val in groups.iter_mut() {
        let Some(group) = group_val.as_object_mut() else {
            continue;
        };
        let group_type = group
            .get("type")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if group_type != "url-test" && group_type != "fallback" {
            continue;
        }
        let has_providers = group
            .get("use")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty());
        let mut real_member_count = 0usize;
        let mut replacement_members: Option<Vec<Value>> = None;
        if let Some(members) = group.get("proxies").and_then(Value::as_array)
            && !members.is_empty()
        {
            let filtered: Vec<Value> = members
                .iter()
                .filter(|item| {
                    item.as_str().is_none_or(|s| {
                        let t = s.trim();
                        !dummy_names.contains(t) && !is_dummy_info_proxy_name(t)
                    })
                })
                .cloned()
                .collect();
            real_member_count = filtered.len();
            if filtered.len() < members.len() {
                replacement_members = Some(filtered);
            }
        }
        if real_member_count < 2 && !has_providers {
            continue;
        }
        if let Some(filtered) = replacement_members {
            if filtered.is_empty() {
                group.shift_remove("proxies");
            } else {
                group.insert("proxies".to_string(), Value::Array(filtered));
            }
        }
        group.insert("type".to_string(), Value::String("smart".to_string()));
    }
}

fn sanitize_domain(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(&trimmed);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return String::new();
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return String::new();
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 {
        return String::new();
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return String::new();
        }
        let bytes = label.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            let ok = b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || (b == b'-' && i > 0 && i + 1 < bytes.len());
            if !ok {
                return String::new();
            }
        }
    }
    trimmed.to_string()
}

fn sanitize_decoy_method(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "hello" | "decoy222" | "clienthello" => "hello",
        "swap" | "fullhello" => "swap",
        "get" => "get",
        "post" => "post",
        "hex" => "hex",
        _ => DEFAULT_DECOY_METHOD,
    }
}

fn sanitize_decoy_drop_mode(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ipopt" => "ipopt",
        "md5" => "md5",
        _ => DEFAULT_DECOY_DROP_MODE,
    }
}

fn sanitize_decoy_hex(raw: &str) -> String {
    let compact: String = raw
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let stripped = compact.strip_prefix("0x").unwrap_or(&compact);
    if stripped.len() < 12 || (stripped.len() & 1) != 0 {
        return String::new();
    }
    if !stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
        return String::new();
    }
    stripped.to_string()
}

fn sanitize_fragment_range(raw: &str, fallback: &str) -> String {
    let mut parts = Vec::new();
    for item in raw.split(',') {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        if let Some((left, right)) = s.split_once('-') {
            if let (Ok(a), Ok(b)) = (left.trim().parse::<u16>(), right.trim().parse::<u16>()) {
                let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                if lo == hi {
                    parts.push(lo.to_string());
                } else {
                    parts.push(format!("{lo}-{hi}"));
                }
            }
        } else if let Ok(v) = s.parse::<u16>() {
            parts.push(v.to_string());
        }
    }
    if parts.is_empty() {
        fallback.to_string()
    } else {
        parts.join(",")
    }
}

fn is_explicit_true(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(true)) => true,
        Some(Value::String(s)) => s.trim().eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn is_explicit_false(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(false)) => true,
        Some(Value::String(s)) => s.trim().eq_ignore_ascii_case("false"),
        _ => false,
    }
}

fn host_field(value: Option<&Value>) -> String {
    match value {
        Some(Value::Array(items)) => items
            .first()
            .and_then(Value::as_str)
            .map(sanitize_domain)
            .unwrap_or_default(),
        Some(Value::String(s)) => sanitize_domain(s),
        _ => String::new(),
    }
}

fn header_host(opts: Option<&Map<String, Value>>) -> String {
    let Some(headers) = opts
        .and_then(|m| m.get("headers"))
        .and_then(Value::as_object)
    else {
        return String::new();
    };
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host") {
            return host_field(Some(v));
        }
    }
    String::new()
}

fn effective_sni_of(proxy: &Map<String, Value>, fallback_server_domain: &str) -> String {
    let plugin_opts = proxy.get("plugin-opts").and_then(Value::as_object);
    let xhttp_opts = proxy.get("xhttp-opts").and_then(Value::as_object);
    let candidates = [
        host_field(proxy.get("servername")),
        host_field(proxy.get("sni")),
        header_host(proxy.get("ws-opts").and_then(Value::as_object)),
        header_host(proxy.get("http-opts").and_then(Value::as_object)),
        host_field(
            proxy
                .get("h2-opts")
                .and_then(Value::as_object)
                .and_then(|m| m.get("host")),
        ),
        host_field(xhttp_opts.and_then(|m| m.get("host"))),
        header_host(xhttp_opts),
        header_host(plugin_opts),
        host_field(plugin_opts.and_then(|m| m.get("host"))),
    ];
    for c in candidates {
        if !c.is_empty() {
            return c;
        }
    }
    fallback_server_domain.to_string()
}

fn is_carrier_zero_rated_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    CARRIER_ZERO_RATED_KEYWORDS
        .iter()
        .any(|kw| lower.contains(kw))
}

fn has_non_empty_decoy_opts(map: &Map<String, Value>) -> bool {
    map.get("decoy-opts")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty())
}

fn has_tls(proxy: &Map<String, Value>, proxy_type: &str, inherit_tls: bool) -> bool {
    if proxy_type == "ss" {
        let plugin = proxy
            .get("plugin")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if (plugin == "v2ray-plugin" || plugin == "gost-plugin")
            && let Some(opts) = proxy.get("plugin-opts").and_then(Value::as_object)
        {
            return is_explicit_true(opts.get("tls"));
        }
        return false;
    }
    if proxy_type == "snell" {
        return false;
    }
    if proxy.get("reality-opts").is_some_and(|v| !v.is_null()) {
        return true;
    }
    if is_explicit_false(proxy.get("tls")) {
        return false;
    }
    if ALWAYS_TLS_TYPES.contains(&proxy_type) {
        return true;
    }
    if is_explicit_true(proxy.get("tls")) || inherit_tls {
        return true;
    }
    !host_field(proxy.get("servername")).is_empty() || !host_field(proxy.get("sni")).is_empty()
}

fn pick_decoy_sni(
    proxy: &Map<String, Value>,
    spec: &TlsEvasionSpec,
    fallback_server: Option<&str>,
    fallback_servername: Option<&str>,
) -> String {
    if !spec.custom_decoy_sni.is_empty() {
        return spec.custom_decoy_sni.clone();
    }
    if !spec.auto_decoy_sni {
        return String::new();
    }
    let raw_server = proxy
        .get("server")
        .and_then(Value::as_str)
        .or(fallback_server)
        .unwrap_or_default();
    let server_domain = sanitize_domain(raw_server);
    if server_domain.is_empty() {
        return String::new();
    }
    let mut effective_sni = effective_sni_of(proxy, "");
    if effective_sni.is_empty()
        && let Some(fb) = fallback_servername
    {
        effective_sni = sanitize_domain(fb);
    }
    if effective_sni.is_empty() || server_domain == effective_sni {
        return String::new();
    }
    if is_carrier_zero_rated_host(&effective_sni) && !is_carrier_zero_rated_host(&server_domain) {
        return String::new();
    }
    server_domain
}

fn build_fragment_value(spec: &TlsEvasionSpec, mode: &str) -> Value {
    let mut map = Map::new();
    map.insert("enable".to_string(), Value::Bool(true));
    map.insert(
        "length".to_string(),
        Value::String(spec.fragment_length.clone()),
    );
    map.insert(
        "interval".to_string(),
        Value::String(spec.fragment_interval.clone()),
    );
    if mode != "tls" {
        map.insert("mode".to_string(), Value::String(mode.to_string()));
    }
    if spec.fragment_max_split > 0 {
        map.insert(
            "max-split".to_string(),
            Value::Number(spec.fragment_max_split.into()),
        );
    }
    Value::Object(map)
}

fn apply_evasion_to_target(
    target: &mut Map<String, Value>,
    spec: &TlsEvasionSpec,
    target_has_tls: bool,
    fallback_server: Option<&str>,
    fallback_servername: Option<&str>,
) {
    if !target_has_tls {
        if spec.raw_tcp_split && target.get("tls-fragment").is_none_or(Value::is_null) {
            target.insert(
                "tls-fragment".to_string(),
                build_fragment_value(spec, "tcp"),
            );
        }
        return;
    }

    if has_non_empty_decoy_opts(target) {
        target.remove("tfo");
        target.remove("mptcp");
    } else {
        let (hex, decoy_sni) = if spec.decoy_method == "hex" {
            // Never fall back to auto SNI when hex mode is explicitly chosen with empty/invalid hex.
            if spec.decoy_hex.is_empty() {
                ("", String::new())
            } else {
                (spec.decoy_hex.as_str(), String::new())
            }
        } else {
            (
                "",
                pick_decoy_sni(target, spec, fallback_server, fallback_servername),
            )
        };
        if !hex.is_empty() || !decoy_sni.is_empty() {
            let mut decoy = Map::new();
            if !decoy_sni.is_empty() {
                decoy.insert("sni".to_string(), Value::String(decoy_sni));
            }
            decoy.insert(
                "method".to_string(),
                Value::String(spec.decoy_method.clone()),
            );
            if !hex.is_empty() {
                decoy.insert("hex".to_string(), Value::String(hex.to_string()));
            }
            if spec.decoy_ttl > 0 {
                decoy.insert("ttl".to_string(), Value::Number(spec.decoy_ttl.into()));
            } else if spec.decoy_drop_mode != DEFAULT_DECOY_DROP_MODE {
                decoy.insert(
                    "drop".to_string(),
                    Value::String(spec.decoy_drop_mode.clone()),
                );
            }
            target.insert("decoy-opts".to_string(), Value::Object(decoy));
            target.remove("tfo");
            target.remove("mptcp");
        }
    }

    if spec.tls_fragment && target.get("tls-fragment").is_none_or(Value::is_null) {
        target.insert(
            "tls-fragment".to_string(),
            build_fragment_value(spec, "tls"),
        );
    }
}

fn apply_tls_evasion(root: &mut Map<String, Value>, spec: &TlsEvasionSpec) {
    let Some(proxies) = root.get_mut("proxies").and_then(Value::as_array_mut) else {
        return;
    };
    for proxy_val in proxies.iter_mut() {
        let Some(proxy) = proxy_val.as_object_mut() else {
            continue;
        };
        let proxy_type = proxy
            .get("type")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if !ELIGIBLE_DECOY_TYPES.contains(&proxy_type.as_str()) {
            continue;
        }
        let network = proxy
            .get("network")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if NON_TCP_NETWORKS.contains(&network.as_str()) {
            continue;
        }
        let parent_tls = has_tls(proxy, &proxy_type, false);
        let parent_server = proxy
            .get("server")
            .and_then(Value::as_str)
            .map(str::to_string);
        let parent_sni = effective_sni_of(proxy, "");
        apply_evasion_to_target(proxy, spec, parent_tls, None, None);

        if let Some(xhttp) = proxy.get_mut("xhttp-opts").and_then(Value::as_object_mut)
            && let Some(download) = xhttp
                .get_mut("download-settings")
                .and_then(Value::as_object_mut)
        {
            let dl_tls = has_tls(download, &proxy_type, parent_tls);
            apply_evasion_to_target(
                download,
                spec,
                dl_tls,
                parent_server.as_deref(),
                Some(parent_sni.as_str()),
            );
        }
    }
}

fn set_host_header(opts: &mut Map<String, Value>, host_value: Value) {
    let headers = match opts.get_mut("headers") {
        Some(Value::Object(existing)) => existing,
        _ => {
            opts.insert("headers".to_string(), Value::Object(Map::new()));
            let Some(Value::Object(created)) = opts.get_mut("headers") else {
                return;
            };
            created
        }
    };
    headers.retain(|k, _| !k.eq_ignore_ascii_case("host"));
    headers.insert("Host".to_string(), host_value);
}

fn rewrite_xhttp_sni(xhttp: &mut Map<String, Value>, safe_host: &str, parent_tls: bool) {
    set_host_header(xhttp, Value::String(safe_host.to_string()));
    xhttp.insert("host".to_string(), Value::String(safe_host.to_string()));
    if let Some(download) = xhttp
        .get_mut("download-settings")
        .and_then(Value::as_object_mut)
        && download.get("reality-opts").is_none_or(Value::is_null)
    {
        set_host_header(download, Value::String(safe_host.to_string()));
        download.insert("host".to_string(), Value::String(safe_host.to_string()));
        let download_has_tls = !is_explicit_false(download.get("tls"))
            && (is_explicit_true(download.get("tls"))
                || download.get("servername").is_some_and(|v| !v.is_null())
                || parent_tls);
        if download_has_tls {
            download.insert(
                "servername".to_string(),
                Value::String(safe_host.to_string()),
            );
            download.insert("skip-cert-verify".to_string(), Value::Bool(true));
        }
    }
}

fn rewrite_transport_hosts(proxy: &mut Map<String, Value>, safe_host: &str, parent_tls: bool) {
    if let Some(ws) = proxy.get_mut("ws-opts").and_then(Value::as_object_mut) {
        set_host_header(ws, Value::String(safe_host.to_string()));
    }
    if let Some(http) = proxy.get_mut("http-opts").and_then(Value::as_object_mut) {
        set_host_header(
            http,
            Value::Array(vec![Value::String(safe_host.to_string())]),
        );
    }
    if let Some(h2) = proxy.get_mut("h2-opts").and_then(Value::as_object_mut) {
        h2.insert(
            "host".to_string(),
            Value::Array(vec![Value::String(safe_host.to_string())]),
        );
    }
    if let Some(xhttp) = proxy.get_mut("xhttp-opts").and_then(Value::as_object_mut) {
        rewrite_xhttp_sni(xhttp, safe_host, parent_tls);
    }
}

fn apply_sni_override(root: &mut Map<String, Value>, safe_host: &str) {
    root.shift_remove("x-sni-override");
    let Some(proxies) = root.get_mut("proxies").and_then(Value::as_array_mut) else {
        return;
    };
    for proxy_val in proxies.iter_mut() {
        let Some(proxy) = proxy_val.as_object_mut() else {
            continue;
        };
        if proxy.get("reality-opts").is_some_and(|v| !v.is_null()) {
            continue;
        }
        let proxy_type = proxy
            .get("type")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        match proxy_type.as_str() {
            "vless" | "vmess" => {
                let proxy_has_tls = !is_explicit_false(proxy.get("tls"))
                    && (is_explicit_true(proxy.get("tls"))
                        || proxy.get("servername").is_some_and(|v| !v.is_null()));
                if proxy_has_tls {
                    proxy.insert(
                        "servername".to_string(),
                        Value::String(safe_host.to_string()),
                    );
                    proxy.insert("skip-cert-verify".to_string(), Value::Bool(true));
                }
                rewrite_transport_hosts(proxy, safe_host, proxy_has_tls);
            }
            "trojan" | "hysteria2" | "tuic" | "anytls" => {
                proxy.insert("sni".to_string(), Value::String(safe_host.to_string()));
                proxy.insert("skip-cert-verify".to_string(), Value::Bool(true));
                rewrite_transport_hosts(proxy, safe_host, true);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use crate::merge::merge_document;
    use crate::raw::RawConfig;

    #[test]
    fn merge_document_applies_and_strips_flclash_transform() {
        let base_profile = r#"
proxies:
  - name: "Remaining Traffic: 10 GB"
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
  - name: "VN-Vless"
    type: vless
    server: vps.example.net
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: m.cdn.example.com
    tfo: true
    ws-opts:
      path: /ws
      headers:
        Host: m.cdn.example.com
  - name: "VN-Reality"
    type: vless
    server: real.example.net
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: www.microsoft.com
    tfo: true
    reality-opts:
      public-key: abcdef
  - name: "Plain-SS"
    type: ss
    server: ss.example.net
    port: 8388
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: "Auto"
    type: url-test
    proxies:
      - "Remaining Traffic: 10 GB"
      - "VN-Vless"
      - "VN-Reality"
  - name: "Manual"
    type: select
    proxies:
      - "Remaining Traffic: 10 GB"
      - "VN-Vless"
rules:
  - MATCH,Auto
"#;
        let overlay = r#"
hosts:
  online.vietcombank.com.vn: 203.0.113.10
  ads.example.com: 127.0.0.1
  dns.google:
    - 8.8.8.8
x-flclash-transform:
  android-hygiene: true
  smart-group-upgrade: true
  sni-override: dl.kgvn.garenanow.com
  tls-evasion:
    auto-decoy-sni: true
    decoy-method: hello
    tls-fragment: true
    fragment-length: "30-60"
    fragment-interval: "0"
    raw-tcp-split: true
"#;

        let merged = merge_document(base_profile.as_bytes(), overlay, None).unwrap();
        assert!(!merged.root.contains_key(super::TRANSFORM_KEY));

        let raw = RawConfig::from_document(merged).unwrap();
        assert!(!raw.hosts.contains_key("online.vietcombank.com.vn"));
        assert!(raw.hosts.contains_key("ads.example.com"));
        assert!(raw.hosts.contains_key("dns.google"));

        let auto_group = raw
            .proxy_groups
            .iter()
            .find(|g| g.get("name").and_then(|v| v.as_str()) == Some("Auto"))
            .unwrap();
        assert_eq!(
            auto_group.get("type").and_then(|v| v.as_str()),
            Some("smart")
        );
        let auto_members = auto_group
            .get("proxies")
            .and_then(|v| v.as_array())
            .unwrap();
        assert_eq!(auto_members.len(), 2);

        let manual_group = raw
            .proxy_groups
            .iter()
            .find(|g| g.get("name").and_then(|v| v.as_str()) == Some("Manual"))
            .unwrap();
        let manual_members = manual_group
            .get("proxies")
            .and_then(|v| v.as_array())
            .unwrap();
        assert_eq!(manual_members[0].as_str(), Some("VN-Vless"));

        let vless = raw
            .proxies
            .iter()
            .find(|p| p.get("name").and_then(|v| v.as_str()) == Some("VN-Vless"))
            .unwrap();
        assert_eq!(
            vless.get("servername").and_then(|v| v.as_str()),
            Some("dl.kgvn.garenanow.com")
        );
        assert_eq!(
            vless.get("skip-cert-verify").and_then(|v| v.as_bool()),
            Some(true)
        );
        // SNI override runs before TLS evasion, so zero-rated override prevents non-zero-rated decoy SNI.
        assert!(vless.get("decoy-opts").is_none());
        assert!(vless.get("tls-fragment").is_some());

        let reality = raw
            .proxies
            .iter()
            .find(|p| p.get("name").and_then(|v| v.as_str()) == Some("VN-Reality"))
            .unwrap();
        assert_eq!(
            reality.get("servername").and_then(|v| v.as_str()),
            Some("www.microsoft.com")
        );
        assert!(reality.get("decoy-opts").is_some());
        assert!(reality.get("tfo").is_none());

        let ss = raw
            .proxies
            .iter()
            .find(|p| p.get("name").and_then(|v| v.as_str()) == Some("Plain-SS"))
            .unwrap();
        assert_eq!(
            ss.get("tls-fragment")
                .and_then(|v| v.get("mode"))
                .and_then(|v| v.as_str()),
            Some("tcp")
        );
    }

    #[test]
    fn auto_decoy_respects_carrier_zero_rated_sni_guard() {
        let base_profile = r#"
proxies:
  - name: "TikTok-Node"
    type: vless
    server: my-vps.example.net
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: m.tiktok.com
"#;
        let overlay = r#"
x-flclash-transform:
  tls-evasion:
    auto-decoy-sni: true
    decoy-method: hello
    tls-fragment: true
"#;
        let merged = merge_document(base_profile.as_bytes(), overlay, None).unwrap();
        let raw = RawConfig::from_document(merged).unwrap();
        let node = &raw.proxies[0];
        assert!(node.get("decoy-opts").is_none());
        assert!(node.get("tls-fragment").is_some());
    }

    #[test]
    fn hex_decoy_method_with_empty_or_short_hex_does_not_emit_decoy_opts() {
        let base_profile = r#"
proxies:
  - name: "Node-Hex"
    type: vless
    server: vps.example.net
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: m.cdn.example.com
"#;
        for bad_hex in ["", "aabbcc", "0x1122334455", "zzzzzzzzzzzz"] {
            let overlay = format!(
                r#"
x-flclash-transform:
  tls-evasion:
    auto-decoy-sni: true
    decoy-method: hex
    decoy-hex: "{bad_hex}"
    tls-fragment: true
"#
            );
            let merged = merge_document(base_profile.as_bytes(), &overlay, None).unwrap();
            let raw = RawConfig::from_document(merged).unwrap();
            let node = &raw.proxies[0];
            assert!(
                node.get("decoy-opts").is_none(),
                "bad hex {bad_hex:?} must not emit decoy-opts"
            );
            assert!(
                node.get("tls-fragment").is_some(),
                "tls-fragment must still apply when hex decoy is skipped"
            );
        }

        let valid_overlay = r#"
x-flclash-transform:
  tls-evasion:
    auto-decoy-sni: true
    decoy-method: hex
    decoy-hex: "0x0102 0304 0506"
    tls-fragment: true
"#;
        let merged = merge_document(base_profile.as_bytes(), valid_overlay, None).unwrap();
        let raw = RawConfig::from_document(merged).unwrap();
        let decoy = raw.proxies[0]
            .get("decoy-opts")
            .and_then(|v| v.as_object())
            .unwrap();
        assert_eq!(decoy.get("method").and_then(|v| v.as_str()), Some("hex"));
        assert_eq!(
            decoy.get("hex").and_then(|v| v.as_str()),
            Some("010203040506")
        );
        assert!(decoy.get("sni").is_none());
    }

    #[test]
    fn sni_override_to_zero_rated_host_runs_before_auto_decoy_guard() {
        let base_profile = r#"
proxies:
  - name: "Normal-Node"
    type: vless
    server: vps.example.net
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: normal.example.com
"#;
        let overlay = r#"
x-flclash-transform:
  sni-override: dl.kgvn.garenanow.com
  tls-evasion:
    auto-decoy-sni: true
    decoy-method: hello
    tls-fragment: true
"#;
        let merged = merge_document(base_profile.as_bytes(), overlay, None).unwrap();
        let raw = RawConfig::from_document(merged).unwrap();
        let node = &raw.proxies[0];
        assert_eq!(
            node.get("servername").and_then(|v| v.as_str()),
            Some("dl.kgvn.garenanow.com")
        );
        assert!(
            node.get("decoy-opts").is_none(),
            "zero-rated sni-override must suppress non-zero-rated auto decoy SNI"
        );
        assert!(node.get("tls-fragment").is_some());
    }

    #[test]
    fn smart_group_upgrade_skips_dummy_only_and_single_real_groups_without_mutating() {
        let base_profile = r#"
proxies:
  - name: "Hạn sử dụng: 2027-01-01"
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
  - name: "Dummy Local"
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
  - name: "Node-A"
    type: vless
    server: 10.1.0.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
proxy-providers:
  sub:
    type: file
    path: ./sub.yaml
proxy-groups:
  - name: "OnlyDummies"
    type: url-test
    proxies:
      - "Hạn sử dụng: 2027-01-01"
      - "Dummy Local"
  - name: "OneRealOneDummy"
    type: fallback
    proxies:
      - "Hạn sử dụng: 2027-01-01"
      - "Node-A"
  - name: "DummyPlusProvider"
    type: url-test
    proxies:
      - "Hạn sử dụng: 2027-01-01"
    use:
      - sub
"#;
        let overlay = r#"
x-flclash-transform:
  smart-group-upgrade: true
"#;
        let merged = merge_document(base_profile.as_bytes(), overlay, None).unwrap();
        let raw = RawConfig::from_document(merged).unwrap();

        let only_dummies = raw
            .proxy_groups
            .iter()
            .find(|g| g.get("name").and_then(|v| v.as_str()) == Some("OnlyDummies"))
            .unwrap();
        assert_eq!(
            only_dummies.get("type").and_then(|v| v.as_str()),
            Some("url-test")
        );
        assert_eq!(
            only_dummies
                .get("proxies")
                .and_then(|v| v.as_array())
                .map(Vec::len),
            Some(2)
        );

        let one_real = raw
            .proxy_groups
            .iter()
            .find(|g| g.get("name").and_then(|v| v.as_str()) == Some("OneRealOneDummy"))
            .unwrap();
        assert_eq!(
            one_real.get("type").and_then(|v| v.as_str()),
            Some("fallback")
        );
        assert_eq!(
            one_real
                .get("proxies")
                .and_then(|v| v.as_array())
                .map(Vec::len),
            Some(2)
        );

        let provider_group = raw
            .proxy_groups
            .iter()
            .find(|g| g.get("name").and_then(|v| v.as_str()) == Some("DummyPlusProvider"))
            .unwrap();
        assert_eq!(
            provider_group.get("type").and_then(|v| v.as_str()),
            Some("smart")
        );
        assert!(provider_group.get("proxies").is_none());
    }

    #[test]
    fn reorder_dummy_selector_keeps_builtins_after_real_nodes_even_when_dummy_not_first() {
        let base_profile = r#"
proxies:
  - name: "Remaining Traffic: 10 GB"
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
  - name: "VN-1"
    type: vless
    server: vn.example.net
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
proxy-groups:
  - name: "DummyFirstWithDirect"
    type: select
    proxies:
      - "Remaining Traffic: 10 GB"
      - "DIRECT"
      - "VN-1"
  - name: "DirectBeforeDummy"
    type: select
    proxies:
      - "DIRECT"
      - "Remaining Traffic: 10 GB"
      - "VN-1"
  - name: "NoDummiesKeepDirect"
    type: select
    proxies:
      - "DIRECT"
      - "VN-1"
"#;
        let overlay = r#"
x-flclash-transform:
  android-hygiene: true
"#;
        let merged = merge_document(base_profile.as_bytes(), overlay, None).unwrap();
        let raw = RawConfig::from_document(merged).unwrap();
        let members_of = |name: &str| -> Vec<&str> {
            raw.proxy_groups
                .iter()
                .find(|g| g.get("name").and_then(|v| v.as_str()) == Some(name))
                .unwrap()
                .get("proxies")
                .and_then(|v| v.as_array())
                .unwrap()
                .iter()
                .filter_map(|v| v.as_str())
                .collect()
        };

        assert_eq!(
            members_of("DummyFirstWithDirect"),
            vec!["VN-1", "Remaining Traffic: 10 GB", "DIRECT"]
        );
        assert_eq!(
            members_of("DirectBeforeDummy"),
            vec!["VN-1", "Remaining Traffic: 10 GB", "DIRECT"]
        );
        assert_eq!(members_of("NoDummiesKeepDirect"), vec!["DIRECT", "VN-1"]);
    }

    #[test]
    fn optimize_4g_nodes_updates_stream_hy2_wg_tuic_and_respects_ipv6() {
        let base_profile = r#"
proxies:
  - name: "vless-reality"
    type: vless
    server: reality.example.net
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    reality-opts:
      public-key: abc
  - name: "vmess-ws"
    type: vmess
    server: ws.example.net
    port: 80
    uuid: 11111111-1111-1111-1111-111111111111
    alterId: 0
    cipher: auto
    network: ws
    ws-opts:
      path: /ws
  - name: "trojan-grpc"
    type: trojan
    server: grpc.example.net
    port: 443
    password: pw
    network: grpc
    grpc-opts:
      grpc-service-name: svc
      ping-interval: 0
  - name: "anytls-v6"
    type: anytls
    server: "2001:db8::1"
    port: 443
    password: pw
  - name: "ss-plain"
    type: ss
    server: ss.example.net
    port: 8388
    cipher: aes-128-gcm
    password: pw
  - name: "hy2-low"
    type: hysteria2
    server: hy2.example.net
    port: 443
    password: pw
    up: "100 Mbps"
    down: 200
  - name: "hy2-high"
    type: hysteria2
    server: hy2hi.example.net
    port: 443
    password: pw
    up: "100 Mbps"
    down: "500 Mbps"
  - name: "wg"
    type: wireguard
    server: wg.example.net
    port: 51820
    ip: 10.0.0.2
    private-key: k1
    public-key: k2
    mtu: 1420
  - name: "tuic"
    type: tuic
    server: tuic.example.net
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    password: pw
"#;
        let overlay = r#"
x-flclash-transform:
  optimize-4g-nodes: true
  allow-ipv6: false
"#;
        let merged = merge_document(base_profile.as_bytes(), overlay, None).unwrap();
        let raw = RawConfig::from_document(merged).unwrap();
        let by_name = |name: &str| {
            raw.proxies
                .iter()
                .find(|p| p.get("name").and_then(|v| v.as_str()) == Some(name))
                .unwrap()
        };

        let reality = by_name("vless-reality");
        assert_eq!(reality.get("udp").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            reality.get("packet-encoding").and_then(|v| v.as_str()),
            Some("xudp")
        );
        assert_eq!(
            reality.get("client-fingerprint").and_then(|v| v.as_str()),
            Some("chrome")
        );
        assert_eq!(
            reality.get("ip-version").and_then(|v| v.as_str()),
            Some("ipv4")
        );

        let vmess = by_name("vmess-ws");
        assert_eq!(vmess.get("udp").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            vmess.get("packet-encoding").and_then(|v| v.as_str()),
            Some("xudp")
        );
        assert!(vmess.get("client-fingerprint").is_none());
        let ua = vmess
            .get("ws-opts")
            .and_then(|v| v.as_object())
            .and_then(|m| m.get("headers"))
            .and_then(|v| v.as_object())
            .and_then(|m| m.get("User-Agent"))
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(ua.contains("Android 14"));

        let trojan = by_name("trojan-grpc");
        assert_eq!(
            trojan.get("client-fingerprint").and_then(|v| v.as_str()),
            Some("chrome120")
        );
        assert_eq!(
            trojan
                .get("grpc-opts")
                .and_then(|v| v.as_object())
                .and_then(|m| m.get("ping-interval"))
                .and_then(|v| v.as_i64()),
            Some(25)
        );

        let anytls = by_name("anytls-v6");
        assert_eq!(
            anytls.get("client-fingerprint").and_then(|v| v.as_str()),
            Some("chrome120")
        );
        assert!(
            anytls.get("ip-version").is_none(),
            "IPv6 literal server must not be forced to ipv4"
        );

        let ss = by_name("ss-plain");
        assert_eq!(ss.get("udp").and_then(|v| v.as_bool()), Some(true));
        assert!(ss.get("packet-encoding").is_none());
        assert!(ss.get("client-fingerprint").is_none());

        let hy2_low = by_name("hy2-low");
        assert_eq!(hy2_low.get("udp").and_then(|v| v.as_bool()), Some(true));
        assert!(hy2_low.get("up").is_none());
        assert!(hy2_low.get("down").is_none());
        assert_eq!(
            hy2_low
                .get("initial-stream-receive-window")
                .and_then(|v| v.as_u64()),
            Some(8 * 1024 * 1024)
        );
        assert_eq!(
            hy2_low
                .get("max-stream-receive-window")
                .and_then(|v| v.as_u64()),
            Some(16 * 1024 * 1024)
        );
        assert_eq!(
            hy2_low
                .get("initial-connection-receive-window")
                .and_then(|v| v.as_u64()),
            Some(24 * 1024 * 1024)
        );
        assert_eq!(
            hy2_low
                .get("max-connection-receive-window")
                .and_then(|v| v.as_u64()),
            Some(48 * 1024 * 1024)
        );

        let hy2_high = by_name("hy2-high");
        assert_eq!(
            hy2_high.get("up").and_then(|v| v.as_str()),
            Some("100 Mbps")
        );
        assert_eq!(
            hy2_high.get("down").and_then(|v| v.as_str()),
            Some("500 Mbps")
        );

        let wg = by_name("wg");
        assert_eq!(wg.get("mtu").and_then(|v| v.as_i64()), Some(1280));

        let tuic = by_name("tuic");
        assert_eq!(
            tuic.get("recv-window-conn").and_then(|v| v.as_u64()),
            Some(16 * 1024 * 1024)
        );
        assert_eq!(
            tuic.get("recv-window").and_then(|v| v.as_u64()),
            Some(48 * 1024 * 1024)
        );
    }

    #[test]
    fn optimize_4g_allow_ipv6_and_active_disables_provider_health_checks() {
        let base_profile = r#"
proxies:
  - name: "node"
    type: vless
    server: vless.example.net
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
proxy-providers:
  sub:
    type: file
    path: ./sub.yaml
    health-check:
      enable: true
      interval: 300
      url: https://www.gstatic.com/generate_204
"#;
        let overlay = r#"
x-flclash-transform:
  optimize-4g-nodes: true
  optimize-4g-active: true
  allow-ipv6: true
"#;
        let merged = merge_document(base_profile.as_bytes(), overlay, None).unwrap();
        let raw = RawConfig::from_document(merged).unwrap();
        assert!(raw.proxies[0].get("ip-version").is_none());

        let hc = raw
            .proxy_providers
            .get("sub")
            .and_then(|m| m.get("health-check"))
            .and_then(|v| v.as_object())
            .unwrap();
        assert_eq!(hc.get("enable").and_then(|v| v.as_bool()), Some(false));
        assert!(hc.get("interval").is_none());
        assert_eq!(
            hc.get("url").and_then(|v| v.as_str()),
            Some("https://www.gstatic.com/generate_204")
        );
    }
}
