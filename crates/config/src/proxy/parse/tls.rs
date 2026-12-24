use super::*;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

const ECH_BASE64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);

pub fn decode_ech_config(config: &str) -> std::result::Result<Vec<u8>, base64::DecodeError> {
    if config.bytes().any(|b| b == b'\r' || b == b'\n') {
        let stripped: Vec<u8> = config
            .bytes()
            .filter(|&b| b != b'\r' && b != b'\n')
            .collect();
        ECH_BASE64.decode(stripped)
    } else {
        ECH_BASE64.decode(config.as_bytes())
    }
}

pub(super) fn ech_opts(f: &mut Fields<'_>, caps: &Capabilities) -> R<Option<EchOpts>> {
    let Some(mut e) = f.sub("ech-opts")? else {
        return Ok(None);
    };
    let out = EchOpts {
        enable: e.boolean("enable")?,
        config: e.string("config")?,
        query_server_name: e.string("query-server-name")?,
    };
    if out.enable {
        if !caps.ech {
            return quarantine("option 'ech-opts' is not implemented yet");
        }
        if !out.config.is_empty() && decode_ech_config(&out.config).is_err() {
            return Err(Fail::Hard(ConfigError::new(
                "base64 decode ech config string failed",
            )));
        }
    }
    Ok(Some(out))
}

pub(super) fn reality_opts(f: &mut Fields<'_>) -> R<Option<RealityOpts>> {
    let Some(mut r) = f.sub("reality-opts")? else {
        return Ok(None);
    };
    let out = RealityOpts {
        public_key: r.req_string("public-key")?,
        short_id: r.string("short-id")?,
        support_x25519_mlkem768: r.boolean("support-x25519mlkem768")?,
    };
    r.finish()?;
    if !out.public_key.is_empty() {
        let key = URL_SAFE_NO_PAD.decode(out.public_key.as_bytes());
        if key.map(|k| k.len()) != Ok(32) {
            return Err(Fail::Hard(ConfigError::new("invalid REALITY public key")));
        }
        let hex_ok = out.short_id.len().is_multiple_of(2)
            && out.short_id.len() <= 16
            && out.short_id.bytes().all(|b| b.is_ascii_hexdigit());
        if !hex_ok {
            return Err(Fail::Hard(ConfigError::new("invalid REALITY short ID")));
        }
    }
    Ok(Some(out))
}

pub(super) fn jls_auth(mut f: Fields<'_>) -> R<JlsOpts> {
    let auth = JlsOpts {
        username: f.string("username")?,
        password: f.string("password")?,
    };
    if auth.username.is_empty() != auth.password.is_empty() {
        return Err(Fail::Hard(ConfigError::new(
            "jls: username and password are required",
        )));
    }
    Ok(auth)
}

pub(super) fn jls_opts(f: &mut Fields<'_>) -> R<Option<JlsOpts>> {
    let Some(o) = f.sub("jls-opts")? else {
        return Ok(None);
    };
    let auth = jls_auth(o)?;
    Ok((!auth.username.is_empty()).then_some(auth))
}

pub(super) fn jls_plugin(mut f: Fields<'_>) -> R<JlsPlugin> {
    let host = f.req_string("host")?;
    let alpn = if f.has("alpn") {
        f.strings("alpn")?
    } else {
        vec!["h2".into(), "http/1.1".into()]
    };
    let auth = JlsOpts {
        username: f.req_string("username")?,
        password: f.req_string("password")?,
    };
    if host.is_empty() || auth.username.is_empty() || auth.password.is_empty() {
        return Err(Fail::Hard(ConfigError::new(
            "jls: host, username and password are required",
        )));
    }
    Ok(JlsPlugin { host, auth, alpn })
}

pub(super) fn tls_opts(f: &mut Fields<'_>, name_key: &str, caps: &Capabilities) -> R<TlsOpts> {
    let mut tls = tls_fields(f, name_key, caps)?;
    tls.reality = reality_opts(f)?;
    tls.shadow_tls = shadow_tls_layer(f)?.flatten();
    tls.jls = jls_opts(f)?;
    Ok(tls)
}

/// mihomo `ShadowTLSOptions.Parse` (`adapter/outbound/shadowtls.go:10-15`): written with neither
/// a password nor a version it is off, and version 0 means 2.
pub(super) fn shadow_tls_layer(f: &mut Fields<'_>) -> R<Option<Option<ShadowTlsLayer>>> {
    let Some(mut o) = f.sub("shadow-tls-opts")? else {
        return Ok(None);
    };
    let password = o.string("password")?;
    let version = o.i64("version")?;
    if password.is_empty() && version == 0 {
        return Ok(Some(None));
    }
    let version = if version == 0 { 2 } else { version };
    let Some(version) = u8::try_from(version).ok().filter(|v| (1..=3).contains(v)) else {
        return quarantine("'shadow-tls-opts.version': unknown protocol version");
    };
    Ok(Some(Some(ShadowTlsLayer { password, version })))
}

/// mihomo reads `reality-opts` on vmess, vless and trojan only.
pub(super) fn tls_without_reality(
    f: &mut Fields<'_>,
    name_key: &str,
    caps: &Capabilities,
) -> R<TlsOpts> {
    f.ignore("reality-opts", "this type does not use REALITY");
    tls_fields(f, name_key, caps)
}

/// mihomo ignores `reality-opts` on WebSocket paths when TLS is enabled and no other security
/// mode conflicts with it (`adapter/outbound/vless.go:157-225`, `:546-556`).
pub(super) fn ignore_ws_reality(f: &mut Fields<'_>, tls: &TlsOpts, transport: &Transport) {
    if tls.enabled
        && tls.shadow_tls.is_none()
        && tls.jls.is_none()
        && tls
            .reality
            .as_ref()
            .is_some_and(|r| !r.public_key.is_empty())
        && matches!(transport, Transport::Ws(_))
    {
        f.ignore(
            "reality-opts",
            "REALITY is not used over the ws network; using plain TLS",
        );
    }
}

pub(super) fn decoy_opts(f: &mut Fields<'_>) -> R<Option<DecoyOpts>> {
    let Some(mut d) = f.sub("decoy-opts")? else {
        return Ok(None);
    };
    let sni = d
        .string("sni")?
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let method = d.string("method")?.trim().to_ascii_lowercase();
    let drop = d.string("drop")?.trim().to_ascii_lowercase();
    let ttl_raw = d.i64("ttl")?;
    let strict = d.boolean("strict")?;
    let hex = d.string("hex")?.trim().to_string();
    d.finish()?;
    if !(0..=255).contains(&ttl_raw) {
        return Err(Fail::Hard(ConfigError::new(
            "decoy-opts.ttl must be between 0 and 255",
        )));
    }
    let ttl = ttl_raw as u8;
    if !matches!(
        method.as_str(),
        "" | "hello" | "clienthello" | "swap" | "fullhello" | "get" | "post" | "hex"
    ) {
        return Err(Fail::Hard(ConfigError::new(
            "decoy-opts.method: unknown method",
        )));
    }
    let valid_drop = matches!(drop.as_str(), "" | "auto" | "ipopt" | "md5")
        || drop
            .parse::<u8>()
            .is_ok_and(|v| v >= 1 && v.to_string() == drop);
    if !valid_drop {
        return Err(Fail::Hard(ConfigError::new(
            "decoy-opts.drop: invalid drop mode",
        )));
    }
    if method == "hex" {
        let stripped = hex.strip_prefix("0x").unwrap_or(&hex);
        let decoded = hex_decode_bytes(stripped)
            .ok_or_else(|| Fail::Hard(ConfigError::new("decoy-opts.hex must be valid hex")))?;
        if decoded.len() <= 5 {
            return Err(Fail::Hard(ConfigError::new(
                "decoy-opts.hex must decode to more than 5 bytes",
            )));
        }
    } else if sni.is_empty() {
        return Ok(None);
    } else if !is_valid_decoy_host(&sni) {
        return Err(Fail::Hard(ConfigError::new(
            "decoy-opts.sni must be a domain name",
        )));
    }
    Ok(Some(DecoyOpts {
        sni,
        method,
        drop,
        ttl,
        strict,
        hex,
    }))
}

fn is_valid_decoy_host(name: &str) -> bool {
    if name.len() > 253 || name.parse::<std::net::IpAddr>().is_ok() || !name.contains('.') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

fn hex_decode_bytes(raw: &str) -> Option<Vec<u8>> {
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let bytes = raw.as_bytes();
    for &[b0, b1] in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(b0)?;
        let lo = hex_nibble(b1)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn tls_fragment_opts(f: &mut Fields<'_>) -> R<Option<TlsFragmentOpts>> {
    let Some(mut frag) = f.sub("tls-fragment")? else {
        return Ok(None);
    };
    let enable = if frag.has("enable") {
        frag.boolean("enable")?
    } else {
        true
    };
    let length = frag.string("length")?;
    let interval = frag.string("interval")?;
    let max_split_raw = frag.i64("max-split")?;
    let mode = frag.string("mode")?.trim().to_ascii_lowercase();
    frag.finish()?;
    if !matches!(mode.as_str(), "" | "tls" | "tcp") {
        return Err(Fail::Hard(ConfigError::new(
            "tls-fragment.mode must be tls or tcp",
        )));
    }
    if !enable {
        return Ok(None);
    }
    let max_split = u16::try_from(max_split_raw.clamp(0, i64::from(u16::MAX))).unwrap_or(0);
    Ok(Some(TlsFragmentOpts {
        enable: true,
        length: if length.trim().is_empty() {
            "50-100".to_string()
        } else {
            length
        },
        interval: if interval.trim().is_empty() {
            "10-20".to_string()
        } else {
            interval
        },
        max_split,
        mode: if mode.is_empty() {
            "tls".to_string()
        } else {
            mode
        },
    }))
}

fn tls_fields(f: &mut Fields<'_>, name_key: &str, caps: &Capabilities) -> R<TlsOpts> {
    Ok(TlsOpts {
        enabled: false,
        server_name: f.string(name_key)?,
        alpn: f.strings("alpn")?,
        alpn_set: f.has("alpn"),
        skip_cert_verify: f.boolean("skip-cert-verify")?,
        fingerprint: f.string("fingerprint")?,
        certificate: f.string("certificate")?,
        private_key: f.string("private-key")?,
        name_cert_verify: f.string("name-cert-verify")?,
        client_fingerprint: f.string("client-fingerprint")?,
        reality: None,
        jls: None,
        ech: ech_opts(f, caps)?,
        shadow_tls: None,
        decoy: decoy_opts(f)?,
        fragment: tls_fragment_opts(f)?,
    })
}

/// mihomo's socks5 and http nodes dial plain Go TLS: no ALPN, uTLS, REALITY or ECH.
pub(super) fn plain_tls(f: &mut Fields<'_>) -> R<TlsOpts> {
    for key in ["alpn", "client-fingerprint", "reality-opts", "ech-opts"] {
        f.ignore(key, "socks5 and http nodes dial plain TLS");
    }
    Ok(TlsOpts {
        enabled: f.boolean("tls")?,
        server_name: f.string("sni")?,
        skip_cert_verify: f.boolean("skip-cert-verify")?,
        fingerprint: f.string("fingerprint")?,
        certificate: f.string("certificate")?,
        private_key: f.string("private-key")?,
        name_cert_verify: f.string("name-cert-verify")?,
        decoy: decoy_opts(f)?,
        fragment: tls_fragment_opts(f)?,
        ..TlsOpts::default()
    })
}
