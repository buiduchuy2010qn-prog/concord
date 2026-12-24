use std::sync::Arc;

use concord_common::{SockOpts, SocketFactory};
use concord_config::proxy::{DecoyOpts, TlsFragmentOpts};
use concord_tls::{
    DecoyDropMode, DecoyEnvLookup, DecoyMethod, DecoyOptions, FragmentMode, TlsFragmentOptions,
    parse_range_list,
};
use concord_transport::current_dial_scope;

use crate::ctx::BuildError;

#[derive(Debug)]
struct EnvDecoy;

impl DecoyEnvLookup for EnvDecoy {
    fn current_sockets(&self) -> Option<(Arc<dyn SocketFactory>, SockOpts)> {
        let env = current_dial_scope()?.env?;
        Some((Arc::clone(&env.sockets), env.sock_opts.clone()))
    }
}

fn hex_decode_decoy(raw: &str) -> Result<Vec<u8>, BuildError> {
    let stripped = raw.strip_prefix("0x").unwrap_or(raw);
    if !stripped.len().is_multiple_of(2) {
        return Err(BuildError::invalid("decoy-opts.hex must have even length"));
    }
    let mut out = Vec::with_capacity(stripped.len() / 2);
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    for &[b0, b1] in stripped.as_bytes().as_chunks::<2>().0 {
        let (Some(hi), Some(lo)) = (nibble(b0), nibble(b1)) else {
            return Err(BuildError::invalid("decoy-opts.hex contains non-hex byte"));
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub(crate) type MappedDecoy = (Option<DecoyOptions>, Option<Arc<dyn DecoyEnvLookup>>);

pub(crate) fn map_decoy(
    decoy: Option<&DecoyOpts>,
    allow_decoy: bool,
) -> Result<MappedDecoy, BuildError> {
    let Some(opts) = decoy.filter(|_| allow_decoy) else {
        return Ok((None, None));
    };
    let method = match opts.method.as_str() {
        "" | "hello" | "clienthello" => DecoyMethod::Hello,
        "swap" | "fullhello" => DecoyMethod::Swap,
        "get" => DecoyMethod::Get,
        "post" => DecoyMethod::Post,
        "hex" => DecoyMethod::Hex,
        other => {
            return Err(BuildError::invalid(format!(
                "decoy-opts.method: unknown method {other}"
            )));
        }
    };
    let drop = if opts.ttl > 0 && (opts.drop.is_empty() || opts.drop == "auto") {
        DecoyDropMode::Ttl(opts.ttl)
    } else {
        match opts.drop.as_str() {
            "" | "auto" => DecoyDropMode::Auto,
            "ipopt" => DecoyDropMode::IpOptions,
            "md5" => DecoyDropMode::TcpMd5,
            num => {
                let ttl = num.parse::<u8>().ok().filter(|&v| v >= 1).ok_or_else(|| {
                    BuildError::invalid(format!("decoy-opts.drop: invalid drop {num}"))
                })?;
                DecoyDropMode::Ttl(ttl)
            }
        }
    };
    let hex = if method == DecoyMethod::Hex {
        hex_decode_decoy(&opts.hex)?
    } else {
        Vec::new()
    };
    let mapped = DecoyOptions {
        sni: opts.sni.clone(),
        method,
        drop,
        strict: opts.strict,
        hex,
    };
    mapped.validate()?;
    Ok((Some(mapped), Some(Arc::new(EnvDecoy))))
}

pub(crate) fn map_fragment(fragment: Option<&TlsFragmentOpts>) -> Option<TlsFragmentOptions> {
    let opts = fragment.filter(|f| f.enable)?;
    let mode = match opts.mode.as_str() {
        "tcp" => FragmentMode::Tcp,
        _ => FragmentMode::Tls,
    };
    Some(TlsFragmentOptions {
        lengths: parse_range_list(&opts.length, (50, 100)),
        intervals_ms: parse_range_list(&opts.interval, (10, 20)),
        max_split: opts.max_split,
        mode,
    })
}

pub(crate) fn map_raw_tcp_fragment(
    fragment: Option<&TlsFragmentOpts>,
) -> Option<TlsFragmentOptions> {
    map_fragment(fragment).filter(|opts| opts.mode == FragmentMode::Tcp)
}
