use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use concord_common::{SockOpts, SocketFactory};

pub(crate) mod hops;
pub(crate) mod plan;
pub(crate) mod stream;

pub(crate) use stream::DecoyStream;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DecoyMethod {
    #[default]
    Hello,
    Swap,
    Get,
    Post,
    Hex,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DecoyDropMode {
    #[default]
    Auto,
    Ttl(u8),
    IpOptions,
    TcpMd5,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecoyOptions {
    pub sni: String,
    pub method: DecoyMethod,
    pub drop: DecoyDropMode,
    pub strict: bool,
    pub hex: Vec<u8>,
}

/// Supplies the active per-dial [`SocketFactory`] and [`SockOpts`] when measuring hop counts
/// so probe sockets inherit Android `VpnService.protect`, interface binding, and routing marks.
pub trait DecoyEnvLookup: Send + Sync + fmt::Debug {
    fn current_sockets(&self) -> Option<(Arc<dyn SocketFactory>, SockOpts)>;
}

pub fn reset_ttl_cache() {
    hops::GLOBAL_TTLS.clear();
}

pub fn is_valid_decoy_sni(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || name.parse::<IpAddr>().is_ok() {
        return false;
    }
    if !name.contains('.') {
        return false;
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return false;
        }
    }
    true
}

impl DecoyOptions {
    pub fn validate(&self) -> Result<(), crate::TlsError> {
        if let DecoyDropMode::Ttl(0) = self.drop {
            return Err(crate::TlsError::Config(
                "decoy222 TTL must be between 1 and 255".into(),
            ));
        }
        if self.method == DecoyMethod::Hex {
            if self.hex.len() <= plan::TLS_RECORD_HEADER {
                return Err(crate::TlsError::Config(
                    "decoy222 hex payload must be longer than 5 bytes".into(),
                ));
            }
            return Ok(());
        }
        if !is_valid_decoy_sni(&self.sni) {
            return Err(crate::TlsError::Config(format!(
                "decoy222 invalid decoy SNI {:?}",
                self.sni
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_decoy_sni_accepts_domains_and_rejects_ips_and_bad_labels() {
        assert!(is_valid_decoy_sni("www.speedtest.net"));
        assert!(is_valid_decoy_sni("a-1.example.co.uk"));
        assert!(!is_valid_decoy_sni(""));
        assert!(!is_valid_decoy_sni("localhost"));
        assert!(!is_valid_decoy_sni("1.1.1.1"));
        assert!(!is_valid_decoy_sni("2001:db8::1"));
        assert!(!is_valid_decoy_sni("bad..example.com"));
        assert!(!is_valid_decoy_sni("bad host.com"));
    }
}
