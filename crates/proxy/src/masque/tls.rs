use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use concord_config::proxy::MasqueOpts;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo, parse_x509_certificate};

use crate::ctx::{BuildCtx, BuildError, Clock};

#[derive(Debug)]
struct Pinned {
    peer: Vec<u8>,
    skip: bool,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !self.skip {
            for der in std::iter::once(end_entity).chain(intermediates) {
                let (_, cert) = parse_x509_certificate(der.as_ref()).map_err(|_| {
                    rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
                })?;
                if cert.public_key().raw != self.peer {
                    return Err(rustls::Error::General(
                        "MASQUE endpoint public key does not match".into(),
                    ));
                }
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct CertParams {
    private_der: Vec<u8>,
    peer: Vec<u8>,
    skip: bool,
    alpn: Vec<u8>,
    clock: Clock,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl CertParams {
    fn sign_cert(
        &self,
        key: &rcgen::KeyPair,
        now: SystemTime,
    ) -> Result<rcgen::Certificate, BuildError> {
        let now_odt = time::OffsetDateTime::from(now);
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.serial_number = Some(0u64.into());
        // Backdate slightly so modest client/server clock skew does not reject fresh certs,
        // while keeping the exact 24h validity span expected by endpoints and test fixtures.
        params.not_before = now_odt - time::Duration::minutes(5);
        params.not_after = params.not_before + time::Duration::days(1);
        params
            .self_signed(key)
            .map_err(|e| BuildError::invalid(format!("masque TLS: {e}")))
    }

    fn build(&self) -> Result<(Arc<rustls::ClientConfig>, SystemTime), BuildError> {
        let invalid =
            |err: &dyn std::fmt::Display| BuildError::invalid(format!("masque TLS: {err}"));
        let private = PrivateKeyDer::try_from(self.private_der.clone()).map_err(|e| invalid(&e))?;
        let key = rcgen::KeyPair::try_from(&private).map_err(|e| invalid(&e))?;
        let now = (self.clock)();
        let cert = self.sign_cert(&key, now)?;
        let mut config = rustls::ClientConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| invalid(&e))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned {
                peer: self.peer.clone(),
                skip: self.skip,
                provider: self.provider.clone(),
            }))
            .with_client_auth_cert(vec![cert.der().clone()], private)
            .map_err(|e| invalid(&e))?;
        config.alpn_protocols = vec![self.alpn.clone()];
        config.enable_secret_extraction = true;
        config.resumption = rustls::client::Resumption::disabled();
        Ok((Arc::new(config), now))
    }
}

pub(super) struct TlsProvider {
    params: CertParams,
    cached: Mutex<Option<(Arc<rustls::ClientConfig>, SystemTime)>>,
}

impl TlsProvider {
    pub(super) fn new(opts: &MasqueOpts, ctx: &BuildCtx) -> Result<Self, BuildError> {
        let invalid =
            |err: &dyn std::fmt::Display| BuildError::invalid(format!("masque TLS: {err}"));
        let private_der = STANDARD
            .decode(&opts.private_key)
            .map_err(|e| invalid(&e))?;
        let private = PrivateKeyDer::try_from(private_der.clone()).map_err(|e| invalid(&e))?;
        if !matches!(private, PrivateKeyDer::Sec1(_)) {
            return Err(BuildError::invalid("masque private key must be SEC1 ECDSA"));
        }
        let key = rcgen::KeyPair::try_from(&private).map_err(|e| invalid(&e))?;
        if ![
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P521_SHA512,
        ]
        .contains(&key.algorithm())
        {
            return Err(BuildError::invalid("masque private key must be SEC1 ECDSA"));
        }
        let peer = STANDARD.decode(&opts.public_key).map_err(|e| invalid(&e))?;
        let (rest, spki) = SubjectPublicKeyInfo::from_der(&peer).map_err(|e| invalid(&e))?;
        if !rest.is_empty()
            || spki.algorithm.algorithm.to_id_string() != "1.2.840.10045.2.1"
            || spki.parsed().is_err()
        {
            return Err(BuildError::invalid(
                "masque public key must be ECDSA SubjectPublicKeyInfo",
            ));
        }
        let alpn = if opts.network == "h2" {
            b"h2".to_vec()
        } else {
            b"h3".to_vec()
        };
        let params = CertParams {
            private_der,
            peer,
            skip: opts.skip_cert_verify,
            alpn,
            clock: ctx.clock.clone(),
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        };
        let initial = params.build()?;
        Ok(Self {
            params,
            cached: Mutex::new(Some(initial)),
        })
    }

    pub(super) fn current(&self) -> std::io::Result<Arc<rustls::ClientConfig>> {
        let now = (self.params.clock)();
        let mut guard = crate::util::lock(&self.cached);
        if let Some((config, issued)) = guard.as_ref()
            && now
                .duration_since(*issued)
                .is_ok_and(|age| age < std::time::Duration::from_secs(12 * 3600))
        {
            return Ok(Arc::clone(config));
        }
        let fresh = self
            .params
            .build()
            .map_err(|err| std::io::Error::other(err.to_string()))?;
        let config = Arc::clone(&fresh.0);
        *guard = Some(fresh);
        Ok(config)
    }

    pub(super) fn invalidate(&self) {
        *crate::util::lock(&self.cached) = None;
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "unit tests verify MASQUE client cert validity and refresh"
)]
mod tests {
    use super::*;
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
    use rcgen::PublicKeyData;

    #[test]
    fn client_cert_backdates_not_before_and_regenerates_after_12h_or_invalidate() {
        let ecdsa = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
        let private_der = ecdsa.private_key().as_der().unwrap();
        let priv_key = PrivateKeyDer::try_from(private_der.as_ref()).unwrap();
        let key_pair = rcgen::KeyPair::try_from(&priv_key).unwrap();
        let spki = key_pair.subject_public_key_info();

        let base = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let clock_state = Arc::new(Mutex::new(base));
        let clock_read = Arc::clone(&clock_state);
        let ctx = BuildCtx::new(
            concord_tls::TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        )
        .with_clock(Arc::new(move || *crate::util::lock(&clock_read)));
        let opts = MasqueOpts {
            private_key: STANDARD.encode(private_der.as_ref()),
            public_key: STANDARD.encode(&spki),
            network: "h3".into(),
            ..MasqueOpts::default()
        };

        let provider = TlsProvider::new(&opts, &ctx).unwrap();
        let cert = provider.params.sign_cert(&key_pair, base).unwrap();
        let (_, parsed) = parse_x509_certificate(cert.der().as_ref()).unwrap();
        let base_ts = time::OffsetDateTime::from(base).unix_timestamp();
        assert_eq!(parsed.validity().not_before.timestamp(), base_ts - 5 * 60);
        assert_eq!(
            parsed.validity().not_after.timestamp(),
            base_ts + 24 * 3600 - 5 * 60
        );

        let first = provider.current().unwrap();
        *crate::util::lock(&clock_state) = base + std::time::Duration::from_secs(11 * 3600);
        let still_cached = provider.current().unwrap();
        assert!(Arc::ptr_eq(&first, &still_cached));

        *crate::util::lock(&clock_state) = base + std::time::Duration::from_secs(12 * 3600);
        let refreshed = provider.current().unwrap();
        assert!(!Arc::ptr_eq(&first, &refreshed));

        provider.invalidate();
        let after_invalidate = provider.current().unwrap();
        assert!(!Arc::ptr_eq(&refreshed, &after_invalidate));
    }
}
