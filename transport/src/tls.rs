//! TLS 1.3 configuration of the QUIC control channel and certificate helpers.
//!
//! The server always authenticates with a certificate. Client authentication uses mutual TLS
//! when the server is configured with a client CA; an optional bearer token in the
//! `ClientHello` can be required in addition or instead.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use sha2::{Digest, Sha256};

use crate::wire::control::ALPN;

/// A private CA with one server and one client certificate, for tests and quick deployments.
pub struct Pki {
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
}

fn distinguished_name(common_name: &str) -> DistinguishedName {
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common_name);
    name
}

/// Generates a CA plus a server certificate valid for `server_names` (DNS names or IP
/// addresses) and a client certificate with common name `client_name`.
pub fn generate_pki(server_names: &[String], client_name: &str) -> Result<Pki> {
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name = distinguished_name("raptorq-transport CA");
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate()?)?;

    let server_key = KeyPair::generate()?;
    let mut server_params = CertificateParams::new(server_names.to_vec())?;
    server_params.distinguished_name = distinguished_name(
        server_names
            .first()
            .map(String::as_str)
            .unwrap_or("raptorq-transport server"),
    );
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params.use_authority_key_identifier_extension = true;
    let server_cert = server_params.signed_by(&server_key, &*ca)?;

    let client_key = KeyPair::generate()?;
    let mut client_params = CertificateParams::new(vec![client_name.to_string()])?;
    client_params.distinguished_name = distinguished_name(client_name);
    client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    client_params.use_authority_key_identifier_extension = true;
    let client_cert = client_params.signed_by(&client_key, &*ca)?;

    Ok(Pki {
        ca_cert_pem: ca.pem(),
        ca_key_pem: ca.key().serialize_pem(),
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
        client_cert_pem: client_cert.pem(),
        client_key_pem: client_key.serialize_pem(),
    })
}

impl Pki {
    pub fn ca_cert(&self) -> Result<CertificateDer<'static>> {
        CertificateDer::from_pem_slice(self.ca_cert_pem.as_bytes())
            .map_err(|e| anyhow!("invalid CA certificate: {e:?}"))
    }

    pub fn server_chain(&self) -> Result<Vec<CertificateDer<'static>>> {
        parse_certs(self.server_cert_pem.as_bytes())
    }

    pub fn server_key(&self) -> Result<PrivateKeyDer<'static>> {
        parse_key(self.server_key_pem.as_bytes())
    }

    pub fn client_chain(&self) -> Result<Vec<CertificateDer<'static>>> {
        parse_certs(self.client_cert_pem.as_bytes())
    }

    pub fn client_key(&self) -> Result<PrivateKeyDer<'static>> {
        parse_key(self.client_key_pem.as_bytes())
    }

    /// Writes `ca.pem`, `ca.key`, `server.pem`, `server.key`, `client.pem` and `client.key`.
    pub fn write_to(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("creating directory {}", dir.display()))?;
        for (name, contents) in [
            ("ca.pem", &self.ca_cert_pem),
            ("ca.key", &self.ca_key_pem),
            ("server.pem", &self.server_cert_pem),
            ("server.key", &self.server_key_pem),
            ("client.pem", &self.client_cert_pem),
            ("client.key", &self.client_key_pem),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, contents)
                .with_context(|| format!("writing {}", path.display()))?;
        }
        Ok(())
    }
}

fn parse_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("invalid certificate PEM: {e:?}"))?;
    if certs.is_empty() {
        return Err(anyhow!("no certificate found in PEM data"));
    }
    Ok(certs)
}

fn parse_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem).map_err(|e| anyhow!("invalid private key PEM: {e:?}"))
}

/// Loads all certificates of a PEM file.
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let pem = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    parse_certs(&pem).with_context(|| format!("parsing {}", path.display()))
}

/// Loads a private key (PKCS#8, PKCS#1 or SEC1) from a PEM file.
pub fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let pem = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    parse_key(&pem).with_context(|| format!("parsing {}", path.display()))
}

/// SHA-256 fingerprint of a DER certificate, for logging peer identities.
pub fn fingerprint(cert: &CertificateDer<'_>) -> String {
    hex::encode(Sha256::digest(cert.as_ref()))
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn root_store(roots: &[CertificateDer<'static>]) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    for cert in roots {
        store
            .add(cert.clone())
            .context("invalid trust anchor certificate")?;
    }
    Ok(store)
}

fn transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(30)).expect("valid idle timeout"),
    ));
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    transport
}

/// QUIC server configuration (TLS 1.3 only). Client certificates are required and verified
/// against `client_roots` if given.
pub fn server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_roots: Option<&[CertificateDer<'static>]>,
) -> Result<quinn::ServerConfig> {
    let provider = provider();
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let builder = match client_roots {
        Some(roots) => {
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(root_store(roots)?), provider)
                    .build()
                    .context("building client certificate verifier")?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let mut tls = builder
        .with_single_cert(chain, key)
        .context("invalid server certificate or key")?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::new(transport_config()));
    Ok(config)
}

/// QUIC client configuration (TLS 1.3 only) trusting `roots`, optionally presenting a client
/// certificate.
pub fn client_config(
    roots: &[CertificateDer<'static>],
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<quinn::ClientConfig> {
    let builder = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(root_store(roots)?);
    let mut tls = match identity {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .context("invalid client certificate or key")?,
        None => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport_config()));
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_pki_parses_and_builds_configs() {
        let pki = generate_pki(&["localhost".into(), "127.0.0.1".into()], "client").unwrap();
        let ca = pki.ca_cert().unwrap();
        server_config(
            pki.server_chain().unwrap(),
            pki.server_key().unwrap(),
            Some(std::slice::from_ref(&ca)),
        )
        .unwrap();
        client_config(
            std::slice::from_ref(&ca),
            Some((pki.client_chain().unwrap(), pki.client_key().unwrap())),
        )
        .unwrap();
        assert_eq!(fingerprint(&ca).len(), 64);

        let dir = tempfile::tempdir().unwrap();
        pki.write_to(dir.path()).unwrap();
        assert_eq!(load_certs(&dir.path().join("server.pem")).unwrap().len(), 1);
        load_key(&dir.path().join("client.key")).unwrap();
    }
}
