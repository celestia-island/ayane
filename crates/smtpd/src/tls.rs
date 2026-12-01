//! TLS listener material: PEM files → a rustls [`TlsAcceptor`].
//!
//! One implementation for both entry points that load listener TLS —
//! the core engine and the standalone smtpd binary used to carry twin
//! copies, which the pki-types migration had to fix in two places and
//! the error semantics nothing pinned. Load errors are returned as
//! rendered strings (path-prefixed, caller-shaped): this is startup
//! configuration, and every caller rejects the whole listener on it.

use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::path::Path;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

/// Build a TLS acceptor from a PEM certificate chain and its private key.
///
/// Accepts fullchain files (every `CERTIFICATE` section is collected, so
/// Let's Encrypt's leaf + intermediate chain works as-is). Errors name the
/// offending file: open failures, undecodable sections, and a missing
/// private key are all distinct and path-prefixed.
///
/// # Errors
///
/// Returns the rendered failure when either file cannot be opened, any
/// section fails to decode, or no usable private key is present.
pub fn load_tls(cert: &Path, key: &Path) -> Result<TlsAcceptor, String> {
    let certs = load_certs(cert)?;
    let key: PrivateKeyDer =
        PrivateKeyDer::from_pem_file(key).map_err(|err| format!("{}: {err}", key.display()))?;
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| format!("TLS configuration: {err}"))?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// Collect EVERY certificate section of a PEM file — a fullchain file
/// (leaf + intermediate) must arrive as the whole chain, or peers fail
/// verification past the leaf. Exposed separately because the chain
/// LENGTH is the thing the tests pin: a truncating mutation has to be
/// observable, and it is not through the opaque [`TlsAcceptor`].
///
/// # Errors
///
/// Open failures and undecodable sections render path-prefixed. (The
/// core engine wraps this through `MailError::Tls`, which adds its own
/// `tls: ` prefix on display — the same prefix the pre-consolidation
/// copies rendered.)
pub fn load_certs(cert: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    CertificateDer::pem_file_iter(cert)
        .map_err(|err| format!("{}: {err}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|err| format!("{}: {err}", cert.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The throwaway self-signed pair from `tests/fixtures/` (registered
    /// in that README; not a credential) — embedded so this module owns
    /// its own trust material.
    const TEST_CERT: &str = include_str!("../tests/fixtures/test-cert.pem");
    const TEST_KEY: &str = include_str!("../tests/fixtures/test-key.pem");

    /// A temp dir that removes itself — even when an assertion panics —
    /// with a name that cannot collide across runs or processes.
    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("ayane-tls-{tag}-{}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&path).expect("mkdir");
            Self(path)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The happy pair on disk.
    fn write_pair(dir: &TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, TEST_CERT).expect("write cert");
        std::fs::write(&key, TEST_KEY).expect("write key");
        (cert, key)
    }

    #[test]
    fn every_certificate_section_of_a_fullchain_is_collected() {
        // The fullchain realworld shape is leaf + intermediate: BOTH
        // sections must arrive, so a truncating mutation (last-only or
        // first-only) is observable in the count.
        let dir = TempDir::new("fullchain");
        let cert = dir.path().join("fullchain.pem");
        std::fs::write(&cert, TEST_CERT.repeat(2)).expect("write");
        let certs = load_certs(&cert).expect("fullchain decodes");
        assert_eq!(certs.len(), 2, "both sections must be collected");
    }

    #[test]
    fn garbage_yields_no_certificates_and_the_pair_is_refused() {
        let dir = TempDir::new("garbage");
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, "this is not a pem file\n").expect("write");
        std::fs::write(&key, "neither is this\n").expect("write");
        // The section-less cert file yields an EMPTY chain (not an error —
        // there is nothing to decode), so the refusal lands on the key
        // file's own "no items found".
        assert!(load_certs(&cert)
            .expect("empty chain is not an error")
            .is_empty());
        let Err(err) = load_tls(&cert, &key) else {
            panic!("garbage must error");
        };
        assert!(err.contains(&key.display().to_string()), "{err}");
    }

    #[test]
    fn an_unreadable_cert_file_names_the_path() {
        let dir = TempDir::new("unreadable");
        let Err(err) = load_certs(dir.path().join("absent.pem").as_path()) else {
            panic!("open failure must error");
        };
        assert!(err.contains("absent.pem"), "{err}");
    }

    #[test]
    fn an_empty_key_file_is_refused() {
        let dir = TempDir::new("empty-key");
        let (cert, _key_path) = write_pair(&dir);
        let key = dir.path().join("empty.pem");
        std::fs::write(&key, "").expect("write empty");
        let Err(err) = load_tls(&cert, &key) else {
            panic!("an empty key file must error");
        };
        assert!(err.contains(&key.display().to_string()), "{err}");
    }

    #[test]
    fn a_private_key_mislabeled_as_a_certificate_is_refused() {
        // The pairing refusal (rustls: BadEncoding) is reachable when the
        // "certificate" file actually carries a PRIVATE KEY section: the
        // collection decodes nothing certificate-shaped, and rustls sees
        // the mismatch. This pins the rustls-error branch that a
        // swallowing mutation would hide.
        let dir = TempDir::new("mislabeled");
        let cert = dir.path().join("cert-that-is-a-key.pem");
        std::fs::write(&cert, TEST_KEY).expect("write");
        let key = dir.path().join("key.pem");
        std::fs::write(&key, TEST_KEY).expect("write");
        let Err(err) = load_tls(&cert, &key) else {
            panic!("a key is not a certificate");
        };
        assert!(err.contains("TLS configuration"), "{err}");
    }

    #[test]
    fn the_matching_pair_builds_an_acceptor() {
        let dir = TempDir::new("pair");
        let (cert, key) = write_pair(&dir);
        let _ = load_tls(&cert, &key).expect("matching pair loads");
    }
}
