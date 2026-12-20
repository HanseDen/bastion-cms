//! TLS to a database on another machine (P0-16): verified against exactly one CA, the one
//! from the Secret, never against a system trust store.
//!
//! # Security
//!
//! sqlx with `tls-rustls-aws-lc-rs-native-roots` trusts the system store *in addition* to
//! `sslrootcert`. That store is read from `SSL_CERT_FILE`/`SSL_CERT_DIR` or from the usual
//! locations of the system (openssl-probe). A TLS connection is therefore only accepted where
//! neither exists: the `FROM scratch` image of Gatehouse has no store, so only the CA from the
//! Secret counts. On a machine with a store the connection is refused (fail closed) instead
//! of silently trusting every public CA. The connection always uses `verify-full`: the
//! certificate must be issued by that CA and name the host; settings in the URL or `PG*`
//! variables cannot weaken that, they are overwritten.

use std::path::Path;

use sqlx::postgres::{PgConnectOptions, PgSslMode};

use crate::ConfigError;

/// Variables from which the system store would be read.
pub(crate) const TRUST_STORE_VARIABLES: [&str; 2] = ["SSL_CERT_FILE", "SSL_CERT_DIR"];

/// Where openssl-probe 0.2 looks for a system store on Linux and the other Unix systems it
/// knows (directories and bundle files). Kept wider than the target needs: one existing
/// path is enough to refuse.
pub(crate) const SYSTEM_TRUST_STORES: [&str; 21] = [
    "/etc/ssl/certs",
    "/etc/pki/tls/certs",
    "/etc/security/certificates",
    "/usr/local/share/certs",
    "/etc/certs/CA",
    "/etc/openssl/certs",
    "/var/ssl/certs",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/ssl/cert.pem",
    "/opt/etc/ssl/certs/ca-certificates.crt",
    "/etc/ssl/certs/cacert.pem",
    "/usr/local/etc/ssl/cert.pem",
    "/usr/local/share/certs/ca-root-nss.crt",
    "/etc/openssl/certs/ca-certificates.crt",
    "/etc/certs/ca-certificates.crt",
    "/etc/ssl/cacert.pem",
    "/etc/ssl",
];

/// Refuses if a system trust store could be added to the CA `ca`: `SSL_CERT_DIR` is set,
/// `SSL_CERT_FILE` is set to anything but exactly `ca` (`variable` gives a variable's value;
/// set to `ca`, rustls-native-certs loads only the CA and never probes the system, review
/// P0-16, L1), or one of [`SYSTEM_TRUST_STORES`] exists (`exists`; anything that is not a
/// clear "does not exist" counts as existing). `ca` must be an absolute path (review P0-16,
/// H2).
pub(crate) fn check_no_system_store(
    ca: &Path,
    variable: impl Fn(&str) -> Option<std::ffi::OsString>,
    exists: impl Fn(&Path) -> bool,
) -> Result<(), ConfigError> {
    if !ca.is_absolute() {
        return Err(ConfigError::TrustStore);
    }
    let [file, dir] = TRUST_STORE_VARIABLES;
    let variable =
        variable(dir).is_some() || variable(file).is_some_and(|value| Path::new(&value) != ca);
    let store = SYSTEM_TRUST_STORES
        .iter()
        .any(|path| exists(Path::new(path)));
    if variable || store {
        Err(ConfigError::TrustStore)
    } else {
        Ok(())
    }
}

/// The real environment: a variable counts as set if it exists at all, also empty or not
/// UTF-8.
pub(crate) fn variable(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(name)
}

/// The real file system: only `NotFound` counts as absent; a path that cannot be checked
/// (permission, I/O error) counts as existing (fail closed).
pub(crate) fn path_exists(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

/// `options` with `verify-full` against exactly `ca`, overwriting whatever the URL or the
/// environment set.
pub(crate) fn verified(options: PgConnectOptions, ca: &Path) -> PgConnectOptions {
    options.ssl_mode(PgSslMode::VerifyFull).ssl_root_cert(ca)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    const CA: &str = "/secrets/db-ca/ca.crt";

    fn none(_: &str) -> Option<std::ffi::OsString> {
        None
    }

    #[test]
    fn a_clean_system_is_accepted() {
        assert_eq!(
            check_no_system_store(Path::new(CA), none, |_| false),
            Ok(())
        );
        // SSL_CERT_FILE naming exactly the CA: only the CA is loaded
        assert_eq!(
            check_no_system_store(
                Path::new(CA),
                |name| (name == "SSL_CERT_FILE").then(|| CA.into()),
                |_| false
            ),
            Ok(())
        );
    }

    #[test]
    fn any_other_trust_store_variable_is_refused() {
        for (name, value) in [
            ("SSL_CERT_DIR", CA),
            ("SSL_CERT_DIR", ""),
            ("SSL_CERT_FILE", "/etc/ssl/cert.pem"),
            ("SSL_CERT_FILE", ""),
            ("SSL_CERT_FILE", "/secrets/db-ca/ca.crt.bak"),
        ] {
            assert_eq!(
                check_no_system_store(
                    Path::new(CA),
                    |asked| (asked == name).then(|| value.into()),
                    |_| false
                ),
                Err(ConfigError::TrustStore),
                "{name}={value}"
            );
        }
    }

    #[test]
    fn any_system_store_path_is_refused() {
        for store in SYSTEM_TRUST_STORES {
            assert_eq!(
                check_no_system_store(Path::new(CA), none, |path| path == Path::new(store)),
                Err(ConfigError::TrustStore),
                "{store}"
            );
        }
    }

    #[test]
    fn a_relative_ca_path_is_refused() {
        for ca in ["ca.crt", "./secrets/ca.crt", ""] {
            assert_eq!(
                check_no_system_store(Path::new(ca), none, |_| false),
                Err(ConfigError::TrustStore),
                "{ca:?}"
            );
        }
    }

    #[test]
    fn the_locked_tls_stack_is_the_one_the_path_list_was_taken_from() {
        // review P0-16, L1: a new version of these crates may read further places, and
        // webpki-roots would bring all public CAs; then the list must be checked again
        let lock = include_str!("../../../Cargo.lock");
        for (name, version) in [
            ("openssl-probe", "0.2.2"),
            ("rustls-native-certs", "0.8.5"),
            ("sqlx-core", "0.9.1"),
            ("sqlx-postgres", "0.9.1"),
        ] {
            let entry = format!("name = \"{name}\"\nversion = \"{version}\"\n");
            assert!(lock.contains(&entry), "{name} is no longer {version}");
            assert_eq!(
                lock.matches(&format!("name = \"{name}\"\n")).count(),
                1,
                "{name} twice"
            );
        }
        assert!(!lock.contains("name = \"webpki-roots\""));
    }

    #[test]
    fn the_real_file_system_is_read_fail_closed() {
        assert!(path_exists(Path::new("/")));
        assert!(!path_exists(Path::new("/nonexistent-bastion-trust-store")));
        // the openssl-probe list on Linux is covered
        for linux in [
            "/etc/ssl/certs",
            "/etc/pki/tls/certs",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/ssl/cert.pem",
        ] {
            assert!(SYSTEM_TRUST_STORES.contains(&linux), "{linux}");
        }
    }

    /// A server that answers the TLS request with `N` (no TLS) and records everything it
    /// receives until the client gives up.
    async fn server_without_tls() -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 8];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(b"N").await.unwrap();
            let mut received = request.to_vec();
            let mut rest = Vec::new();
            drop(
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    stream.read_to_end(&mut rest),
                )
                .await,
            );
            received.extend_from_slice(&rest);
            received
        });
        (port, server)
    }

    #[tokio::test]
    async fn a_server_without_tls_gets_nothing_but_the_tls_request() {
        // review P0-16, M1: whatever the URL says, no startup message and no password go out
        // in clear text
        for mode in ["disable", "allow", "prefer", "require", "verify-full"] {
            let (port, server) = server_without_tls().await;
            let options = PgConnectOptions::from_str(&format!(
                "postgres://u:not-a-secret@127.0.0.1:{port}/x?sslmode={mode}"
            ))
            .unwrap();
            let result =
                crate::LocalPool::connect_tls_with(options, Path::new(CA), 1, none, |_| false)
                    .await;
            assert_eq!(result.err(), Some(ConfigError::Connect), "{mode}");
            let received = server.await.unwrap();
            // SSLRequest: length 8, code 80877103
            assert_eq!(
                received,
                [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f],
                "{mode}"
            );
        }
    }

    #[test]
    fn the_url_cannot_weaken_verification() {
        for url in [
            "postgres://u@db.example.svc/x?sslmode=disable",
            "postgres://u@db.example.svc/x?sslmode=prefer&sslrootcert=/other.crt",
            "postgres://u@db.example.svc/x?sslmode=verify-ca",
        ] {
            let options = verified(
                PgConnectOptions::from_str(url).unwrap(),
                Path::new("/secrets/ca/ca.crt"),
            );
            assert!(
                matches!(options.get_ssl_mode(), PgSslMode::VerifyFull),
                "{url}"
            );
            // the root certificate is the given one, not the URL's
            let debug = format!("{options:?}");
            assert!(debug.contains("/secrets/ca/ca.crt"), "{url}");
            assert!(!debug.contains("/other.crt"), "{url}");
        }
    }
}
