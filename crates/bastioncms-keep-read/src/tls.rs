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

/// Refuses if a system trust store could be added to the CA: one of
/// [`TRUST_STORE_VARIABLES`] is set (`is_set`) or one of [`SYSTEM_TRUST_STORES`] exists
/// (`exists`; anything that is not a clear "does not exist" counts as existing).
pub(crate) fn check_no_system_store(
    is_set: impl Fn(&str) -> bool,
    exists: impl Fn(&Path) -> bool,
) -> Result<(), ConfigError> {
    let variable = TRUST_STORE_VARIABLES.iter().any(|name| is_set(name));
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
pub(crate) fn variable_is_set(name: &str) -> bool {
    std::env::var_os(name).is_some()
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

    #[test]
    fn a_clean_system_is_accepted() {
        assert_eq!(check_no_system_store(|_| false, |_| false), Ok(()));
    }

    #[test]
    fn any_trust_store_variable_is_refused() {
        for variable in TRUST_STORE_VARIABLES {
            assert_eq!(
                check_no_system_store(|name| name == variable, |_| false),
                Err(ConfigError::TrustStore),
                "{variable}"
            );
        }
    }

    #[test]
    fn any_system_store_path_is_refused() {
        for store in SYSTEM_TRUST_STORES {
            assert_eq!(
                check_no_system_store(|_| false, |path| path == Path::new(store)),
                Err(ConfigError::TrustStore),
                "{store}"
            );
        }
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
