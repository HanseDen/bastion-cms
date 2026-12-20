//! Configuration of the delivery binary: read with a size limit and checked strictly.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;

/// Largest configuration file in bytes.
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// Most hosts in the configuration.
pub const MAX_HOSTS: usize = 1024;

/// Configuration of the delivery binary (a JSON file, e.g. from a Kubernetes `ConfigMap`).
///
/// # Security
///
/// Unknown fields are refused, so a typo cannot silently disable a setting. The database
/// URL with its password comes from a separate file (a Secret), never from this one.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address to listen on for pages, e.g. `127.0.0.1:8080`.
    pub listen: String,
    /// Address of the health endpoints, e.g. `0.0.0.0:8081`. Required and different from
    /// [`Config::listen`]: probes get their own port, so page load cannot make them fail, and
    /// the public port serves pages only (P0-22).
    pub health_listen: String,
    /// File with the database URL (role `bastion_delivery`).
    pub database_url_file: PathBuf,
    /// File with the CA of the database (e.g. from a Secret). Given: TLS with `verify-full`
    /// against exactly this CA, to any host, but only where no system trust store exists
    /// (P0-16). Absent: only a database on the local machine.
    #[serde(default)]
    pub database_ca_file: Option<PathBuf>,
    /// Directory of the theme.
    pub theme_dir: PathBuf,
    /// Host name (lower case, without port) to site.
    pub hosts: HostTable,
}

/// Host names to sites. Duplicate names are refused instead of silently keeping the last
/// one, and sites must fit the database range (review P0-13, L3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostTable(pub BTreeMap<String, u64>);

impl<'de> Deserialize<'de> for HostTable {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = HostTable;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a map of host names to sites")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut hosts = BTreeMap::new();
                while let Some((host, site)) = map.next_entry::<String, u64>()? {
                    if hosts.len() >= MAX_HOSTS {
                        return Err(serde::de::Error::custom("too many hosts"));
                    }
                    if hosts.insert(host, site).is_some() {
                        return Err(serde::de::Error::custom("duplicate host"));
                    }
                }
                Ok(HostTable(hosts))
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

/// Why the configuration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// The file could not be read or is too large.
    Io,
    /// The file is not valid configuration.
    Invalid,
    /// No hosts, too many, or a host name that is not lower-case ASCII.
    Hosts,
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("configuration refused")
    }
}

impl core::error::Error for ConfigError {}

impl Config {
    /// Parses and checks a configuration.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Invalid`] or [`ConfigError::Hosts`].
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let config: Self = serde_json::from_str(text).map_err(|_| ConfigError::Invalid)?;
        if same_port(&config.listen, &config.health_listen) {
            return Err(ConfigError::Invalid);
        }
        let hosts = &config.hosts.0;
        let hosts_ok = !hosts.is_empty()
            && hosts.len() <= MAX_HOSTS
            && hosts.keys().all(|host| valid_host(host))
            && hosts.values().all(|site| i64::try_from(*site).is_ok());
        if hosts_ok {
            Ok(config)
        } else {
            Err(ConfigError::Hosts)
        }
    }

    /// Reads a configuration file of at most [`MAX_CONFIG_BYTES`].
    ///
    /// # Errors
    ///
    /// [`ConfigError::Io`], or as [`Config::parse`].
    pub fn load(path: &std::path::Path) -> Result<Self, ConfigError> {
        let text = read_limited(path, MAX_CONFIG_BYTES).ok_or(ConfigError::Io)?;
        Self::parse(&text)
    }
}

/// Reads at most `max` bytes of a file; `None` if it cannot be read or is larger. Reading
/// through `take` also bounds special files such as `/dev/zero` (review P0-13, L4).
pub(crate) fn read_limited(path: &std::path::Path, max: u64) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(max.saturating_add(1))
        .read_to_string(&mut text)
        .ok()?;
    (u64::try_from(text.len()).ok()? <= max).then_some(text)
}

/// Whether two listen addresses would compete for the same port: the same port (other than 0,
/// which picks a free one) on the same address or with one of them on all addresses. Names
/// that are not socket addresses are compared as written; a conflict between them still makes
/// binding fail at startup (fail closed).
fn same_port(a: &str, b: &str) -> bool {
    match (
        a.parse::<std::net::SocketAddr>(),
        b.parse::<std::net::SocketAddr>(),
    ) {
        (Ok(a), Ok(b)) => {
            a.port() != 0
                && a.port() == b.port()
                && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
        }
        _ => a == b,
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}
