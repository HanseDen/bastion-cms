//! Mason: the CLI for setup and migrations (P0-13).
//!
//! ```text
//! bastion-mason [--database-ca <ca-file>] <command> …
//! bastion-mason migrate     <url-file>
//! bastion-mason create-site <url-file> <operator> <site> <root>
//! bastion-mason create-page <url-file> <service> <site> <parent> <page>
//! bastion-mason save-page   <url-file> <service> <site> <page> <expected|new> <input.json>
//! ```
//!
//! # Security
//!
//! - Every write goes through Warden, Portcullis and Keep: `create-page` and `save-page` run
//!   as a service principal (reserved range, `PrincipalId::is_service`) with a token from
//!   the store's transaction, the page input passes
//!   the firewall, and Keep re-checks and audits. The CLI has no SQL of its own.
//! - Every audit entry of the CLI carries the source `mason-cli`.
//! - Database URLs (with passwords) are only read from files, never from arguments, which
//!   other users of the machine could see in the process list. Without `--database-ca` only
//!   local hosts; with it TLS `verify-full` against exactly that CA, and only where no system
//!   trust store exists (P0-16, see `LocalPool::connect_tls`).
//! - `migrate` needs a role with DDL rights (the owner of the schema, `bastion_migrate`);
//!   `create-site` the role `bastion_setup`, which owns nothing (ADR 0011), with a token for
//!   the installation; the others `bastion_backend`.
//! - Input files are size-limited and parsed into the strict page DTO.

use std::path::Path;

use bastioncms_keep::StoreError;
use bastioncms_keep_read::LocalPool;
use bastioncms_portcullis::{
    DeploymentBase, PageSchema, PageSchemaSpec, SchemaVersion, TextLimits,
};

mod command;
mod policy;
mod run;

/// Largest URL file in bytes.
const MAX_URL_BYTES: u64 = 4096;
/// Largest page input file in bytes.
pub const MAX_INPUT_BYTES: u64 = 256 * 1024;

/// Why a command failed. The message is generic; the variant says where.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MasonError {
    /// Unknown command or wrong arguments.
    Usage,
    /// A file could not be read or is too large.
    Io,
    /// The database URL was refused (not local) or the database is unreachable.
    Connect,
    /// The migrations failed.
    Migrate,
    /// The page input is not valid JSON of the page DTO.
    Input,
    /// The firewall refused the page.
    Firewall,
    /// The store refused the operation.
    Store(StoreError),
}

impl core::fmt::Display for MasonError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Usage => "usage: bastion-mason migrate|create-site|create-page|save-page …",
            _ => "command failed",
        })
    }
}

impl core::error::Error for MasonError {}

impl From<StoreError> for MasonError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Reads at most `max` bytes; `take` also bounds special files such as `/dev/zero`
/// (review P0-13, L4).
fn read_limited(path: &Path, max: u64) -> Result<String, MasonError> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|_| MasonError::Io)?;
    let mut text = String::new();
    file.take(max.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(|_| MasonError::Io)?;
    if u64::try_from(text.len()).map_or(true, |len| len > max) {
        return Err(MasonError::Io);
    }
    Ok(text)
}

async fn connect(url_file: &str, ca: Option<&str>) -> Result<LocalPool, MasonError> {
    let url = read_limited(Path::new(url_file), MAX_URL_BYTES)?;
    let pool = match bastioncms_keep_read::parse_url(url.trim()) {
        Err(refused) => Err(refused),
        Ok(options) => match ca {
            None => LocalPool::connect(options, 2).await,
            Some(ca) => LocalPool::connect_tls(options, Path::new(ca), 2).await,
        },
    };
    pool.map_err(|refused| {
        // only the variant (remote host, trust store, encoding, ...), never the URL
        // (review P0-27, L2)
        tracing::error!(?refused, "database connection refused");
        MasonError::Connect
    })
}

/// The page schema of phase 0 (one layout `standard`).
#[must_use]
pub fn page_schema() -> PageSchema {
    PageSchema::new(
        &DeploymentBase::new(TextLimits::hard_maximum(), 2048, 128),
        SchemaVersion::new(1),
        PageSchemaSpec {
            title: TextLimits::default(),
            teaser: TextLimits::default(),
            max_slug_len: 128,
            max_link_bytes: 2048,
            layouts: vec!["standard".to_owned()],
        },
    )
}

/// Runs one command (`args` without the program name) and returns a line for the operator.
///
/// # Errors
///
/// [`MasonError`].
pub async fn execute(args: &[&str]) -> Result<String, MasonError> {
    let (ca, rest) = match *args {
        ["--database-ca", ca, ref rest @ ..] => (Some(ca), rest),
        _ => (None, args),
    };
    run::run(command::Command::parse(rest)?, ca).await
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
