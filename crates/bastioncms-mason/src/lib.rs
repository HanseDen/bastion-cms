//! Mason: the CLI for setup and migrations (P0-13).
//!
//! ```text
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
//!   other users of the machine could see in the process list. Only local hosts (until P0-16).
//! - `migrate` and `create-site` need the role `bastion_migrate`; the others
//!   `bastion_backend`.
//! - Input files are size-limited and parsed into the strict page DTO.

use std::path::Path;

use bastioncms_domain::{PageId, PrincipalId, ResourceRef, SiteId};
use bastioncms_keep::{AuditSource, PgAdmin, PgContentStore, Revision, StoreError, migrator};
use bastioncms_keep_read::{LocalPool, PgConnectOptions};
use bastioncms_portcullis::{
    DeploymentBase, PageInput, PageSchema, PageSchemaSpec, SchemaVersion, TextLimits, Untrusted,
    validate_page,
};
use bastioncms_warden::{CreatePage, EditContent, Grant, PolicyEngine, PolicyVersion, Scope};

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

/// A service or operator principal: only from the reserved range, so the audit can tell a
/// CLI action from a user's (review P0-13, M1).
fn service(raw: &str) -> Result<PrincipalId, MasonError> {
    let principal = PrincipalId::new(id(raw)?);
    if principal.is_service() {
        Ok(principal)
    } else {
        Err(MasonError::Usage)
    }
}

async fn connect(url_file: &str) -> Result<LocalPool, MasonError> {
    let url = read_limited(Path::new(url_file), MAX_URL_BYTES)?;
    let options: PgConnectOptions = url.trim().parse().map_err(|_| MasonError::Connect)?;
    LocalPool::connect(options, 2)
        .await
        .map_err(|_| MasonError::Connect)
}

fn id(raw: &str) -> Result<u64, MasonError> {
    raw.parse().map_err(|_| MasonError::Usage)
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

/// The service principal may create and edit pages on the site, nothing else.
///
/// # Security
///
/// This policy is built by the CLI itself, so Warden's check here only binds the actions to
/// the site and the reserved service principal; the actual boundary is the database
/// credential (`bastion_backend`). Audit entries name the service principal and carry the
/// source `mason-cli`. An authoritative, stored policy follows in phase 1.
fn service_store(pool: LocalPool, service: PrincipalId, site: SiteId) -> PgContentStore {
    PgContentStore::new(
        pool,
        PolicyEngine::new(
            PolicyVersion::new(1),
            vec![
                Grant::new::<CreatePage>(service, Scope::Site(site)),
                Grant::new::<EditContent>(service, Scope::Site(site)),
            ],
        ),
        page_schema(),
    )
}

/// Runs one command (`args` without the program name) and returns a line for the operator.
///
/// # Errors
///
/// [`MasonError`].
pub async fn execute(args: &[&str]) -> Result<String, MasonError> {
    match args {
        ["migrate", url_file] => {
            let pool = connect(url_file).await?;
            migrator()
                .run(pool.pool())
                .await
                .map_err(|_| MasonError::Migrate)?;
            Ok("migrations applied".to_owned())
        }
        ["create-site", url_file, operator, site, root] => {
            let admin = PgAdmin::new(connect(url_file).await?);
            let revision = admin
                .create_site(
                    service(operator)?,
                    SiteId::new(id(site)?),
                    PageId::new(id(root)?),
                    &[AuditSource::cli()],
                )
                .await?;
            Ok(format!("site created (revision {})", revision.get()))
        }
        ["create-page", url_file, principal, site, parent, page] => {
            let (service, site) = (service(principal)?, SiteId::new(id(site)?));
            let (parent, page) = (PageId::new(id(parent)?), PageId::new(id(page)?));
            let store = service_store(connect(url_file).await?, service, site);
            let revision = store
                .transaction(site, async |tx| {
                    let auth = tx
                        .authorize::<CreatePage>(service, ResourceRef::Page(site, parent))
                        .map_err(|_| StoreError::NotPermitted)?;
                    tx.create_page_attributed(&auth, page, &[AuditSource::cli()])
                        .await
                })
                .await?;
            Ok(format!("page created (revision {})", revision.get()))
        }
        [
            "save-page",
            url_file,
            principal,
            site,
            page,
            expected,
            input_file,
        ] => {
            let (service, site) = (service(principal)?, SiteId::new(id(site)?));
            let page = PageId::new(id(page)?);
            let expected = match *expected {
                "new" => None,
                raw => Some(Revision::from_stored(id(raw)?)),
            };
            let text = read_limited(Path::new(input_file), MAX_INPUT_BYTES)?;
            let input: PageInput = serde_json::from_str(&text).map_err(|_| MasonError::Input)?;
            let store = service_store(connect(url_file).await?, service, site);
            let schema = page_schema();
            let result = store
                .transaction(site, async |tx| {
                    let auth = tx
                        .authorize::<EditContent>(service, ResourceRef::Page(site, page))
                        .map_err(|_| StoreError::NotPermitted)?;
                    let Ok(record) = validate_page(Untrusted::new(input), &schema, tx.tree())
                    else {
                        return Ok(Err(MasonError::Firewall));
                    };
                    tx.save_page_attributed(&auth, record, expected, &[AuditSource::cli()])
                        .await
                        .map(Ok)
                })
                .await?;
            let revision = result?;
            Ok(format!("page saved (revision {})", revision.get()))
        }
        _ => Err(MasonError::Usage),
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
