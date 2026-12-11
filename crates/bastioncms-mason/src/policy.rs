//! The policies Mason builds for itself in phase 0 (ADR 0011, point 4).
//!
//! # Security
//!
//! These policies are built by the CLI, so Warden's check only binds the actions to the
//! reserved service or operator principal, to the site, or to the installation; the actual
//! boundary is the database credential (`bastion_setup` for sites, `bastion_backend` for
//! pages). Keep still re-checks every token and audits it with the source `mason-cli`. An
//! authoritative, stored policy follows in phase 1.

use bastioncms_domain::{PrincipalId, SiteId};
use bastioncms_keep::{PgAdmin, PgContentStore};
use bastioncms_keep_read::LocalPool;
use bastioncms_warden::{
    CreatePage, CreateSite, EditContent, Grant, PolicyEngine, PolicyVersion, Scope,
};

use crate::page_schema;

/// The operator may create sites, nothing else.
pub(crate) fn operator_admin(pool: LocalPool, operator: PrincipalId) -> PgAdmin {
    PgAdmin::new(
        pool,
        PolicyEngine::new(
            PolicyVersion::new(1),
            vec![Grant::new::<CreateSite>(operator, Scope::Installation)],
        ),
    )
}

/// The service principal may create and edit pages on the site, nothing else.
pub(crate) fn service_store(pool: LocalPool, service: PrincipalId, site: SiteId) -> PgContentStore {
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
