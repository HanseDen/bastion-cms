//! Warden: authorization for BastionCMS.
//!
//! The only way to obtain an [`Authorized<P>`] token is [`PolicyEngine::authorize`].
//! Domain and store functions that change or read protected data take such a token
//! as a parameter, so code that skips the authorization check does not compile.
//!
//! # Security
//!
//! - [`Permission`] is sealed: no crate outside Warden can invent new permissions.
//! - [`Authorized`] has private fields, no public constructor and does not implement
//!   `Clone`, `Copy`, `Default` or `Deserialize`.
//! - The policy engine denies by default (invariant I5).
//!
//! The following must not compile, because the fields of `Authorized` are private:
//!
//! ```compile_fail,E0451
//! use bastioncms_domain::{PrincipalId, ResourceRef, SiteId};
//! use bastioncms_warden::{Authorized, EditContent};
//!
//! let forged: Authorized<EditContent> = Authorized {
//!     principal: PrincipalId::new(1),
//!     resource: ResourceRef::Site(SiteId::new(1)),
//!     _permission: core::marker::PhantomData,
//! };
//! ```
//!
//! A token cannot be cloned to reuse it elsewhere:
//!
//! ```compile_fail,E0599
//! use bastioncms_domain::{PrincipalId, ResourceRef, SiteId};
//! use bastioncms_warden::{EditContent, Grant, PolicyEngine};
//!
//! let site = ResourceRef::Site(SiteId::new(1));
//! let alice = PrincipalId::new(1);
//! let engine = PolicyEngine::new(vec![Grant::new::<EditContent>(alice, site)]);
//! let token = engine.authorize::<EditContent>(alice, site).unwrap();
//! let _copy = token.clone();
//! ```
//!
//! Other crates cannot add permissions, because the trait is sealed:
//!
//! ```compile_fail,E0277
//! use bastioncms_warden::Permission;
//!
//! struct EverythingAllowed;
//! impl Permission for EverythingAllowed {
//!     const NAME: &'static str = "everything";
//! }
//! ```

use core::marker::PhantomData;

use bastioncms_domain::{PrincipalId, ResourceRef};

mod sealed {
    /// Prevents implementations of [`super::Permission`] outside this crate.
    pub trait Sealed {}
}

/// A permission that can be checked by the [`PolicyEngine`].
///
/// This trait is sealed. New permissions are added in this crate only.
pub trait Permission: sealed::Sealed {
    /// Stable, unique name of the permission, used in policies and audit logs.
    const NAME: &'static str;
}

macro_rules! permissions {
    ($($(#[$meta:meta])* $ty:ident => $name:literal),+ $(,)?) => {
        $(
            $(#[$meta])*
            #[derive(Debug)]
            pub enum $ty {}

            impl sealed::Sealed for $ty {}

            impl Permission for $ty {
                const NAME: &'static str = $name;
            }
        )+
    };
}

permissions! {
    /// Read unpublished content.
    ReadDraft => "content.read_draft",
    /// Create or change content.
    EditContent => "content.edit",
    /// Publish approved content.
    PublishContent => "content.publish",
    /// Move a page within the page tree.
    MovePage => "page.move",
}

/// Proof that the policy engine allowed permission `P` for one principal on one resource.
///
/// # Security
///
/// Only [`PolicyEngine::authorize`] creates this type. It is intentionally not
/// `Clone`, `Copy`, `Default`, `Serialize` or `Deserialize`.
#[derive(Debug)]
#[must_use = "an authorization token is useless unless it is passed to the action it authorizes"]
pub struct Authorized<P: Permission> {
    principal: PrincipalId,
    resource: ResourceRef,
    _permission: PhantomData<fn() -> P>,
}

impl<P: Permission> Authorized<P> {
    /// The principal the permission was granted to.
    #[must_use]
    pub const fn principal(&self) -> PrincipalId {
        self.principal
    }

    /// The resource the permission was granted for.
    #[must_use]
    pub const fn resource(&self) -> ResourceRef {
        self.resource
    }

    /// Name of the granted permission.
    #[must_use]
    pub const fn permission_name(&self) -> &'static str {
        P::NAME
    }
}

/// One rule that grants a permission to a principal on a resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    principal: PrincipalId,
    permission: &'static str,
    resource: ResourceRef,
}

impl Grant {
    /// Grants permission `P` to `principal` on exactly `resource`.
    #[must_use]
    pub const fn new<P: Permission>(principal: PrincipalId, resource: ResourceRef) -> Self {
        Self {
            principal,
            permission: P::NAME,
            resource,
        }
    }

    fn covers(&self, principal: PrincipalId, permission: &str, resource: ResourceRef) -> bool {
        if self.principal != principal || self.permission != permission {
            return false;
        }
        match self.resource {
            // A grant on a site covers the site itself and every page of that site.
            ResourceRef::Site(site) => site == resource.site(),
            ResourceRef::Page(..) => self.resource == resource,
        }
    }
}

/// Reason why an authorization was refused.
///
/// # Security
///
/// The reason is deliberately not detailed, so that it can be shown to a caller
/// without revealing which resources or grants exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    /// No grant covers the requested action.
    NotPermitted,
}

impl core::fmt::Display for Denied {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("access denied")
    }
}

impl core::error::Error for Denied {}

/// Evaluates grants. Everything that is not explicitly granted is denied.
#[derive(Debug, Clone, Default)]
pub struct PolicyEngine {
    grants: Vec<Grant>,
}

impl PolicyEngine {
    /// Creates an engine with the given grants. An empty list denies everything.
    #[must_use]
    pub const fn new(grants: Vec<Grant>) -> Self {
        Self { grants }
    }

    /// Checks whether `principal` may perform `P` on `resource`.
    ///
    /// # Errors
    ///
    /// Returns [`Denied::NotPermitted`] unless a grant covers the action.
    pub fn authorize<P: Permission>(
        &self,
        principal: PrincipalId,
        resource: ResourceRef,
    ) -> Result<Authorized<P>, Denied> {
        let allowed = self
            .grants
            .iter()
            .any(|grant| grant.covers(principal, P::NAME, resource));
        if allowed {
            Ok(Authorized {
                principal,
                resource,
                _permission: PhantomData,
            })
        } else {
            Err(Denied::NotPermitted)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bastioncms_domain::{PageId, SiteId};

    const ALICE: PrincipalId = PrincipalId::new(1);
    const BOB: PrincipalId = PrincipalId::new(2);
    const SITE_A: SiteId = SiteId::new(10);
    const SITE_B: SiteId = SiteId::new(20);

    fn page(site: SiteId, id: u64) -> ResourceRef {
        ResourceRef::Page(site, PageId::new(id))
    }

    #[test]
    fn empty_policy_denies_everything() {
        let engine = PolicyEngine::default();
        assert_eq!(
            engine
                .authorize::<EditContent>(ALICE, ResourceRef::Site(SITE_A))
                .unwrap_err(),
            Denied::NotPermitted
        );
    }

    #[test]
    fn exact_grant_allows_and_token_carries_context() {
        let engine = PolicyEngine::new(vec![Grant::new::<EditContent>(ALICE, page(SITE_A, 1))]);
        let token = engine
            .authorize::<EditContent>(ALICE, page(SITE_A, 1))
            .unwrap();
        assert_eq!(token.principal(), ALICE);
        assert_eq!(token.resource(), page(SITE_A, 1));
        assert_eq!(token.permission_name(), "content.edit");
    }

    #[test]
    fn site_grant_covers_pages_of_that_site_only() {
        let engine = PolicyEngine::new(vec![Grant::new::<EditContent>(
            ALICE,
            ResourceRef::Site(SITE_A),
        )]);
        assert!(
            engine
                .authorize::<EditContent>(ALICE, page(SITE_A, 7))
                .is_ok()
        );
        assert!(
            engine
                .authorize::<EditContent>(ALICE, page(SITE_B, 7))
                .is_err()
        );
        assert!(
            engine
                .authorize::<EditContent>(ALICE, ResourceRef::Site(SITE_B))
                .is_err()
        );
    }

    #[test]
    fn page_grant_does_not_cover_other_pages_or_the_site() {
        let engine = PolicyEngine::new(vec![Grant::new::<EditContent>(ALICE, page(SITE_A, 1))]);
        assert!(
            engine
                .authorize::<EditContent>(ALICE, page(SITE_A, 2))
                .is_err()
        );
        assert!(
            engine
                .authorize::<EditContent>(ALICE, ResourceRef::Site(SITE_A))
                .is_err()
        );
    }

    #[test]
    fn grant_is_bound_to_principal() {
        let engine = PolicyEngine::new(vec![Grant::new::<EditContent>(
            ALICE,
            ResourceRef::Site(SITE_A),
        )]);
        assert!(
            engine
                .authorize::<EditContent>(BOB, page(SITE_A, 1))
                .is_err()
        );
    }

    #[test]
    fn grant_is_bound_to_permission() {
        let engine = PolicyEngine::new(vec![Grant::new::<EditContent>(
            ALICE,
            ResourceRef::Site(SITE_A),
        )]);
        assert!(
            engine
                .authorize::<PublishContent>(ALICE, page(SITE_A, 1))
                .is_err()
        );
        assert!(
            engine
                .authorize::<MovePage>(ALICE, page(SITE_A, 1))
                .is_err()
        );
    }

    #[test]
    fn denial_message_reveals_nothing() {
        assert_eq!(Denied::NotPermitted.to_string(), "access denied");
    }
}
