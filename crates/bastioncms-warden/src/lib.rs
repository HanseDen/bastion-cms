//! Warden: authorization for BastionCMS.
//!
//! The only way to obtain an [`Authorized`] token is [`PolicyEngine::authorize`].
//! Domain and store functions that change or read protected data take such a token
//! as a parameter, so code that skips the authorization check does not compile.
//!
//! # Security
//!
//! - [`Permission`] is sealed: no crate outside Warden can invent new permissions.
//! - [`Authorized`] has private fields, no public constructor and does not implement
//!   `Clone`, `Copy`, `Default` or `Deserialize`.
//! - The policy engine denies by default (invariant I5). A role without rules allows
//!   nothing; an assignment to an unknown role is refused when the policy is built.
//! - Subtree grants are decided with the [`PageTree`] of the site, never with path strings.
//! - A token is bound to a [`Brand`] (ADR 0007). The brand stands for one unit of work,
//!   typically a store transaction, and the token cannot leave it. The token also records
//!   the [`TreeVersion`] it was based on, so a store can refuse a write after the tree
//!   changed (protection against time-of-check/time-of-use races).
//!
//! The following must not compile, because the fields of `Authorized` are private:
//!
//! ```compile_fail,E0451
//! use bastioncms_domain::{PrincipalId, ResourceRef, SiteId, TreeVersion};
//! use bastioncms_warden::{Authorized, EditContent};
//!
//! let forged: Authorized<'static, EditContent> = Authorized {
//!     principal: PrincipalId::new(1),
//!     resource: ResourceRef::Site(SiteId::new(1)),
//!     tree_version: Some(TreeVersion::new(0)),
//!     policy_version: bastioncms_warden::PolicyVersion::new(0),
//!     basis: bastioncms_warden::DecisionBasis::Site,
//!     _brand: core::marker::PhantomData,
//!     _permission: core::marker::PhantomData,
//! };
//! ```
//!
//! A token cannot be cloned to reuse it elsewhere:
//!
//! ```compile_fail,E0599
//! use bastioncms_domain::{PageTree, PageId, PrincipalId, ResourceRef, SiteId};
//! use bastioncms_warden::{EditContent, Grant, PolicyEngine, PolicyVersion, Scope, with_brand};
//!
//! let site = SiteId::new(1);
//! let tree = PageTree::new(site, PageId::new(1));
//! let alice = PrincipalId::new(1);
//! let engine = PolicyEngine::new(PolicyVersion::new(1), vec![Grant::new::<EditContent>(alice, Scope::Site(site))]);
//! with_brand(|brand| {
//!     let token = engine
//!         .authorize::<EditContent>(brand, &tree, alice, ResourceRef::Site(site))
//!         .unwrap();
//!     let _copy = token.clone();
//! });
//! ```
//!
//! Within the unit of work the same code compiles (counterpart of the next example):
//!
//! ```
//! use bastioncms_domain::{PageTree, PageId, PrincipalId, ResourceRef, SiteId};
//! use bastioncms_warden::{EditContent, Grant, PolicyEngine, PolicyVersion, Scope, with_brand};
//!
//! let site = SiteId::new(1);
//! let tree = PageTree::new(site, PageId::new(1));
//! let alice = PrincipalId::new(1);
//! let engine = PolicyEngine::new(PolicyVersion::new(1), vec![Grant::new::<EditContent>(alice, Scope::Site(site))]);
//! let allowed = with_brand(|brand| {
//!     engine.authorize::<EditContent>(brand, &tree, alice, ResourceRef::Site(site)).is_ok()
//! });
//! assert!(allowed);
//! ```
//!
//! A brand cannot be made up outside Warden:
//!
//! ```compile_fail,E0451
//! use bastioncms_warden::Brand;
//! let fake: Brand<'static> = Brand { _brand: core::marker::PhantomData };
//! ```
//!
//! A token cannot leave the unit of work it was issued for (rustc reports
//! "lifetime may not live long enough", which has no error code):
//!
//! ```compile_fail
//! use bastioncms_domain::{PageTree, PageId, PrincipalId, ResourceRef, SiteId};
//! use bastioncms_warden::{EditContent, Grant, PolicyEngine, PolicyVersion, Scope, with_brand};
//!
//! let site = SiteId::new(1);
//! let tree = PageTree::new(site, PageId::new(1));
//! let alice = PrincipalId::new(1);
//! let engine = PolicyEngine::new(PolicyVersion::new(1), vec![Grant::new::<EditContent>(alice, Scope::Site(site))]);
//! let escaped = with_brand(|brand| {
//!     engine.authorize::<EditContent>(brand, &tree, alice, ResourceRef::Site(site))
//! });
//! ```
//!
//! A token of one unit of work cannot be used where another one is expected:
//!
//! ```compile_fail,E0521
//! use bastioncms_domain::{PageTree, PageId, PrincipalId, ResourceRef, SiteId};
//! use bastioncms_warden::{
//!     Authorized, Brand, EditContent, Grant, PolicyEngine, PolicyVersion, Scope, with_brand,
//! };
//!
//! fn same_unit<'b>(_brand: Brand<'b>, _token: &Authorized<'b, EditContent>) {}
//!
//! let site = SiteId::new(1);
//! let tree = PageTree::new(site, PageId::new(1));
//! let alice = PrincipalId::new(1);
//! let engine = PolicyEngine::new(PolicyVersion::new(1), vec![Grant::new::<EditContent>(alice, Scope::Site(site))]);
//! with_brand(|outer| {
//!     with_brand(|inner| {
//!         let token = engine
//!             .authorize::<EditContent>(inner, &tree, alice, ResourceRef::Site(site))
//!             .unwrap();
//!         same_unit(outer, &token);
//!     });
//! });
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
use std::collections::{BTreeMap, BTreeSet};

use bastioncms_domain::{
    MAX_TREE_DEPTH, PageId, PageTree, PrincipalId, ResourceRef, SiteId, TreeVersion,
};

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
    /// Create a page below a page (the permission is checked on the parent).
    CreatePage => "page.create",
    /// Create a site (granted only on the installation, ADR 0011).
    CreateSite => "site.create",
}

/// Marker for an invariant lifetime: `'b` can neither grow nor shrink.
type Invariant<'b> = PhantomData<fn(&'b ()) -> &'b ()>;

/// Identity of one unit of work (typically one store transaction).
///
/// Every call of [`with_brand`] creates a brand with a fresh, unnameable lifetime. Tokens
/// issued with a brand carry its lifetime, so the compiler rejects using them outside the
/// closure or together with another brand.
///
/// # Security
///
/// A brand carries no rights by itself. It only ties tokens to the unit of work in which
/// the facts for the decision (for example the page tree) were read.
#[derive(Debug, Clone, Copy)]
pub struct Brand<'b> {
    _brand: Invariant<'b>,
}

/// Runs `f` with a fresh [`Brand`].
pub fn with_brand<R>(f: impl for<'b> FnOnce(Brand<'b>) -> R) -> R {
    f(Brand {
        _brand: PhantomData,
    })
}

/// Runs the asynchronous `f` with a fresh [`Brand`], for units of work that wait on I/O (a
/// database transaction). Same guarantees as [`with_brand`]: a token cannot leave `f`.
///
/// Using the token inside `f` compiles:
///
/// ```
/// use bastioncms_domain::{PageTree, PageId, PrincipalId, ResourceRef, SiteId};
/// use bastioncms_warden::{EditContent, Grant, PolicyEngine, PolicyVersion, Scope, with_brand_async};
///
/// async fn inside() -> bool {
///     let site = SiteId::new(1);
///     let tree = PageTree::new(site, PageId::new(1));
///     let alice = PrincipalId::new(1);
///     let engine = PolicyEngine::new(PolicyVersion::new(1), vec![Grant::new::<EditContent>(alice, Scope::Site(site))]);
///     with_brand_async(async |brand| {
///         engine.authorize::<EditContent>(brand, &tree, alice, ResourceRef::Site(site)).is_ok()
///     })
///     .await
/// }
/// ```
///
/// Returning it does not (rustc reports "lifetime may not live long enough"):
///
/// ```compile_fail
/// use bastioncms_domain::{PageTree, PageId, PrincipalId, ResourceRef, SiteId};
/// use bastioncms_warden::{EditContent, Grant, PolicyEngine, PolicyVersion, Scope, with_brand_async};
///
/// async fn escape() {
///     let site = SiteId::new(1);
///     let tree = PageTree::new(site, PageId::new(1));
///     let alice = PrincipalId::new(1);
///     let engine = PolicyEngine::new(PolicyVersion::new(1), vec![Grant::new::<EditContent>(alice, Scope::Site(site))]);
///     let _escaped = with_brand_async(async |brand| {
///         engine.authorize::<EditContent>(brand, &tree, alice, ResourceRef::Site(site))
///     })
///     .await;
/// }
/// ```
pub async fn with_brand_async<R>(f: impl for<'b> AsyncFnOnce(Brand<'b>) -> R) -> R {
    f(Brand {
        _brand: PhantomData,
    })
    .await
}

/// Proof that the policy engine allowed permission `P` for one principal on one resource,
/// within the unit of work identified by the brand `'b`.
///
/// # Security
///
/// Only [`PolicyEngine::authorize`] and [`PolicyEngine::authorize_installation`] create this
/// type. It is intentionally not
/// `Clone`, `Copy`, `Default`, `Serialize` or `Deserialize`.
#[derive(Debug)]
#[must_use = "an authorization token is useless unless it is passed to the action it authorizes"]
pub struct Authorized<'b, P: Permission> {
    principal: PrincipalId,
    resource: ResourceRef,
    tree_version: Option<TreeVersion>,
    policy_version: PolicyVersion,
    basis: DecisionBasis,
    _brand: Invariant<'b>,
    _permission: PhantomData<fn() -> P>,
}

impl<P: Permission> Authorized<'_, P> {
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

    /// Version of the page tree the decision was based on.
    ///
    /// # Security
    ///
    /// A store must refuse the action if the current tree version differs (ADR 0007).
    #[must_use]
    pub const fn tree_version(&self) -> Option<TreeVersion> {
        self.tree_version
    }

    /// Version of the policy the decision was based on.
    ///
    /// # Security
    ///
    /// A store must refuse the action if the current policy version differs, so a right
    /// revoked in between is not used (ADR 0007).
    #[must_use]
    pub const fn policy_version(&self) -> PolicyVersion {
        self.policy_version
    }

    /// What the decision rested on.
    ///
    /// # Security
    ///
    /// The tree passed to [`PolicyEngine::authorize`] is supplied by the caller. A store
    /// must therefore re-check the basis against its own authoritative state within the
    /// transaction (for a subtree rule: every parent link of the recorded chain), not only
    /// compare version numbers (ADR 0007).
    #[must_use]
    pub const fn basis(&self) -> &DecisionBasis {
        &self.basis
    }

    /// Name of the granted permission.
    #[must_use]
    pub const fn permission_name(&self) -> &'static str {
        P::NAME
    }
}

/// What an authorization decision rested on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionBasis {
    /// A site-wide rule for the resource's site.
    Site,
    /// A rule for exactly the resource's page.
    Page,
    /// A subtree rule: the chain of pages from the resource up to the top of the granted
    /// subtree, both inclusive. Each page's successor in the chain is its parent.
    Subtree(Vec<PageId>),
    /// A rule on the installation (ADR 0011); no tree was consulted.
    Installation,
}

/// Version of a policy (grants, roles and assignments). Supplied by whoever loads the
/// policy; increases with every change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PolicyVersion(u64);

impl PolicyVersion {
    /// Creates a version from its stored raw value.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Maximum length of a role name.
pub const MAX_ROLE_NAME_LEN: usize = 64;

/// Name of a role: 1 to [`MAX_ROLE_NAME_LEN`] characters of `[a-z0-9_.-]`.
///
/// # Security
///
/// Restricting names to lowercase ASCII rules out roles that only differ by invisible
/// characters, case or homoglyphs and would look identical in a UI or audit log.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RoleName(String);

impl RoleName {
    /// Validates a role name.
    ///
    /// # Errors
    ///
    /// [`PolicyError::InvalidRoleName`] if the name is empty, too long or contains a
    /// character outside `[a-z0-9_.-]`.
    pub fn new(name: &str) -> Result<Self, PolicyError> {
        let valid = !name.is_empty()
            && name.len() <= MAX_ROLE_NAME_LEN
            && name.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-')
            });
        if valid {
            Ok(Self(name.to_owned()))
        } else {
            Err(PolicyError::InvalidRoleName)
        }
    }

    /// The name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Where a rule applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The site itself and every page of it.
    Site(SiteId),
    /// Exactly one page.
    Page(SiteId, PageId),
    /// A page and everything below it in the page tree.
    Subtree(SiteId, PageId),
    /// The installation itself, for actions outside any site (ADR 0011). Covers only
    /// [`ResourceRef::Installation`], never a site or a page.
    Installation,
}

impl Scope {
    /// The basis on which this scope covers the resource, or `None` if it does not.
    /// Errors of the tree count as "not covered".
    fn covers(self, resource: ResourceRef, tree: &PageTree) -> Option<DecisionBasis> {
        match (self, resource) {
            (Self::Site(site), _) => (resource.site() == Some(site)).then_some(DecisionBasis::Site),
            (Self::Page(site, page), ResourceRef::Page(r_site, r_page)) => {
                (site == r_site && page == r_page).then_some(DecisionBasis::Page)
            }
            (Self::Subtree(site, top), ResourceRef::Page(r_site, r_page)) => {
                if site != r_site || tree.site() != site {
                    return None;
                }
                ancestor_chain(tree, r_page, top).map(DecisionBasis::Subtree)
            }
            // The installation is never decided on a tree; see
            // `PolicyEngine::authorize_installation`.
            (
                Self::Page(..) | Self::Subtree(..),
                ResourceRef::Site(_) | ResourceRef::Installation,
            )
            | (Self::Installation, _) => None,
        }
    }
}

/// The chain `page, parent(page), …, top`, or `None` if `top` is not an ancestor of
/// `page` (or `page` itself). The walk is bounded by the tree's depth limit.
fn ancestor_chain(tree: &PageTree, page: PageId, top: PageId) -> Option<Vec<PageId>> {
    let mut chain = vec![page];
    let mut current = page;
    for _ in 0..=MAX_TREE_DEPTH {
        if current == top {
            return Some(chain);
        }
        current = tree.parent(current)?;
        chain.push(current);
    }
    None
}

/// One permission on one scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    permission: &'static str,
    scope: Scope,
}

impl Rule {
    /// Permission `P` on `scope`.
    #[must_use]
    pub const fn new<P: Permission>(scope: Scope) -> Self {
        Self {
            permission: P::NAME,
            scope,
        }
    }
}

/// A rule granted directly to a principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    principal: PrincipalId,
    rule: Rule,
}

impl Grant {
    /// Grants permission `P` to `principal` on `scope`.
    #[must_use]
    pub const fn new<P: Permission>(principal: PrincipalId, scope: Scope) -> Self {
        Self {
            principal,
            rule: Rule::new::<P>(scope),
        }
    }
}

/// A named bundle of rules. Roles are data, not code paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    name: RoleName,
    rules: Vec<Rule>,
}

impl Role {
    /// Creates a role. A role without rules allows nothing.
    #[must_use]
    pub const fn new(name: RoleName, rules: Vec<Rule>) -> Self {
        Self { name, rules }
    }

    /// Name of the role.
    #[must_use]
    pub const fn name(&self) -> &RoleName {
        &self.name
    }
}

/// Assignment of a role (by name) to a principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleAssignment {
    principal: PrincipalId,
    role: RoleName,
}

impl RoleAssignment {
    /// Assigns the role named `role` to `principal`.
    #[must_use]
    pub const fn new(principal: PrincipalId, role: RoleName) -> Self {
        Self { principal, role }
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
    /// No rule covers the requested action.
    NotPermitted,
}

impl core::fmt::Display for Denied {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("access denied")
    }
}

impl core::error::Error for Denied {}

/// Why a policy could not be built. Building fails closed: an inconsistent policy is
/// refused as a whole instead of being applied partially.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyError {
    /// Two roles have the same name.
    DuplicateRole,
    /// An assignment refers to a role that does not exist.
    UnknownRole,
    /// A role name does not follow the rules of [`RoleName`].
    InvalidRoleName,
}

impl core::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid policy")
    }
}

impl core::error::Error for PolicyError {}

/// Evaluates rules. Everything that is not explicitly granted is denied.
#[derive(Debug, Clone, Default)]
pub struct PolicyEngine {
    version: PolicyVersion,
    /// Effective rules per principal (direct grants plus rules of assigned roles).
    rules: BTreeMap<PrincipalId, Vec<Rule>>,
}

impl PolicyEngine {
    /// Creates an engine with direct grants only. An empty list denies everything.
    #[must_use]
    pub fn new(version: PolicyVersion, grants: Vec<Grant>) -> Self {
        let mut rules: BTreeMap<PrincipalId, Vec<Rule>> = BTreeMap::new();
        for grant in grants {
            rules.entry(grant.principal).or_default().push(grant.rule);
        }
        Self { version, rules }
    }

    /// The version of the policy this engine evaluates.
    #[must_use]
    pub const fn version(&self) -> PolicyVersion {
        self.version
    }

    /// Creates an engine with direct grants, roles and role assignments.
    ///
    /// # Errors
    ///
    /// [`PolicyError::DuplicateRole`] if two roles share a name, [`PolicyError::UnknownRole`]
    /// if an assignment refers to a role that does not exist.
    pub fn with_roles(
        version: PolicyVersion,
        grants: Vec<Grant>,
        roles: Vec<Role>,
        assignments: Vec<RoleAssignment>,
    ) -> Result<Self, PolicyError> {
        let mut by_name: BTreeMap<RoleName, Vec<Rule>> = BTreeMap::new();
        for role in roles {
            if by_name.insert(role.name, role.rules).is_some() {
                return Err(PolicyError::DuplicateRole);
            }
        }
        let mut engine = Self::new(version, grants);
        for assignment in assignments {
            let role_rules = by_name
                .get(&assignment.role)
                .ok_or(PolicyError::UnknownRole)?;
            engine
                .rules
                .entry(assignment.principal)
                .or_default()
                .extend(role_rules.iter().copied());
        }
        Ok(engine)
    }

    /// Names of all permissions `principal` holds on `resource` according to `tree`.
    ///
    /// # Security
    ///
    /// This issues no token. It exists for checks that compare rights before and after a
    /// structural change (a move must not grant any permission that was not held before),
    /// and covers every permission automatically because it is computed from the rules.
    #[must_use]
    pub fn effective_permissions(
        &self,
        tree: &PageTree,
        principal: PrincipalId,
        resource: ResourceRef,
    ) -> BTreeSet<&'static str> {
        if resource.site() != Some(tree.site()) {
            return BTreeSet::new();
        }
        if let ResourceRef::Page(_, page) = resource
            && !tree.contains(page)
        {
            return BTreeSet::new();
        }
        self.rules
            .get(&principal)
            .map(|rules| {
                rules
                    .iter()
                    .filter(|rule| rule.scope.covers(resource, tree).is_some())
                    .map(|rule| rule.permission)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Checks whether `principal` may perform `P` on `resource`.
    ///
    /// `tree` must be the page tree of the resource's site as read in the unit of work
    /// identified by `brand`. The token records the tree version.
    ///
    /// # Errors
    ///
    /// Returns [`Denied::NotPermitted`] unless a rule covers the action, and always if `tree`
    /// belongs to another site or a page of the resource is not part of the tree.
    pub fn authorize<'b, P: Permission>(
        &self,
        _brand: Brand<'b>,
        tree: &PageTree,
        principal: PrincipalId,
        resource: ResourceRef,
    ) -> Result<Authorized<'b, P>, Denied> {
        if resource.site() != Some(tree.site()) {
            return Err(Denied::NotPermitted);
        }
        if let ResourceRef::Page(_, page) = resource
            && !tree.contains(page)
        {
            return Err(Denied::NotPermitted);
        }
        let basis = self.rules.get(&principal).and_then(|rules| {
            rules
                .iter()
                .filter(|rule| rule.permission == P::NAME)
                .find_map(|rule| rule.scope.covers(resource, tree))
        });
        let basis = basis.ok_or(Denied::NotPermitted)?;
        Ok(Authorized {
            principal,
            resource,
            tree_version: Some(tree.version()),
            policy_version: self.version,
            basis,
            _brand: PhantomData,
            _permission: PhantomData,
        })
    }

    /// Whether `principal` may perform `P` on the installation as a whole (ADR 0011), such
    /// as creating a site. Only grants with [`Scope::Installation`] count; no site or page
    /// grant reaches the installation. The token binds to the policy version only.
    ///
    /// # Errors
    ///
    /// [`Denied::NotPermitted`] if no installation grant of `P` exists for `principal`.
    pub fn authorize_installation<'b, P: Permission>(
        &self,
        _brand: Brand<'b>,
        principal: PrincipalId,
    ) -> Result<Authorized<'b, P>, Denied> {
        let granted = self.rules.get(&principal).is_some_and(|rules| {
            rules
                .iter()
                .any(|rule| rule.permission == P::NAME && rule.scope == Scope::Installation)
        });
        if !granted {
            return Err(Denied::NotPermitted);
        }
        Ok(Authorized {
            principal,
            resource: ResourceRef::Installation,
            tree_version: None,
            policy_version: self.version,
            basis: DecisionBasis::Installation,
            _brand: PhantomData,
            _permission: PhantomData,
        })
    }

    /// Names of the permissions `principal` holds on the installation.
    #[must_use]
    pub fn effective_installation_permissions(
        &self,
        principal: PrincipalId,
    ) -> BTreeSet<&'static str> {
        self.rules
            .get(&principal)
            .map(|rules| {
                rules
                    .iter()
                    .filter(|rule| rule.scope == Scope::Installation)
                    .map(|rule| rule.permission)
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: PrincipalId = PrincipalId::new(1);
    const BOB: PrincipalId = PrincipalId::new(2);
    const SITE_A: SiteId = SiteId::new(10);
    const SITE_B: SiteId = SiteId::new(20);

    const ROOT: PageId = PageId::new(1);
    const PRESSE: PageId = PageId::new(10);
    const PRESSE_2026: PageId = PageId::new(11);
    const PRESSEARCHIV: PageId = PageId::new(20);
    const KARRIERE: PageId = PageId::new(30);

    #[test]
    fn accessors_return_what_was_given_and_errors_stay_generic() {
        assert_eq!(PolicyVersion::new(7).get(), 7);
        let name = RoleName::new("redaktion").unwrap();
        assert_eq!(name.as_str(), "redaktion");
        let role = Role::new(name.clone(), Vec::new());
        assert_eq!(role.name(), &name);
        for error in [
            PolicyError::DuplicateRole,
            PolicyError::UnknownRole,
            PolicyError::InvalidRoleName,
        ] {
            assert_eq!(error.to_string(), "invalid policy");
        }
    }

    /// root
    /// ├── presse
    /// │   └── 2026
    /// ├── pressearchiv
    /// └── karriere
    fn tree(site: SiteId) -> PageTree {
        let mut tree = PageTree::new(site, ROOT);
        tree.insert(PRESSE, ROOT).unwrap();
        tree.insert(PRESSE_2026, PRESSE).unwrap();
        tree.insert(PRESSEARCHIV, ROOT).unwrap();
        tree.insert(KARRIERE, ROOT).unwrap();
        tree
    }

    fn page(site: SiteId, id: PageId) -> ResourceRef {
        ResourceRef::Page(site, id)
    }

    /// Whether `principal` may perform `P` on `resource`, given `tree`.
    fn allowed<P: Permission>(
        engine: &PolicyEngine,
        tree: &PageTree,
        principal: PrincipalId,
        resource: ResourceRef,
    ) -> bool {
        with_brand(|brand| {
            engine
                .authorize::<P>(brand, tree, principal, resource)
                .is_ok()
        })
    }

    fn presse_editor() -> PolicyEngine {
        PolicyEngine::new(
            PolicyVersion::new(1),
            vec![Grant::new::<EditContent>(
                ALICE,
                Scope::Subtree(SITE_A, PRESSE),
            )],
        )
    }

    #[test]
    fn async_brand_issues_tokens_inside_the_unit_of_work() {
        use core::task::{Context, Poll, Waker};
        let engine = presse_editor();
        let tree = tree(SITE_A);
        let future = with_brand_async(async |brand| {
            engine
                .authorize::<EditContent>(brand, &tree, ALICE, page(SITE_A, PRESSE_2026))
                .is_ok()
        });
        let mut future = core::pin::pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(future.as_mut().poll(&mut cx), Poll::Ready(true));
    }

    // --- default deny ------------------------------------------------------------------

    #[test]
    fn empty_policy_denies_everything() {
        let engine = PolicyEngine::default();
        let tree = tree(SITE_A);
        assert!(!allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            ResourceRef::Site(SITE_A)
        ));
        assert!(!allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, ROOT)
        ));
    }

    #[test]
    fn denial_message_reveals_nothing() {
        assert_eq!(Denied::NotPermitted.to_string(), "access denied");
    }

    // --- exact page and site grants ----------------------------------------------------

    #[test]
    fn exact_grant_allows_and_token_carries_context() {
        let engine = PolicyEngine::new(
            PolicyVersion::new(1),
            vec![Grant::new::<EditContent>(
                ALICE,
                Scope::Page(SITE_A, PRESSE),
            )],
        );
        let tree = tree(SITE_A);
        with_brand(|brand| {
            let token = engine
                .authorize::<EditContent>(brand, &tree, ALICE, page(SITE_A, PRESSE))
                .unwrap();
            assert_eq!(token.principal(), ALICE);
            assert_eq!(token.resource(), page(SITE_A, PRESSE));
            assert_eq!(token.tree_version(), Some(tree.version()));
            assert_eq!(token.permission_name(), "content.edit");
        });
    }

    #[test]
    fn page_grant_does_not_cover_children_other_pages_or_the_site() {
        let engine = PolicyEngine::new(
            PolicyVersion::new(1),
            vec![Grant::new::<EditContent>(
                ALICE,
                Scope::Page(SITE_A, PRESSE),
            )],
        );
        let tree = tree(SITE_A);
        assert!(!allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, PRESSE_2026)
        ));
        assert!(!allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, KARRIERE)
        ));
        assert!(!allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            ResourceRef::Site(SITE_A)
        ));
    }

    #[test]
    fn site_grant_covers_pages_of_that_site_only() {
        let engine = PolicyEngine::new(
            PolicyVersion::new(1),
            vec![Grant::new::<EditContent>(ALICE, Scope::Site(SITE_A))],
        );
        assert!(allowed::<EditContent>(
            &engine,
            &tree(SITE_A),
            ALICE,
            page(SITE_A, KARRIERE)
        ));
        assert!(!allowed::<EditContent>(
            &engine,
            &tree(SITE_B),
            ALICE,
            page(SITE_B, KARRIERE)
        ));
        assert!(!allowed::<EditContent>(
            &engine,
            &tree(SITE_B),
            ALICE,
            ResourceRef::Site(SITE_B)
        ));
    }

    // --- subtree grants (acceptance criteria A1) ---------------------------------------

    #[test]
    fn subtree_grant_covers_the_page_and_its_descendants() {
        let engine = presse_editor();
        let tree = tree(SITE_A);
        assert!(allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, PRESSE)
        ));
        assert!(allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, PRESSE_2026)
        ));
    }

    #[test]
    fn subtree_grant_does_not_cover_similarly_named_sibling() {
        // "/pressearchiv" starts with "/presse" as a string, but it is not below it.
        assert!(!allowed::<EditContent>(
            &presse_editor(),
            &tree(SITE_A),
            ALICE,
            page(SITE_A, PRESSEARCHIV)
        ));
    }

    #[test]
    fn subtree_grant_does_not_cover_other_branches_parents_or_the_site() {
        let engine = presse_editor();
        let tree = tree(SITE_A);
        assert!(!allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, KARRIERE)
        ));
        assert!(!allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, ROOT)
        ));
        assert!(!allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            ResourceRef::Site(SITE_A)
        ));
    }

    #[test]
    fn subtree_grant_does_not_cover_the_same_ids_on_another_site() {
        assert!(!allowed::<EditContent>(
            &presse_editor(),
            &tree(SITE_B),
            ALICE,
            page(SITE_B, PRESSE_2026)
        ));
    }

    #[test]
    fn tree_of_another_site_is_refused() {
        // Even a site-wide grant must not be decided with a foreign tree.
        let engine = PolicyEngine::new(
            PolicyVersion::new(1),
            vec![Grant::new::<EditContent>(ALICE, Scope::Site(SITE_A))],
        );
        assert!(!allowed::<EditContent>(
            &engine,
            &tree(SITE_B),
            ALICE,
            page(SITE_A, PRESSE)
        ));
    }

    #[test]
    fn page_that_is_not_in_the_tree_is_refused() {
        let engine = PolicyEngine::new(
            PolicyVersion::new(1),
            vec![Grant::new::<EditContent>(ALICE, Scope::Site(SITE_A))],
        );
        assert!(!allowed::<EditContent>(
            &engine,
            &tree(SITE_A),
            ALICE,
            page(SITE_A, PageId::new(999))
        ));
    }

    #[test]
    fn moved_pages_lose_and_gain_rights() {
        let engine = presse_editor();
        let mut tree = tree(SITE_A);
        // moving out of /presse loses the right
        tree.move_page(PRESSE_2026, KARRIERE).unwrap();
        assert!(!allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, PRESSE_2026)
        ));
        // moving into /presse gains it
        tree.move_page(KARRIERE, PRESSE).unwrap();
        assert!(allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, KARRIERE)
        ));
        assert!(allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, PRESSE_2026)
        ));
    }

    #[test]
    fn token_records_the_tree_version_it_was_based_on() {
        let engine = presse_editor();
        let mut tree = tree(SITE_A);
        let before = tree.version();
        let recorded = with_brand(|brand| {
            engine
                .authorize::<EditContent>(brand, &tree, ALICE, page(SITE_A, PRESSE_2026))
                .map(|token| token.tree_version())
        });
        tree.move_page(PRESSE_2026, KARRIERE).unwrap();
        assert_eq!(recorded, Ok(Some(before)));
        assert_ne!(tree.version(), before, "a store can detect the change");
    }

    // --- binding to principal and permission -------------------------------------------

    #[test]
    fn grant_is_bound_to_principal() {
        assert!(!allowed::<EditContent>(
            &presse_editor(),
            &tree(SITE_A),
            BOB,
            page(SITE_A, PRESSE)
        ));
    }

    #[test]
    fn grant_is_bound_to_permission() {
        let engine = presse_editor();
        let tree = tree(SITE_A);
        assert!(!allowed::<PublishContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, PRESSE)
        ));
        assert!(!allowed::<MovePage>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, PRESSE)
        ));
        assert!(!allowed::<ReadDraft>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, PRESSE)
        ));
    }

    // --- roles -------------------------------------------------------------------------

    fn role(name: &str, rules: Vec<Rule>) -> Role {
        Role::new(RoleName::new(name).unwrap(), rules)
    }

    fn assign(principal: PrincipalId, role: &str) -> RoleAssignment {
        RoleAssignment::new(principal, RoleName::new(role).unwrap())
    }

    #[test]
    fn role_bundles_rules_for_assigned_principals() {
        let editor = role(
            "presse-redaktion",
            vec![
                Rule::new::<EditContent>(Scope::Subtree(SITE_A, PRESSE)),
                Rule::new::<ReadDraft>(Scope::Subtree(SITE_A, PRESSE)),
            ],
        );
        let engine = PolicyEngine::with_roles(
            PolicyVersion::new(1),
            vec![],
            vec![editor],
            vec![assign(ALICE, "presse-redaktion")],
        )
        .unwrap();
        let tree = tree(SITE_A);
        assert!(allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, PRESSE_2026)
        ));
        assert!(allowed::<ReadDraft>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, PRESSE_2026)
        ));
        assert!(!allowed::<PublishContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, PRESSE_2026)
        ));
        assert!(!allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, KARRIERE)
        ));
        // not assigned
        assert!(!allowed::<EditContent>(
            &engine,
            &tree,
            BOB,
            page(SITE_A, PRESSE)
        ));
    }

    #[test]
    fn role_without_rules_allows_nothing() {
        let engine = PolicyEngine::with_roles(
            PolicyVersion::new(1),
            vec![],
            vec![role("leer", vec![])],
            vec![assign(ALICE, "leer")],
        )
        .unwrap();
        let tree = tree(SITE_A);
        assert!(!allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, PRESSE)
        ));
        assert!(!allowed::<ReadDraft>(
            &engine,
            &tree,
            ALICE,
            ResourceRef::Site(SITE_A)
        ));
    }

    #[test]
    fn assignment_to_unknown_role_fails_closed() {
        assert_eq!(
            PolicyEngine::with_roles(
                PolicyVersion::new(1),
                vec![],
                vec![],
                vec![assign(ALICE, "admin")]
            )
            .unwrap_err(),
            PolicyError::UnknownRole
        );
    }

    #[test]
    fn role_names_are_restricted_to_lowercase_ascii() {
        for good in ["admin", "presse-redaktion", "site.admin_2"] {
            assert!(RoleName::new(good).is_ok(), "{good:?}");
        }
        let too_long = "a".repeat(MAX_ROLE_NAME_LEN + 1);
        for bad in [
            "",
            "Admin",
            "admin ",
            " admin",
            "adm\u{0131}n",
            "\u{430}dmin",
            "admin\u{200B}",
            "ad/min",
            too_long.as_str(),
        ] {
            assert_eq!(
                RoleName::new(bad),
                Err(PolicyError::InvalidRoleName),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn role_names_are_compared_exactly() {
        let admin = role("admin", vec![Rule::new::<EditContent>(Scope::Site(SITE_A))]);
        assert_eq!(
            PolicyEngine::with_roles(
                PolicyVersion::new(1),
                vec![],
                vec![admin],
                vec![assign(ALICE, "admin2")]
            )
            .unwrap_err(),
            PolicyError::UnknownRole
        );
    }

    #[test]
    fn duplicate_role_names_fail_closed() {
        let a = role(
            "editor",
            vec![Rule::new::<EditContent>(Scope::Site(SITE_A))],
        );
        let b = role("editor", vec![]);
        assert_eq!(
            PolicyEngine::with_roles(PolicyVersion::new(1), vec![], vec![a, b], vec![])
                .unwrap_err(),
            PolicyError::DuplicateRole
        );
    }

    #[test]
    fn direct_grants_and_roles_combine() {
        let engine = PolicyEngine::with_roles(
            PolicyVersion::new(1),
            vec![Grant::new::<PublishContent>(
                ALICE,
                Scope::Page(SITE_A, KARRIERE),
            )],
            vec![role(
                "presse",
                vec![Rule::new::<EditContent>(Scope::Subtree(SITE_A, PRESSE))],
            )],
            vec![assign(ALICE, "presse")],
        )
        .unwrap();
        let tree = tree(SITE_A);
        assert!(allowed::<PublishContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, KARRIERE)
        ));
        assert!(allowed::<EditContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, PRESSE)
        ));
        assert!(!allowed::<PublishContent>(
            &engine,
            &tree,
            ALICE,
            page(SITE_A, PRESSE)
        ));
    }
}

#[cfg(test)]
mod basis_tests {
    use super::*;
    use std::collections::BTreeSet;

    const ALICE: PrincipalId = PrincipalId::new(1);
    const SITE: SiteId = SiteId::new(10);
    const ROOT: PageId = PageId::new(1);
    const PRESSE: PageId = PageId::new(10);
    const Y2026: PageId = PageId::new(11);
    const NOVEMBER: PageId = PageId::new(12);

    fn tree() -> PageTree {
        let mut tree = PageTree::new(SITE, ROOT);
        tree.insert(PRESSE, ROOT).unwrap();
        tree.insert(Y2026, PRESSE).unwrap();
        tree.insert(NOVEMBER, Y2026).unwrap();
        tree
    }

    fn basis(scope: Scope, resource: ResourceRef) -> Option<DecisionBasis> {
        let engine = PolicyEngine::new(
            PolicyVersion::new(7),
            vec![Grant::new::<EditContent>(ALICE, scope)],
        );
        let tree = tree();
        with_brand(|brand| {
            engine
                .authorize::<EditContent>(brand, &tree, ALICE, resource)
                .ok()
                .map(|token| token.basis().clone())
        })
    }

    #[test]
    fn subtree_token_records_the_ancestor_chain() {
        assert_eq!(
            basis(
                Scope::Subtree(SITE, PRESSE),
                ResourceRef::Page(SITE, NOVEMBER)
            ),
            Some(DecisionBasis::Subtree(vec![NOVEMBER, Y2026, PRESSE]))
        );
        assert_eq!(
            basis(
                Scope::Subtree(SITE, PRESSE),
                ResourceRef::Page(SITE, PRESSE)
            ),
            Some(DecisionBasis::Subtree(vec![PRESSE]))
        );
    }

    #[test]
    fn recorded_chain_matches_the_tree() {
        let tree = tree();
        let Some(DecisionBasis::Subtree(chain)) = basis(
            Scope::Subtree(SITE, PRESSE),
            ResourceRef::Page(SITE, NOVEMBER),
        ) else {
            panic!("expected a subtree basis");
        };
        for pair in chain.windows(2) {
            assert_eq!(tree.parent(pair[0]), Some(pair[1]));
        }
    }

    #[test]
    fn site_and_page_tokens_record_their_basis() {
        assert_eq!(
            basis(Scope::Site(SITE), ResourceRef::Page(SITE, NOVEMBER)),
            Some(DecisionBasis::Site)
        );
        assert_eq!(
            basis(
                Scope::Page(SITE, NOVEMBER),
                ResourceRef::Page(SITE, NOVEMBER)
            ),
            Some(DecisionBasis::Page)
        );
    }

    #[test]
    fn token_records_the_policy_version() {
        let engine = PolicyEngine::new(
            PolicyVersion::new(7),
            vec![Grant::new::<EditContent>(ALICE, Scope::Site(SITE))],
        );
        let tree = tree();
        let version = with_brand(|brand| {
            engine
                .authorize::<EditContent>(brand, &tree, ALICE, ResourceRef::Site(SITE))
                .map(|token| token.policy_version())
        });
        assert_eq!(version, Ok(PolicyVersion::new(7)));
    }

    #[test]
    fn effective_permissions_follow_the_rules_and_the_tree() {
        let engine = PolicyEngine::new(
            PolicyVersion::new(1),
            vec![
                Grant::new::<EditContent>(ALICE, Scope::Site(SITE)),
                Grant::new::<PublishContent>(ALICE, Scope::Subtree(SITE, Y2026)),
            ],
        );
        let tree = tree();
        let at = |page| engine.effective_permissions(&tree, ALICE, ResourceRef::Page(SITE, page));
        assert_eq!(
            at(NOVEMBER),
            BTreeSet::from(["content.edit", "content.publish"])
        );
        assert_eq!(at(PRESSE), BTreeSet::from(["content.edit"]));
        assert!(
            engine
                .effective_permissions(&tree, PrincipalId::new(99), ResourceRef::Page(SITE, PRESSE))
                .is_empty()
        );
        assert!(
            engine
                .effective_permissions(&tree, ALICE, ResourceRef::Page(SITE, PageId::new(999)))
                .is_empty()
        );
    }

    #[test]
    fn permission_names_are_unique() {
        let names = [
            ReadDraft::NAME,
            EditContent::NAME,
            PublishContent::NAME,
            MovePage::NAME,
            CreatePage::NAME,
            CreateSite::NAME,
        ];
        let unique: BTreeSet<&str> = names.iter().copied().collect();
        assert_eq!(unique.len(), names.len());
    }
}

#[cfg(test)]
mod installation {
    //! ADR 0011: permissions on the installation as a whole (creating sites).

    use super::*;

    const OPERATOR: PrincipalId = PrincipalId::new(1000);
    const SITE: SiteId = SiteId::new(1);
    const ROOT: PageId = PageId::new(1);

    fn installation_policy(grants: Vec<Grant>) -> PolicyEngine {
        PolicyEngine::new(PolicyVersion::new(3), grants)
    }

    #[test]
    fn an_installation_grant_allows_installation_actions() {
        let policy = installation_policy(vec![Grant::new::<CreateSite>(
            OPERATOR,
            Scope::Installation,
        )]);
        with_brand(|brand| {
            let token = policy
                .authorize_installation::<CreateSite>(brand, OPERATOR)
                .unwrap();
            assert_eq!(token.resource(), ResourceRef::Installation);
            assert_eq!(token.basis(), &DecisionBasis::Installation);
            assert_eq!(token.policy_version(), PolicyVersion::new(3));
            assert_eq!(token.tree_version(), None, "no tree was consulted");
            assert_eq!(token.permission_name(), "site.create");
        });
    }

    #[test]
    fn site_grants_do_not_reach_the_installation() {
        // no escalation from a site (even a site-wide grant of the same permission) to the
        // installation, and no installation action for another principal or permission
        let policy = installation_policy(vec![
            Grant::new::<CreateSite>(OPERATOR, Scope::Site(SITE)),
            Grant::new::<EditContent>(OPERATOR, Scope::Installation),
        ]);
        with_brand(|brand| {
            assert_eq!(
                policy
                    .authorize_installation::<CreateSite>(brand, OPERATOR)
                    .map(drop),
                Err(Denied::NotPermitted)
            );
            assert!(
                policy
                    .authorize_installation::<CreateSite>(brand, PrincipalId::new(1))
                    .is_err()
            );
        });
        assert!(
            installation_policy(vec![])
                .effective_installation_permissions(OPERATOR)
                .is_empty()
        );
    }

    #[test]
    fn the_installation_is_not_a_resource_of_any_tree() {
        let tree = PageTree::new(SITE, ROOT);
        let policy = installation_policy(vec![
            Grant::new::<CreateSite>(OPERATOR, Scope::Installation),
            Grant::new::<CreateSite>(OPERATOR, Scope::Site(SITE)),
        ]);
        with_brand(|brand| {
            assert!(
                policy
                    .authorize::<CreateSite>(brand, &tree, OPERATOR, ResourceRef::Installation)
                    .is_err()
            );
        });
        assert!(
            policy
                .effective_permissions(&tree, OPERATOR, ResourceRef::Installation)
                .is_empty()
        );
        assert_eq!(ResourceRef::Installation.site(), None);
        assert_eq!(
            policy.effective_installation_permissions(OPERATOR),
            BTreeSet::from(["site.create"])
        );
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// A subtree grant allows exactly the pages for which the tree says "within".
        #[test]
        fn subtree_grant_matches_tree_ancestry(
            links in prop::collection::vec((2_u64..30, 1_u64..30), 0..60),
            top in 1_u64..30,
            target in 1_u64..30,
        ) {
            let site = SiteId::new(1);
            let mut tree = PageTree::new(site, PageId::new(1));
            for (child, parent) in links {
                let _ = tree.insert(PageId::new(child), PageId::new(parent));
            }
            let principal = PrincipalId::new(1);
            let engine = PolicyEngine::new(PolicyVersion::new(1), vec![Grant::new::<EditContent>(
                principal,
                Scope::Subtree(site, PageId::new(top)),
            )]);
            let resource = ResourceRef::Page(site, PageId::new(target));
            let decision = with_brand(|brand| {
                engine.authorize::<EditContent>(brand, &tree, principal, resource).is_ok()
            });
            // Independent oracle: walk up with parent() instead of using is_within.
            let mut expected = false;
            let mut current = Some(PageId::new(target));
            if tree.contains(PageId::new(target)) && tree.contains(PageId::new(top)) {
                while let Some(page) = current {
                    if page == PageId::new(top) {
                        expected = true;
                        break;
                    }
                    current = tree.parent(page);
                }
            }
            prop_assert_eq!(decision, expected);
        }

        /// ADR 0011: a grant on the installation covers no site and no page, for any
        /// permission, tree and resource.
        #[test]
        fn installation_grants_cover_no_site_and_no_page(
            links in prop::collection::vec((2_u64..30, 1_u64..30), 0..60),
            site in 0_u64..4,
            other_site in 0_u64..4,
            target in 0_u64..32,
            whole_site in any::<bool>(),
        ) {
            let (site, other_site) = (SiteId::new(site), SiteId::new(other_site));
            let mut tree = PageTree::new(site, PageId::new(1));
            for (child, parent) in links {
                let _ = tree.insert(PageId::new(child), PageId::new(parent));
            }
            let principal = PrincipalId::new(1);
            let grants = vec![
                Grant::new::<ReadDraft>(principal, Scope::Installation),
                Grant::new::<EditContent>(principal, Scope::Installation),
                Grant::new::<PublishContent>(principal, Scope::Installation),
                Grant::new::<MovePage>(principal, Scope::Installation),
                Grant::new::<CreatePage>(principal, Scope::Installation),
                Grant::new::<CreateSite>(principal, Scope::Installation),
            ];
            let engine = PolicyEngine::new(PolicyVersion::new(1), grants);
            let resource = if whole_site {
                ResourceRef::Site(other_site)
            } else {
                ResourceRef::Page(other_site, PageId::new(target))
            };
            let any_token = with_brand(|brand| {
                engine.authorize::<ReadDraft>(brand, &tree, principal, resource).is_ok()
                    || engine.authorize::<EditContent>(brand, &tree, principal, resource).is_ok()
                    || engine.authorize::<PublishContent>(brand, &tree, principal, resource).is_ok()
                    || engine.authorize::<MovePage>(brand, &tree, principal, resource).is_ok()
                    || engine.authorize::<CreatePage>(brand, &tree, principal, resource).is_ok()
                    || engine.authorize::<CreateSite>(brand, &tree, principal, resource).is_ok()
            });
            prop_assert!(!any_token);
            prop_assert!(engine.effective_permissions(&tree, principal, resource).is_empty());
        }
    }
}
