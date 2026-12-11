//! Domain model of BastionCMS.
//!
//! Pure logic without I/O. This crate does not depend on any other workspace crate.
//!
//! # Security
//!
//! Identifiers are newtypes so that an ID of one kind (for example a [`PageId`])
//! can never be passed where another kind (for example a [`SiteId`]) is expected.

mod tree;
mod workflow;

pub use tree::{DeleteMode, MAX_TREE_DEPTH, MAX_TREE_PAGES, PageTree, TreeError, TreeVersion};
pub use workflow::{
    Approved, Content, Draft, InReview, Published, ReviewRule, WorkflowError, WorkflowState,
};

/// Identifier of a site (one website in a multi-site installation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SiteId(u64);

impl SiteId {
    /// Creates a site identifier from its raw value.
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

/// Identifier of a page within a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PageId(u64);

impl PageId {
    /// Creates a page identifier from its raw value.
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

/// Identifier of an acting principal (a user, a service account or an extension).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PrincipalId(u64);

impl PrincipalId {
    /// Creates a principal identifier from its raw value.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// First identifier of the range reserved for service accounts (CLI, workers). Users are
    /// below it, so an audit entry of a service can never be mistaken for one of a user.
    pub const FIRST_SERVICE: u64 = 1 << 62;

    /// Whether the identifier is in the range reserved for service accounts.
    #[must_use]
    pub const fn is_service(self) -> bool {
        self.0 >= Self::FIRST_SERVICE
    }
}

/// A resource that an action is performed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResourceRef {
    /// A whole site.
    Site(SiteId),
    /// A single page of a site.
    Page(SiteId, PageId),
    /// The installation as a whole, for actions outside any site, such as creating a site
    /// (ADR 0011).
    Installation,
}

impl ResourceRef {
    /// Returns the site the resource belongs to; `None` for the installation.
    #[must_use]
    pub const fn site(self) -> Option<SiteId> {
        match self {
            Self::Site(site) | Self::Page(site, _) => Some(site),
            Self::Installation => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_principals_have_their_own_range() {
        assert!(!PrincipalId::new(1).is_service());
        assert!(!PrincipalId::new(PrincipalId::FIRST_SERVICE - 1).is_service());
        assert!(PrincipalId::new(PrincipalId::FIRST_SERVICE).is_service());
        assert!(PrincipalId::new(u64::MAX).is_service());
    }

    #[test]
    fn resource_reports_its_site() {
        let site = SiteId::new(3);
        assert_eq!(ResourceRef::Site(site).site(), Some(site));
        assert_eq!(ResourceRef::Page(site, PageId::new(42)).site(), Some(site));
        assert_eq!(ResourceRef::Installation.site(), None);
    }
}
