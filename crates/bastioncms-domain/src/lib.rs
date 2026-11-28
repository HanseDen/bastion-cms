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
}

/// A resource that an action is performed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResourceRef {
    /// A whole site.
    Site(SiteId),
    /// A single page of a site.
    Page(SiteId, PageId),
}

impl ResourceRef {
    /// Returns the site the resource belongs to.
    #[must_use]
    pub const fn site(self) -> SiteId {
        match self {
            Self::Site(site) | Self::Page(site, _) => site,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_reports_its_site() {
        let site = SiteId::new(3);
        assert_eq!(ResourceRef::Site(site).site(), site);
        assert_eq!(ResourceRef::Page(site, PageId::new(42)).site(), site);
    }
}
