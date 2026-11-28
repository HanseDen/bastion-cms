//! Minimal page tree of one site: parent links, ancestry checks and moves.
//!
//! # Security
//!
//! Subtree permissions ("everything below /presse") are decided with this tree, never with
//! path strings, so `/pressearchiv` can never match a grant on `/presse`.
//!
//! The tree is always acyclic and at most [`MAX_TREE_DEPTH`] levels deep. Trees loaded from
//! storage are checked by [`PageTree::from_links`]; every change is checked before it is
//! applied. Walks up the tree are additionally bounded, so even a broken invariant cannot
//! cause an endless loop.
//!
//! Every structural change increases the [`TreeVersion`]. An authorization decision records
//! the version it was based on, so a write can detect that the tree changed in between.

use std::collections::BTreeMap;

use crate::{PageId, SiteId};

/// Maximum number of levels below the root page.
pub const MAX_TREE_DEPTH: usize = 64;

/// Maximum number of pages of one site's tree (including the root).
pub const MAX_TREE_PAGES: usize = 100_000;

/// Version of a page tree. Increases with every structural change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TreeVersion(u64);

impl TreeVersion {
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

/// Why a tree operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TreeError {
    /// The page is not part of this tree.
    UnknownPage,
    /// The parent page is not part of this tree.
    UnknownParent,
    /// The page already exists in this tree.
    DuplicatePage,
    /// The parent links form a cycle.
    Cycle,
    /// The operation would make the tree deeper than [`MAX_TREE_DEPTH`].
    TooDeep,
    /// The tree would have more than [`MAX_TREE_PAGES`] pages.
    TooManyPages,
    /// A page cannot be moved below itself or one of its descendants.
    MoveIntoOwnSubtree,
    /// The root page cannot be moved, deleted or get a parent.
    RootIsFixed,
    /// The page has children and the delete mode does not allow removing them.
    HasChildren,
    /// No further tree version is available.
    VersionOverflow,
}

impl core::fmt::Display for TreeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("page tree operation refused")
    }
}

impl core::error::Error for TreeError {}

/// What to do with the children of a page that is deleted. There is deliberately no
/// default: the caller has to decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteMode {
    /// Refuse to delete a page that has children.
    RefuseIfChildren,
    /// Delete the page together with everything below it.
    Recursive,
}

/// The page tree of one site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageTree {
    site: SiteId,
    root: PageId,
    /// Parent of every page except the root.
    parents: BTreeMap<PageId, PageId>,
    version: TreeVersion,
}

impl PageTree {
    /// Creates a tree that only contains its root page.
    #[must_use]
    pub const fn new(site: SiteId, root: PageId) -> Self {
        Self {
            site,
            root,
            parents: BTreeMap::new(),
            version: TreeVersion(0),
        }
    }

    /// Builds a tree from stored parent links `(page, parent)`.
    ///
    /// # Errors
    ///
    /// [`TreeError::RootIsFixed`] if the root has a parent, [`TreeError::DuplicatePage`] if a
    /// page appears twice, [`TreeError::UnknownParent`] if a parent is missing,
    /// [`TreeError::Cycle`] for cyclic links and [`TreeError::TooDeep`] if a page is deeper
    /// than [`MAX_TREE_DEPTH`].
    pub fn from_links(
        site: SiteId,
        root: PageId,
        version: TreeVersion,
        links: impl IntoIterator<Item = (PageId, PageId)>,
    ) -> Result<Self, TreeError> {
        let mut parents = BTreeMap::new();
        for (page, parent) in links {
            if parents.len() >= MAX_TREE_PAGES.saturating_sub(1) {
                return Err(TreeError::TooManyPages);
            }
            if page == root {
                return Err(TreeError::RootIsFixed);
            }
            if parents.insert(page, parent).is_some() {
                return Err(TreeError::DuplicatePage);
            }
        }
        let tree = Self {
            site,
            root,
            parents,
            version,
        };
        tree.check_structure()?;
        Ok(tree)
    }

    /// The site this tree belongs to.
    #[must_use]
    pub const fn site(&self) -> SiteId {
        self.site
    }

    /// The root page.
    #[must_use]
    pub const fn root(&self) -> PageId {
        self.root
    }

    /// The current version of the tree.
    #[must_use]
    pub const fn version(&self) -> TreeVersion {
        self.version
    }

    /// Whether the page is part of this tree.
    #[must_use]
    pub fn contains(&self, page: PageId) -> bool {
        page == self.root || self.parents.contains_key(&page)
    }

    /// The parent of a page; `None` for the root and for unknown pages.
    #[must_use]
    pub fn parent(&self, page: PageId) -> Option<PageId> {
        self.parents.get(&page).copied()
    }

    /// Number of levels between the root and the page (the root has depth 0).
    ///
    /// # Errors
    ///
    /// [`TreeError::UnknownPage`] if the page is not part of the tree; [`TreeError::Cycle`]
    /// or [`TreeError::TooDeep`] if the walk does not reach the root within the depth limit.
    pub fn depth(&self, page: PageId) -> Result<usize, TreeError> {
        if !self.contains(page) {
            return Err(TreeError::UnknownPage);
        }
        let mut depth: usize = 0;
        let mut current = page;
        while current != self.root {
            current = self
                .parents
                .get(&current)
                .copied()
                .ok_or(TreeError::UnknownParent)?;
            depth = depth.checked_add(1).ok_or(TreeError::TooDeep)?;
            if depth > MAX_TREE_DEPTH {
                return Err(TreeError::TooDeep);
            }
        }
        Ok(depth)
    }

    /// Whether `page` is `ancestor` itself or lies below it.
    ///
    /// # Errors
    ///
    /// [`TreeError::UnknownPage`] if either page is not part of the tree.
    pub fn is_within(&self, page: PageId, ancestor: PageId) -> Result<bool, TreeError> {
        if !self.contains(page) || !self.contains(ancestor) {
            return Err(TreeError::UnknownPage);
        }
        let mut current = page;
        for _ in 0..=MAX_TREE_DEPTH {
            if current == ancestor {
                return Ok(true);
            }
            match self.parents.get(&current) {
                Some(parent) => current = *parent,
                None => return Ok(false),
            }
        }
        Err(TreeError::TooDeep)
    }

    /// Adds a new page below `parent`.
    ///
    /// # Errors
    ///
    /// [`TreeError::DuplicatePage`], [`TreeError::UnknownParent`], [`TreeError::TooDeep`] or
    /// [`TreeError::VersionOverflow`].
    pub fn insert(&mut self, page: PageId, parent: PageId) -> Result<(), TreeError> {
        if self.contains(page) {
            return Err(TreeError::DuplicatePage);
        }
        if !self.contains(parent) {
            return Err(TreeError::UnknownParent);
        }
        if self.parents.len() >= MAX_TREE_PAGES.saturating_sub(1) {
            return Err(TreeError::TooManyPages);
        }
        if self.depth(parent)? >= MAX_TREE_DEPTH {
            return Err(TreeError::TooDeep);
        }
        let next = self.next_version()?;
        self.parents.insert(page, parent);
        self.version = next;
        Ok(())
    }

    /// Moves a page, together with everything below it, under `new_parent`.
    ///
    /// # Errors
    ///
    /// [`TreeError::RootIsFixed`] for the root, [`TreeError::UnknownPage`] or
    /// [`TreeError::UnknownParent`] for unknown pages, [`TreeError::MoveIntoOwnSubtree`] if
    /// `new_parent` lies within the moved subtree, [`TreeError::TooDeep`] if the moved subtree
    /// would exceed the depth limit, [`TreeError::VersionOverflow`]. On error the tree is
    /// unchanged.
    pub fn move_page(&mut self, page: PageId, new_parent: PageId) -> Result<(), TreeError> {
        if page == self.root {
            return Err(TreeError::RootIsFixed);
        }
        if !self.contains(page) {
            return Err(TreeError::UnknownPage);
        }
        if !self.contains(new_parent) {
            return Err(TreeError::UnknownParent);
        }
        if self.is_within(new_parent, page)? {
            return Err(TreeError::MoveIntoOwnSubtree);
        }
        let next = self.next_version()?;
        let old_parent = self.parents.insert(page, new_parent);
        if let Err(err) = self.check_structure() {
            // Restore the previous state; the tree must stay valid after a refused move.
            if let Some(previous) = old_parent {
                self.parents.insert(page, previous);
            }
            return Err(err);
        }
        self.version = next;
        Ok(())
    }

    /// Deletes a page. Returns the removed pages (the page first, then its descendants).
    ///
    /// # Security
    ///
    /// Deleting increases the tree version, so tokens issued before the deletion are refused
    /// by the store, also if a page with the same id is created again later.
    ///
    /// # Errors
    ///
    /// [`TreeError::RootIsFixed`] for the root, [`TreeError::UnknownPage`],
    /// [`TreeError::HasChildren`] with [`DeleteMode::RefuseIfChildren`],
    /// [`TreeError::VersionOverflow`]. On error the tree is unchanged.
    pub fn delete(&mut self, page: PageId, mode: DeleteMode) -> Result<Vec<PageId>, TreeError> {
        if page == self.root {
            return Err(TreeError::RootIsFixed);
        }
        if !self.contains(page) {
            return Err(TreeError::UnknownPage);
        }
        let removed = self.subtree(page)?;
        if removed.len() > 1 && mode == DeleteMode::RefuseIfChildren {
            return Err(TreeError::HasChildren);
        }
        let next = self.next_version()?;
        for gone in &removed {
            self.parents.remove(gone);
        }
        self.version = next;
        Ok(removed)
    }

    /// The page and every page below it (the page first).
    ///
    /// # Errors
    ///
    /// [`TreeError::UnknownPage`] if the page is not part of the tree.
    pub fn subtree(&self, page: PageId) -> Result<Vec<PageId>, TreeError> {
        if !self.contains(page) {
            return Err(TreeError::UnknownPage);
        }
        let mut pages = vec![page];
        for &candidate in self.parents.keys() {
            if candidate != page && self.is_within(candidate, page)? {
                pages.push(candidate);
            }
        }
        Ok(pages)
    }

    fn next_version(&self) -> Result<TreeVersion, TreeError> {
        self.version
            .0
            .checked_add(1)
            .map(TreeVersion)
            .ok_or(TreeError::VersionOverflow)
    }

    /// Checks that every page reaches the root without a cycle and within the depth limit.
    ///
    /// Runs in O(n log n): the depth of every page is computed once and remembered, so each
    /// parent link is followed at most once over the whole check.
    fn check_structure(&self) -> Result<(), TreeError> {
        let mut depths: BTreeMap<PageId, usize> = BTreeMap::new();
        depths.insert(self.root, 0);
        let mut path: Vec<PageId> = Vec::new();
        for &start in self.parents.keys() {
            path.clear();
            let mut current = start;
            // Walk up until a page with known depth is reached.
            let mut known = loop {
                if let Some(&depth) = depths.get(&current) {
                    break depth;
                }
                if path.len() > MAX_TREE_DEPTH {
                    // A walk this long is either a cycle or too deep; both are refused.
                    return Err(if path.contains(&current) {
                        TreeError::Cycle
                    } else {
                        TreeError::TooDeep
                    });
                }
                if path.contains(&current) {
                    return Err(TreeError::Cycle);
                }
                path.push(current);
                current = self
                    .parents
                    .get(&current)
                    .copied()
                    .ok_or(TreeError::UnknownParent)?;
            };
            // Assign depths on the way back down.
            for &page in path.iter().rev() {
                known = known.checked_add(1).ok_or(TreeError::TooDeep)?;
                if known > MAX_TREE_DEPTH {
                    return Err(TreeError::TooDeep);
                }
                depths.insert(page, known);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: SiteId = SiteId::new(1);
    const ROOT: PageId = PageId::new(1);
    const PRESSE: PageId = PageId::new(10);
    const PRESSE_2026: PageId = PageId::new(11);
    const PRESSEARCHIV: PageId = PageId::new(20);
    const KARRIERE: PageId = PageId::new(30);

    fn sample() -> PageTree {
        let mut tree = PageTree::new(SITE, ROOT);
        tree.insert(PRESSE, ROOT).unwrap();
        tree.insert(PRESSE_2026, PRESSE).unwrap();
        tree.insert(PRESSEARCHIV, ROOT).unwrap();
        tree.insert(KARRIERE, ROOT).unwrap();
        tree
    }

    fn plus(n: u64, by: u64) -> u64 {
        n.checked_add(by).unwrap()
    }

    /// A chain root -> 2 -> 3 -> ... with `len` pages below the root.
    fn chain(len: u64) -> PageTree {
        let mut tree = PageTree::new(SITE, PageId::new(1));
        for id in 2..=plus(len, 1) {
            tree.insert(PageId::new(id), PageId::new(id.checked_sub(1).unwrap()))
                .unwrap();
        }
        tree
    }

    #[test]
    fn subtree_membership_follows_parent_links() {
        let tree = sample();
        assert!(tree.is_within(PRESSE, PRESSE).unwrap());
        assert!(tree.is_within(PRESSE_2026, PRESSE).unwrap());
        assert!(!tree.is_within(PRESSEARCHIV, PRESSE).unwrap());
        assert!(!tree.is_within(KARRIERE, PRESSE).unwrap());
        assert!(!tree.is_within(ROOT, PRESSE).unwrap());
        assert!(tree.is_within(PRESSE_2026, ROOT).unwrap());
    }

    #[test]
    fn unknown_pages_are_errors_not_false() {
        let tree = sample();
        assert_eq!(
            tree.is_within(PageId::new(999), PRESSE),
            Err(TreeError::UnknownPage)
        );
        assert_eq!(
            tree.is_within(PRESSE, PageId::new(999)),
            Err(TreeError::UnknownPage)
        );
    }

    #[test]
    fn insert_rejects_duplicates_and_unknown_parents() {
        let mut tree = sample();
        assert_eq!(tree.insert(PRESSE, ROOT), Err(TreeError::DuplicatePage));
        assert_eq!(tree.insert(ROOT, PRESSE), Err(TreeError::DuplicatePage));
        assert_eq!(
            tree.insert(PageId::new(50), PageId::new(999)),
            Err(TreeError::UnknownParent)
        );
    }

    #[test]
    fn moving_changes_subtree_membership() {
        let mut tree = sample();
        tree.move_page(PRESSE_2026, KARRIERE).unwrap();
        assert!(!tree.is_within(PRESSE_2026, PRESSE).unwrap());
        assert!(tree.is_within(PRESSE_2026, KARRIERE).unwrap());
    }

    #[test]
    fn moving_a_page_moves_its_descendants() {
        let mut tree = sample();
        tree.move_page(PRESSE, KARRIERE).unwrap();
        assert!(tree.is_within(PRESSE_2026, KARRIERE).unwrap());
    }

    #[test]
    fn cannot_move_into_own_subtree() {
        let mut tree = sample();
        let before = tree.clone();
        assert_eq!(
            tree.move_page(PRESSE, PRESSE_2026),
            Err(TreeError::MoveIntoOwnSubtree)
        );
        assert_eq!(
            tree.move_page(PRESSE, PRESSE),
            Err(TreeError::MoveIntoOwnSubtree)
        );
        assert_eq!(tree, before, "refused move must not change the tree");
    }

    #[test]
    fn root_is_fixed() {
        let mut tree = sample();
        assert_eq!(tree.move_page(ROOT, PRESSE), Err(TreeError::RootIsFixed));
        assert_eq!(
            PageTree::from_links(SITE, ROOT, TreeVersion::new(1), [(ROOT, PRESSE)]),
            Err(TreeError::RootIsFixed)
        );
    }

    #[test]
    fn every_change_increases_the_version() {
        let mut tree = PageTree::new(SITE, ROOT);
        let v0 = tree.version();
        tree.insert(PRESSE, ROOT).unwrap();
        let v1 = tree.version();
        tree.insert(KARRIERE, ROOT).unwrap();
        tree.move_page(PRESSE, KARRIERE).unwrap();
        let v2 = tree.version();
        assert!(v0 < v1 && v1 < v2);
    }

    #[test]
    fn refused_changes_keep_the_version() {
        let mut tree = sample();
        let before = tree.version();
        let _ = tree.insert(PRESSE, ROOT);
        let _ = tree.move_page(PRESSE, PRESSE_2026);
        assert_eq!(tree.version(), before);
    }

    #[test]
    fn version_overflow_is_an_error() {
        let mut tree = PageTree::from_links(SITE, ROOT, TreeVersion::new(u64::MAX), []).unwrap();
        assert_eq!(tree.insert(PRESSE, ROOT), Err(TreeError::VersionOverflow));
        assert!(!tree.contains(PRESSE));
    }

    #[test]
    fn cyclic_links_are_rejected_instead_of_looping() {
        let a = PageId::new(2);
        let b = PageId::new(3);
        let c = PageId::new(4);
        assert_eq!(
            PageTree::from_links(SITE, ROOT, TreeVersion::new(1), [(a, b), (b, c), (c, a)]),
            Err(TreeError::Cycle)
        );
        assert_eq!(
            PageTree::from_links(SITE, ROOT, TreeVersion::new(1), [(a, a)]),
            Err(TreeError::Cycle)
        );
    }

    #[test]
    fn links_to_missing_parents_are_rejected() {
        assert_eq!(
            PageTree::from_links(
                SITE,
                ROOT,
                TreeVersion::new(1),
                [(PageId::new(2), PageId::new(99))]
            ),
            Err(TreeError::UnknownParent)
        );
    }

    #[test]
    fn deleting_a_page_with_children_needs_an_explicit_decision() {
        let mut tree = sample();
        let before = tree.clone();
        assert_eq!(
            tree.delete(PRESSE, DeleteMode::RefuseIfChildren),
            Err(TreeError::HasChildren)
        );
        assert_eq!(tree, before);
        let removed = tree.delete(PRESSE, DeleteMode::Recursive).unwrap();
        assert_eq!(removed, vec![PRESSE, PRESSE_2026]);
        assert!(!tree.contains(PRESSE) && !tree.contains(PRESSE_2026));
        assert!(tree.contains(KARRIERE));
    }

    #[test]
    fn subtree_lists_the_page_and_its_descendants() {
        let tree = sample();
        assert_eq!(tree.subtree(PRESSE), Ok(vec![PRESSE, PRESSE_2026]));
        assert_eq!(tree.subtree(KARRIERE), Ok(vec![KARRIERE]));
        assert_eq!(tree.subtree(PageId::new(999)), Err(TreeError::UnknownPage));
    }

    #[test]
    fn leaf_can_be_deleted_without_recursion() {
        let mut tree = sample();
        assert_eq!(
            tree.delete(KARRIERE, DeleteMode::RefuseIfChildren),
            Ok(vec![KARRIERE])
        );
    }

    #[test]
    fn root_and_unknown_pages_cannot_be_deleted() {
        let mut tree = sample();
        assert_eq!(
            tree.delete(ROOT, DeleteMode::Recursive),
            Err(TreeError::RootIsFixed)
        );
        assert_eq!(
            tree.delete(PageId::new(999), DeleteMode::Recursive),
            Err(TreeError::UnknownPage)
        );
    }

    #[test]
    fn deleting_and_recreating_a_page_id_changes_the_version() {
        let mut tree = sample();
        let before = tree.version();
        tree.delete(KARRIERE, DeleteMode::RefuseIfChildren).unwrap();
        tree.insert(KARRIERE, PRESSE).unwrap();
        assert!(tree.version() > before);
    }

    #[test]
    fn page_count_is_limited() {
        let max = u64::try_from(MAX_TREE_PAGES).unwrap();
        // root + (MAX - 1) children is exactly the limit
        let links = (2..=max).map(|id| (PageId::new(id), ROOT));
        let mut tree = PageTree::from_links(SITE, ROOT, TreeVersion::new(1), links).unwrap();
        assert_eq!(
            tree.insert(PageId::new(plus(max, 1)), ROOT),
            Err(TreeError::TooManyPages)
        );
        let too_many = (2..=plus(max, 1)).map(|id| (PageId::new(id), ROOT));
        assert_eq!(
            PageTree::from_links(SITE, ROOT, TreeVersion::new(1), too_many),
            Err(TreeError::TooManyPages)
        );
    }

    #[test]
    fn duplicate_links_are_rejected() {
        assert_eq!(
            PageTree::from_links(
                SITE,
                ROOT,
                TreeVersion::new(1),
                [(PRESSE, ROOT), (PRESSE, KARRIERE)]
            ),
            Err(TreeError::DuplicatePage)
        );
    }

    #[test]
    fn depth_limit_is_enforced_on_load_insert_and_move() {
        let max = u64::try_from(MAX_TREE_DEPTH).unwrap();
        // exactly at the limit is fine
        let mut tree = chain(max);
        let deepest = PageId::new(plus(max, 1));
        assert_eq!(tree.depth(deepest).unwrap(), MAX_TREE_DEPTH);
        // one more level is not
        assert_eq!(
            tree.insert(PageId::new(plus(max, 2)), deepest),
            Err(TreeError::TooDeep)
        );
        // loading a deeper chain fails
        let links =
            (2..=plus(max, 2)).map(|id| (PageId::new(id), PageId::new(id.checked_sub(1).unwrap())));
        assert_eq!(
            PageTree::from_links(SITE, PageId::new(1), TreeVersion::new(1), links),
            Err(TreeError::TooDeep)
        );
        // moving a subtree so that it becomes too deep fails and changes nothing
        let leaf = PageId::new(10_000);
        let child = PageId::new(10_001);
        tree.insert(leaf, PageId::new(1)).unwrap();
        tree.insert(child, leaf).unwrap();
        let before = tree.clone();
        assert_eq!(
            tree.move_page(leaf, PageId::new(max)),
            Err(TreeError::TooDeep)
        );
        assert_eq!(tree, before);
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use proptest::prelude::*;

    #[derive(Debug, Clone)]
    enum Op {
        Insert(u64, u64),
        Move(u64, u64),
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            (1_u64..40, 1_u64..40).prop_map(|(page, parent)| Op::Insert(page, parent)),
            (1_u64..40, 1_u64..40).prop_map(|(page, parent)| Op::Move(page, parent)),
        ]
    }

    proptest! {
        /// Loading arbitrary links either fails or yields a tree in which every page
        /// reaches the root via `parent()` within the depth limit.
        #[test]
        fn loaded_trees_are_valid_or_refused(
            links in prop::collection::vec((1_u64..30, 1_u64..30), 0..60)
        ) {
            let links = links.into_iter().map(|(p, q)| (PageId::new(p), PageId::new(q)));
            if let Ok(tree) = PageTree::from_links(SiteId::new(1), PageId::new(1), TreeVersion::new(1), links) {
                for &page in tree.parents.keys() {
                    let mut current = page;
                    let mut steps = 0_usize;
                    while current != tree.root() {
                        current = tree.parent(current).unwrap();
                        steps = steps.checked_add(1).unwrap();
                        prop_assert!(steps <= MAX_TREE_DEPTH);
                    }
                }
            }
        }

        #[test]
        fn arbitrary_operations_keep_the_tree_valid(ops in prop::collection::vec(op(), 0..200)) {
            let mut tree = PageTree::new(SiteId::new(1), PageId::new(1));
            for op in ops {
                let before = tree.clone();
                let result = match op {
                    Op::Insert(page, parent) => tree.insert(PageId::new(page), PageId::new(parent)),
                    Op::Move(page, parent) => tree.move_page(PageId::new(page), PageId::new(parent)),
                };
                if result.is_ok() {
                    prop_assert!(tree.version() > before.version());
                } else {
                    prop_assert_eq!(&tree, &before);
                }
                prop_assert_eq!(tree.check_structure(), Ok(()));
                for &page in tree.parents.keys() {
                    // every page lies within the root and within itself
                    prop_assert_eq!(tree.is_within(page, tree.root()), Ok(true));
                    prop_assert_eq!(tree.is_within(page, page), Ok(true));
                    // being within the parent is the same as being within any ancestor chain
                    let parent = tree.parent(page).unwrap();
                    prop_assert_eq!(tree.is_within(page, parent), Ok(true));
                    prop_assert_eq!(tree.is_within(parent, page), Ok(false));
                    prop_assert!(tree.depth(page).unwrap() <= MAX_TREE_DEPTH);
                }
            }
        }
    }
}
