//! Moving pages with four eyes (ADR 0009) in the in-memory store.

use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId, TreeVersion};
use bastioncms_warden::{Authorized, EditContent, MovePage, Permission, PolicyVersion};

use super::{InMemoryContentStore, Transaction, ensure_revisions, next_revision};
use crate::{AuditAction, AuditEntry, Revision, StoreError};

/// Whether moving a page needs a second principal (ADR 0009).
///
/// # Security
///
/// The default is [`MoveReview::FourEyes`]. The installation may switch to
/// [`MoveReview::Direct`]; a single site can only tighten this again
/// ([`InMemoryContentStore::require_move_review`]), never loosen it (invariant I9).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MoveReview {
    /// A move is a request that another principal with [`MovePage`] must approve.
    #[default]
    FourEyes,
    /// A principal with the required rights moves directly.
    Direct,
}

/// Maximum number of pending move requests per site. Requests of one site never block
/// another site.
pub const MAX_PENDING_MOVES: usize = 256;

/// Identifies a pending move request. Equal to the revision of the request's audit entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MoveRequestId(pub(super) u64);

impl MoveRequestId {
    /// Raw identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A move that waits for approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MoveRequest {
    site: SiteId,
    page: PageId,
    new_parent: PageId,
    requested_by: PrincipalId,
    tree_version: TreeVersion,
    policy_version: PolicyVersion,
}

/// A move whose rules hold, computed on a copy of the tree.
pub(super) struct MovePlan {
    tree: PageTree,
    from: PageId,
    subtree: Vec<PageId>,
}

impl InMemoryContentStore {
    /// Requires four eyes for moves on one site, even if the installation allows direct
    /// moves. Setup only; `by` is the operator recorded in the audit trail. There is no
    /// way back for a single site (invariant I9).
    ///
    /// # Errors
    ///
    /// [`StoreError::UnknownSite`], [`StoreError::RevisionOverflow`]. If the site was already
    /// switched, nothing changes and no audit entry is written.
    pub fn require_move_review(&mut self, by: PrincipalId, site: SiteId) -> Result<(), StoreError> {
        if !self.trees.contains_key(&site) {
            return Err(StoreError::UnknownSite);
        }
        if self.four_eyes_sites.contains(&site) {
            return Ok(());
        }
        let revision = self.next_revision()?;
        // recorded even if the installation uses four eyes anyway, so that the site keeps
        // them if the installation setting is relaxed later
        self.four_eyes_sites.insert(site);
        self.audit.push(AuditEntry {
            sources: Vec::new(),
            principal: by,
            permission: "setup.require_move_review",
            resource: Some(ResourceRef::Site(site)),
            action: AuditAction::RequireMoveReview,
            revision,
            policy_version: self.policy.version(),
        });
        Ok(())
    }

    /// The rule for moves that applies to `site`.
    #[must_use]
    pub fn move_review(&self, site: SiteId) -> MoveReview {
        if self.four_eyes_sites.contains(&site) {
            MoveReview::FourEyes
        } else {
            self.move_review
        }
    }

    /// Number of pending move requests.
    #[must_use]
    pub fn pending_moves(&self) -> usize {
        self.move_requests.len()
    }

    /// Re-checks both tokens of a move. Returns site, page and new parent.
    fn verify_move_tokens(
        &self,
        auth: &Authorized<'_, MovePage>,
        target: &Authorized<'_, MovePage>,
    ) -> Result<(SiteId, PageId, PageId), StoreError> {
        let (site, page) = self.verify(auth)?;
        let (target_site, new_parent) = self.verify(target)?;
        if site != target_site || auth.principal() != target.principal() {
            return Err(StoreError::SiteMismatch);
        }
        Ok((site, page, new_parent))
    }

    /// Checks the rules of ADR 0009 for `principal` moving `page` below `new_parent`, on a
    /// copy of the tree. Rules 1 and 2 are covered by the tokens of the caller (and, for an
    /// approval, checked again here for the requester).
    fn check_move(
        &self,
        site: SiteId,
        page: PageId,
        new_parent: PageId,
        principal: PrincipalId,
    ) -> Result<MovePlan, StoreError> {
        let tree = self.trees.get(&site).ok_or(StoreError::UnknownSite)?;
        let policy = &self.policy;
        // Rules 1 and 2, for approvals where the requester's tokens are long gone.
        for resource in [page, new_parent] {
            if !policy
                .effective_permissions(tree, principal, ResourceRef::Page(site, resource))
                .contains(MovePage::NAME)
            {
                return Err(StoreError::NotPermitted);
            }
        }
        let from = tree.parent(page).ok_or(StoreError::TreeRefused)?;
        let subtree = tree.subtree(page).map_err(|_| StoreError::TreeRefused)?;
        if let Some(record) = self.page(site, page)
            && self.slug_taken(site, page, Some(new_parent), record.slug().as_str())
        {
            return Err(StoreError::SlugTaken);
        }

        let mut moved_tree = tree.clone();
        moved_tree
            .move_page(page, new_parent)
            .map_err(|_| StoreError::TreeRefused)?;
        for &moved in &subtree {
            let resource = ResourceRef::Page(site, moved);
            let before = policy.effective_permissions(tree, principal, resource);
            // Rule 3: only pages the principal may edit are moved.
            if !before.contains(EditContent::NAME) {
                return Err(StoreError::NotPermitted);
            }
            // Rule 5: a move must not grant any permission on a moved page that was not
            // held before.
            let after = policy.effective_permissions(&moved_tree, principal, resource);
            if !after.is_subset(&before) {
                return Err(StoreError::NotPermitted);
            }
        }
        // Rule 4: the page must stay within the principal's move area.
        let still_movable = policy
            .effective_permissions(&moved_tree, principal, ResourceRef::Page(site, page))
            .contains(MovePage::NAME);
        if !still_movable {
            return Err(StoreError::NotPermitted);
        }
        Ok(MovePlan {
            tree: moved_tree,
            from,
            subtree,
        })
    }

    /// The pending request `id`, if the token (re-checked first) is for its page. A missing
    /// request and a request for another page or site give the same error, so a token does
    /// not reveal which requests exist elsewhere.
    fn pending_request(
        &self,
        auth: &Authorized<'_, MovePage>,
        id: MoveRequestId,
    ) -> Result<MoveRequest, StoreError> {
        let (site, page) = self.verify(auth)?;
        match self.move_requests.get(&id) {
            Some(pending) if pending.site == site && pending.page == page => Ok(*pending),
            _ => Err(StoreError::UnknownRequest),
        }
    }

    /// Removes every request whose site tree or policy changed since it was made, with one
    /// audit entry each; `by` is the principal whose action caused it. Fails before changing anything if the revision
    /// counter would overflow.
    pub(super) fn lapse_stale(
        &mut self,
        by: PrincipalId,
        counter: &mut u64,
    ) -> Result<(), StoreError> {
        let policy_version = self.policy.version();
        let stale: Vec<(MoveRequestId, MoveRequest)> = self
            .move_requests
            .iter()
            .filter(|(_, request)| {
                request.policy_version != policy_version
                    || self
                        .trees
                        .get(&request.site)
                        .is_none_or(|tree| tree.version() != request.tree_version)
            })
            .map(|(id, request)| (*id, *request))
            .collect();
        let mut probe = *counter;
        for _ in &stale {
            next_revision(&mut probe)?;
        }
        for (id, request) in stale {
            let revision = next_revision(counter)?;
            self.move_requests.remove(&id);
            self.audit.push(AuditEntry {
                sources: Vec::new(),
                principal: by,
                // not a permission the principal used on that page: the store acted
                permission: "system.lapse_move",
                resource: Some(ResourceRef::Page(request.site, request.page)),
                action: AuditAction::LapseMove {
                    request: id,
                    requested_by: request.requested_by,
                },
                revision,
                policy_version,
            });
        }
        Ok(())
    }
}

impl<'b> Transaction<'b, '_> {
    /// Moves the token's page, with its subtree, below the page of `target` (ADR 0009).
    ///
    /// Only allowed where moves need no second principal ([`MoveReview::Direct`]); otherwise
    /// use [`Transaction::request_move`].
    ///
    /// # Errors
    ///
    /// [`StoreError::ReviewRequired`] if the site requires four eyes for moves; any
    /// [`StoreError`] from the re-check of both tokens; [`StoreError::SiteMismatch`] if
    /// the tokens are for different sites or principals; [`StoreError::NotPermitted`] if the
    /// principal may not edit every page of the subtree, would gain any permission on a
    /// moved page, or may not move the page at its new position; [`StoreError::TreeRefused`];
    /// [`StoreError::SlugTaken`]. On error nothing changes, even if the caller ignores the
    /// error: the move is computed on a copy of the tree and applied only at the end.
    pub fn move_page(
        &mut self,
        auth: &Authorized<'b, MovePage>,
        target: &Authorized<'b, MovePage>,
    ) -> Result<Revision, StoreError> {
        let (site, page, new_parent) = self.store.verify_move_tokens(auth, target)?;
        if self.store.move_review(site) == MoveReview::FourEyes {
            return Err(StoreError::ReviewRequired);
        }
        let plan = self
            .store
            .check_move(site, page, new_parent, auth.principal())?;
        // one number for the move, one for each request that may lapse
        ensure_revisions(
            *self.revisions,
            self.store.move_requests.len().saturating_add(1),
        )?;
        let revision = next_revision(self.revisions)?;
        let action = AuditAction::MovePage {
            from: plan.from,
            to: new_parent,
            pages: plan.subtree.len(),
        };
        self.store.trees.insert(site, plan.tree);
        self.store.audit(auth, action, revision);
        self.store.lapse_stale(auth.principal(), self.revisions)?;
        Ok(revision)
    }

    /// Requests moving the token's page, with its subtree, below the page of `target`. The
    /// move happens only once another principal approves it ([`Transaction::approve_move`]).
    ///
    /// All rules of [`Transaction::move_page`] are checked for the requesting principal now
    /// and again at approval.
    ///
    /// # Errors
    ///
    /// The errors of [`Transaction::move_page`] except [`StoreError::ReviewRequired`];
    /// [`StoreError::MoveAlreadyRequested`] if the page already has a pending request;
    /// [`StoreError::TooManyRequests`] if [`MAX_PENDING_MOVES`] requests of the site are
    /// pending.
    pub fn request_move(
        &mut self,
        auth: &Authorized<'b, MovePage>,
        target: &Authorized<'b, MovePage>,
    ) -> Result<MoveRequestId, StoreError> {
        let (site, page, new_parent) = self.store.verify_move_tokens(auth, target)?;
        if self
            .store
            .move_requests
            .values()
            .any(|request| request.site == site && request.page == page)
        {
            return Err(StoreError::MoveAlreadyRequested);
        }
        let pending_on_site = self
            .store
            .move_requests
            .values()
            .filter(|request| request.site == site)
            .count();
        if pending_on_site >= MAX_PENDING_MOVES {
            return Err(StoreError::TooManyRequests);
        }
        let plan = self
            .store
            .check_move(site, page, new_parent, auth.principal())?;
        let tree_version = self
            .store
            .trees
            .get(&site)
            .ok_or(StoreError::UnknownSite)?
            .version();
        let revision = next_revision(self.revisions)?;
        let id = MoveRequestId(revision.get());
        self.store.move_requests.insert(
            id,
            MoveRequest {
                site,
                page,
                new_parent,
                requested_by: auth.principal(),
                tree_version,
                policy_version: self.store.policy.version(),
            },
        );
        self.store.audit(
            auth,
            AuditAction::RequestMove {
                request: id,
                from: plan.from,
                to: new_parent,
                pages: plan.subtree.len(),
            },
            revision,
        );
        self.requested_here.insert(id);
        Ok(id)
    }

    /// Approves a pending move request and performs the move.
    ///
    /// `approval` must be a [`MovePage`] token of a principal other than the requester for
    /// the requested page, and that principal must also hold [`MovePage`] on the new parent.
    /// Neither the requester nor the approver may gain any permission on a moved page. A
    /// request lapses (and is removed) as soon as the site's tree or the policy changes; all
    /// rules are checked again for the requester.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnknownRequest`] if there is no such request for the token's page;
    /// [`StoreError::SameTransaction`] if the request was made in this transaction;
    /// [`StoreError::SelfApproval`] if the approver is the requester;
    /// [`StoreError::NotPermitted`] if the approver lacks [`MovePage`] on the new parent or
    /// would gain a permission; [`StoreError::StaleTree`] or [`StoreError::StalePolicy`]
    /// (second line of defence); the errors of [`Transaction::move_page`] from the re-check.
    pub fn approve_move(
        &mut self,
        approval: &Authorized<'b, MovePage>,
        request: MoveRequestId,
    ) -> Result<Revision, StoreError> {
        let pending = self.store.pending_request(approval, request)?;
        if self.requested_here.contains(&request) {
            return Err(StoreError::SameTransaction);
        }
        let approver = approval.principal();
        if approver == pending.requested_by {
            return Err(StoreError::SelfApproval);
        }
        let tree = self
            .store
            .trees
            .get(&pending.site)
            .ok_or(StoreError::UnknownSite)?;
        if tree.version() != pending.tree_version {
            return Err(StoreError::StaleTree);
        }
        if self.store.policy.version() != pending.policy_version {
            return Err(StoreError::StalePolicy);
        }
        let approver_may_target = self
            .store
            .policy
            .effective_permissions(
                tree,
                approver,
                ResourceRef::Page(pending.site, pending.new_parent),
            )
            .contains(MovePage::NAME);
        if !approver_may_target {
            return Err(StoreError::NotPermitted);
        }
        let plan = self.store.check_move(
            pending.site,
            pending.page,
            pending.new_parent,
            pending.requested_by,
        )?;
        // Rule 5 for the approver as well: approving must not pay off for the approver.
        let policy = &self.store.policy;
        for &moved in &plan.subtree {
            let resource = ResourceRef::Page(pending.site, moved);
            let before = policy.effective_permissions(tree, approver, resource);
            let after = policy.effective_permissions(&plan.tree, approver, resource);
            if !after.is_subset(&before) {
                return Err(StoreError::NotPermitted);
            }
        }
        ensure_revisions(*self.revisions, self.store.move_requests.len())?;
        let revision = next_revision(self.revisions)?;
        let action = AuditAction::ApproveMove {
            request,
            requested_by: pending.requested_by,
            from: plan.from,
            to: pending.new_parent,
            pages: plan.subtree.len(),
        };
        self.store.move_requests.remove(&request);
        self.store.trees.insert(pending.site, plan.tree);
        self.store.audit(approval, action, revision);
        self.store.lapse_stale(approver, self.revisions)?;
        Ok(revision)
    }

    /// Withdraws or rejects a pending move request. Any principal with [`MovePage`] on the
    /// requested page may do so, the requester included. Nothing moves.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnknownRequest`] if there is no such request for the token's page, any
    /// [`StoreError`] from the re-check of the token, [`StoreError::RevisionOverflow`].
    pub fn reject_move(
        &mut self,
        auth: &Authorized<'b, MovePage>,
        request: MoveRequestId,
    ) -> Result<Revision, StoreError> {
        let pending = self.store.pending_request(auth, request)?;
        let revision = next_revision(self.revisions)?;
        self.store.move_requests.remove(&request);
        self.store.audit(
            auth,
            AuditAction::RejectMove {
                request,
                requested_by: pending.requested_by,
            },
            revision,
        );
        Ok(revision)
    }
}
