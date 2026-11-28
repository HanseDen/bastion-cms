//! Editorial workflow as typestate: `Draft → InReview → Approved → Published`.
//!
//! # Security
//!
//! Every state is its own type, and each transition is a method that exists only on the
//! state it starts from. Publishing is defined on [`Content<Approved>`] only, so skipping
//! the review does not compile, not even through a mistake in the user interface.
//! With [`ReviewRule::FourEyes`], the approver must differ from the author.
//!
//! The typestate protects code paths in the core. Stored content is loaded as a runtime
//! value; the store must therefore enforce the allowed transitions as well (database
//! constraint, task P0-11).
//!
//! Publishing a draft directly does not compile:
//!
//! ```compile_fail,E0599
//! use bastioncms_domain::{Content, PrincipalId};
//! let draft = Content::new_draft(PrincipalId::new(1));
//! let _ = draft.publish();
//! ```
//!
//! Neither does publishing content that is only in review:
//!
//! ```compile_fail,E0599
//! use bastioncms_domain::{Content, PrincipalId};
//! let in_review = Content::new_draft(PrincipalId::new(1)).submit();
//! let _ = in_review.publish();
//! ```
//!
//! Content in a later state cannot be made up:
//!
//! ```compile_fail,E0451
//! use bastioncms_domain::{Approved, Content, PrincipalId};
//! let forged: Content<Approved> = Content {
//!     author: PrincipalId::new(1),
//!     approver: Some(PrincipalId::new(1)),
//!     _state: core::marker::PhantomData,
//! };
//! ```

use core::marker::PhantomData;

use crate::PrincipalId;

/// State: being edited.
#[derive(Debug)]
pub enum Draft {}
/// State: submitted for review.
#[derive(Debug)]
pub enum InReview {}
/// State: approved, ready to be published.
#[derive(Debug)]
pub enum Approved {}
/// State: live.
#[derive(Debug)]
pub enum Published {}

/// Runtime view of the state, for storage and display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkflowState {
    /// See [`Draft`].
    Draft,
    /// See [`InReview`].
    InReview,
    /// See [`Approved`].
    Approved,
    /// See [`Published`].
    Published,
}

/// Whether an author may approve their own content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewRule {
    /// Approver and author must be different principals (four-eyes principle).
    FourEyes,
    /// The author may approve their own content.
    SelfApprovalAllowed,
}

/// Why a transition was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WorkflowError {
    /// The four-eyes rule requires an approver other than the author.
    SelfApproval,
}

impl core::fmt::Display for WorkflowError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("workflow transition refused")
    }
}

impl core::error::Error for WorkflowError {}

/// Content in workflow state `S`.
#[derive(Debug, PartialEq, Eq)]
pub struct Content<S> {
    author: PrincipalId,
    approver: Option<PrincipalId>,
    _state: PhantomData<fn() -> S>,
}

impl<S> Content<S> {
    /// The principal who created the content.
    #[must_use]
    pub const fn author(&self) -> PrincipalId {
        self.author
    }

    /// The principal who approved the content, once approved.
    #[must_use]
    pub const fn approver(&self) -> Option<PrincipalId> {
        self.approver
    }

    const fn into_state<T>(self, approver: Option<PrincipalId>) -> Content<T> {
        Content {
            author: self.author,
            approver,
            _state: PhantomData,
        }
    }
}

impl Content<Draft> {
    /// Starts a new draft.
    #[must_use]
    pub const fn new_draft(author: PrincipalId) -> Self {
        Self {
            author,
            approver: None,
            _state: PhantomData,
        }
    }

    /// The runtime state.
    #[must_use]
    pub const fn state(&self) -> WorkflowState {
        WorkflowState::Draft
    }

    /// Submits the draft for review.
    #[must_use]
    pub const fn submit(self) -> Content<InReview> {
        self.into_state(None)
    }
}

impl Content<InReview> {
    /// The runtime state.
    #[must_use]
    pub const fn state(&self) -> WorkflowState {
        WorkflowState::InReview
    }

    /// Approves the content.
    ///
    /// # Errors
    ///
    /// Returns the unchanged content together with [`WorkflowError::SelfApproval`] if the
    /// rule is [`ReviewRule::FourEyes`] and `approver` is the author.
    pub fn approve(
        self,
        approver: PrincipalId,
        rule: ReviewRule,
    ) -> Result<Content<Approved>, (Self, WorkflowError)> {
        if rule == ReviewRule::FourEyes && approver == self.author {
            return Err((self, WorkflowError::SelfApproval));
        }
        Ok(self.into_state(Some(approver)))
    }

    /// Sends the content back to the author.
    #[must_use]
    pub const fn reject(self) -> Content<Draft> {
        self.into_state(None)
    }
}

impl Content<Approved> {
    /// The runtime state.
    #[must_use]
    pub const fn state(&self) -> WorkflowState {
        WorkflowState::Approved
    }

    /// Publishes the approved content.
    #[must_use]
    pub const fn publish(self) -> Content<Published> {
        let approver = self.approver;
        self.into_state(approver)
    }
}

impl Content<Published> {
    /// The runtime state.
    #[must_use]
    pub const fn state(&self) -> WorkflowState {
        WorkflowState::Published
    }

    /// Starts a new draft based on the published content. The approval does not carry over.
    #[must_use]
    pub const fn revise(self) -> Content<Draft> {
        self.into_state(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUTHOR: PrincipalId = PrincipalId::new(1);
    const REVIEWER: PrincipalId = PrincipalId::new(2);

    #[test]
    fn full_cycle_with_four_eyes() {
        let draft = Content::new_draft(AUTHOR);
        assert_eq!(draft.state(), WorkflowState::Draft);
        let review = draft.submit();
        assert_eq!(review.state(), WorkflowState::InReview);
        let approved = review.approve(REVIEWER, ReviewRule::FourEyes).unwrap();
        assert_eq!(approved.approver(), Some(REVIEWER));
        let published = approved.publish();
        assert_eq!(published.state(), WorkflowState::Published);
        assert_eq!(published.author(), AUTHOR);
        assert_eq!(published.approver(), Some(REVIEWER));
    }

    #[test]
    fn four_eyes_refuses_self_approval_and_keeps_the_content() {
        let review = Content::new_draft(AUTHOR).submit();
        let (back, err) = review.approve(AUTHOR, ReviewRule::FourEyes).unwrap_err();
        assert_eq!(err, WorkflowError::SelfApproval);
        assert_eq!(back.state(), WorkflowState::InReview);
    }

    #[test]
    fn self_approval_only_when_the_site_allows_it() {
        let review = Content::new_draft(AUTHOR).submit();
        assert!(
            review
                .approve(AUTHOR, ReviewRule::SelfApprovalAllowed)
                .is_ok()
        );
    }

    #[test]
    fn rejection_and_revision_drop_the_approval() {
        let rejected = Content::new_draft(AUTHOR).submit().reject();
        assert_eq!(rejected.state(), WorkflowState::Draft);
        let revised = Content::new_draft(AUTHOR)
            .submit()
            .approve(REVIEWER, ReviewRule::FourEyes)
            .unwrap()
            .publish()
            .revise();
        assert_eq!(revised.state(), WorkflowState::Draft);
        assert_eq!(revised.approver(), None);
    }
}
