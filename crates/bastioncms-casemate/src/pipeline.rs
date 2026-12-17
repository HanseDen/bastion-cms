//! Saving a page through its `before-save` hooks (P0-10, ADR 0014).
//!
//! # Security
//!
//! A save runs in three steps; no hook runs inside a transaction, holds a connection or a
//! lock (ADR 0014):
//!
//! 1. *Check transaction* (read-only, without the site's lock): the user's right to edit the
//!    page ([`EditContent`]; without it no hook runs, confused deputy); then a place among the
//!    running chains: at most one per page, a share per site and a total per host process
//!    ([`crate::HostLimits`]; never waits, and a user without the right never takes one);
//!    then the input through the content firewall (invalid input runs no hook), then the
//!    stored revision must be the one the editor started from (otherwise `Conflict`, no hook
//!    runs). Nothing is written.
//! 2. *Hooks*, without a transaction, in order, each on a fresh instance, for that user. Every
//!    hook sees the same state: the fields as the firewall checked and normalised them, never
//!    the raw input and never the patches of other hooks (review P0-21, M1). Patches to
//!    fields outside the capabilities fail the save, and two patches of the same field fail
//!    it too. Any hook error or rejection stops the save (fail closed, invariant I12). The
//!    patches are applied after the last hook; a hook's approval refers to the checked
//!    state, not to the patched page.
//! 3. *Write transaction*: a fresh token against the current tree and policy (I4, I11), the
//!    patched input through the firewall again (I3), saved with exactly the revision the
//!    editor started from (no silent overwrite: a save in between is `Conflict`, and nothing
//!    is retried automatically). The audit entry names every extension and field that
//!    changed the page and the revision the hooks decided on (I13).
//!
//! The steps are a typestate inside this crate; only [`save_page_with_hooks`] and
//! [`save_page_with_hooks_in_memory`] run them, always all of them in this order. The steps
//! cannot be reached from outside:
//!
//! ```compile_fail,E0432
//! use bastioncms_casemate::Decided;
//! ```
//!
//! ```compile_fail,E0425
//! bastioncms_casemate::commit();
//! ```
//!
//! Hooks are synchronous (wasmtime without `async`); they run on Tokio's blocking pool
//! ([`tokio::task::spawn_blocking`]) so they do not stall the executor. Outside a Tokio
//! runtime the pipeline refuses before anything runs (fail closed, I12).

use std::sync::Arc;

use bastioncms_domain::{PageId, PrincipalId, SiteId};
use bastioncms_keep::{InMemoryContentStore, PgContentStore, Revision, StoreError};
use bastioncms_portcullis::{PageInput, PageRejection, PageSchema};

use crate::host::{CallError, ContentReader, ExtensionHost, ExtensionText};
use crate::manifest::ExtensionId;

pub(crate) mod steps;

/// Most hooks in one chain. A chain never fails on the number of audit sources: every patch
/// field is changed at most once per save (otherwise [`SaveError::ConflictingPatches`]), so a
/// save has at most one source per field, far below [`bastioncms_keep::MAX_AUDIT_SOURCES`].
pub const MAX_HOOKS: usize = 16;

/// Why a hook chain was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChainError {
    /// More than [`MAX_HOOKS`] hooks: the chain bounds how long a save runs foreign code.
    TooManyHooks,
    /// An extension is listed twice. Every run would propose its patches twice and fail
    /// ([`SaveError::ConflictingPatches`]); refused when the chain is built instead.
    DuplicateHook,
}

impl core::fmt::Display for ChainError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::TooManyHooks => "too many hooks",
            Self::DuplicateHook => "hook listed twice",
        })
    }
}

impl core::error::Error for ChainError {}

/// The hooks that run before a page is saved, and what they may read.
pub struct HookChain {
    host: Arc<ExtensionHost>,
    hooks: Arc<[ExtensionId]>,
    reader: Arc<dyn ContentReader>,
}

impl core::fmt::Debug for HookChain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HookChain")
            .field("hooks", &self.hooks)
            .finish_non_exhaustive()
    }
}

impl HookChain {
    /// Runs `hooks` in this order on `host`; `reader` serves `content.get`.
    ///
    /// # Security
    ///
    /// What the extensions may read for the user is decided with the store's own policy and
    /// page tree, taken from the check transaction (review P0-10, M1); the chain carries no
    /// policy.
    ///
    /// # Errors
    ///
    /// [`ChainError::TooManyHooks`] for more than [`MAX_HOOKS`] hooks,
    /// [`ChainError::DuplicateHook`] if an extension is listed twice.
    pub fn new(
        host: Arc<ExtensionHost>,
        hooks: Vec<ExtensionId>,
        reader: Arc<dyn ContentReader>,
    ) -> Result<Self, ChainError> {
        if hooks.len() > MAX_HOOKS {
            return Err(ChainError::TooManyHooks);
        }
        let distinct: std::collections::BTreeSet<&ExtensionId> = hooks.iter().collect();
        if distinct.len() != hooks.len() {
            return Err(ChainError::DuplicateHook);
        }
        Ok(Self {
            host,
            hooks: hooks.into(),
            reader,
        })
    }
}

/// A page an editor wants to save.
#[derive(Debug)]
pub struct SaveRequest {
    /// Who saves.
    pub principal: PrincipalId,
    /// The site of the page.
    pub site: SiteId,
    /// The page.
    pub page: PageId,
    /// The raw input from the editor (untrusted).
    pub input: PageInput,
    /// The revision the editor started from; `None` for a page that was never saved.
    pub expected: Option<Revision>,
}

/// Why a save through the hooks failed. Nothing was saved.
#[derive(Debug)]
#[non_exhaustive]
pub enum SaveError {
    /// The user may not edit the page; no hook ran.
    NotPermitted,
    /// A hook refused the save, with a reason for the editor (untrusted).
    Rejected(ExtensionText),
    /// A hook failed (timeout, limit, trap, malformed result, patch outside its
    /// capabilities).
    Hook(CallError),
    /// The input did not pass the firewall: before any hook ran, or after the hooks' patches.
    Firewall(PageRejection),
    /// The store refused: among others [`StoreError::Conflict`] if the page was saved since
    /// the revision the editor started from (before the hooks or while they ran).
    Store(StoreError),
    /// Not running on a Tokio runtime, or the hooks' worker thread failed or was abandoned;
    /// nothing was saved.
    Runtime,
    /// Too many hook chains are running on this host or for this site; nothing ran, try
    /// again later.
    Busy,
    /// The hooks of another save of this page are running; nothing ran (ADR 0014).
    PageBusy,
    /// Two hooks proposed a change of the same field; neither applies (review P0-21, M1).
    ConflictingPatches,
}

impl core::fmt::Display for SaveError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("page was not saved")
    }
}

impl core::error::Error for SaveError {}

/// # Security
///
/// The variants are for logs. A handler must not map them to different answers: whether a
/// site exists ([`StoreError::UnknownSite`]) or the user lacks the right
/// ([`SaveError::NotPermitted`]) must look the same from outside.
impl From<StoreError> for SaveError {
    /// A refusal of the store, so the steps can run inside store transactions that roll
    /// back on any error.
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Saves a page in PostgreSQL after its `before-save` hooks, in the steps described in the
/// module documentation.
///
/// # Errors
///
/// See [`SaveError`]. On error nothing is saved.
pub async fn save_page_with_hooks(
    store: &PgContentStore,
    chain: &HookChain,
    schema: &PageSchema,
    request: SaveRequest,
) -> Result<Revision, SaveError> {
    let site = request.site;
    let runtime = steps::runtime()?;
    let prepared = store
        .check(site, async |rx| {
            steps::prepare(rx, schema, chain, runtime, request).await
        })
        .await?;
    let decided = prepared.run_hooks().await?;
    store
        .transaction(site, async |tx| steps::commit(tx, schema, decided).await)
        .await
}

/// [`save_page_with_hooks`] for the in-memory store, with the same steps.
///
/// # Errors
///
/// See [`SaveError`]. On error nothing is saved.
pub async fn save_page_with_hooks_in_memory(
    store: &mut InMemoryContentStore,
    chain: &HookChain,
    schema: &PageSchema,
    request: SaveRequest,
) -> Result<Revision, SaveError> {
    let site = request.site;
    let runtime = steps::runtime()?;
    let prepared = store
        .check(site, async |rx| {
            steps::prepare(rx, schema, chain, runtime, request).await
        })
        .await?;
    let decided = prepared.run_hooks().await?;
    store
        .transaction_async(async |tx| steps::commit(tx, schema, decided).await)
        .await
}
