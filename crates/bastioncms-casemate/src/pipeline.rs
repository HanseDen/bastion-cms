//! Saving a page through its `before-save` hooks (P0-10).
//!
//! # Security
//!
//! The order is fixed:
//!
//! 1. The user's right to edit the page ([`EditContent`]) is checked in the store's
//!    transaction. Without it no hook runs (confused deputy: an extension never acts for a
//!    user on a page the user may not edit).
//! 2. The input passes the content firewall before any hook runs; invalid input runs no hook.
//! 3. The hooks run in order, each on a fresh instance, for that user. Every hook sees the
//!    same state: the fields as the firewall checked and normalised them, never the raw input
//!    and never the patches of other hooks (review P0-21, M1; ADR 0014). Reads are limited to
//!    what the user may read and the extension's capabilities allow; patches to fields
//!    outside the capabilities fail the save, and two patches of the same field fail it too.
//!    Any hook error or rejection stops the save (fail closed, invariant I12). A hook's
//!    approval refers to that checked state, not to the patched page.
//! 4. The patches are applied after the last hook, and the patched input passes the content
//!    firewall again as a whole (invariant I3).
//! 5. The store saves it with the user's token; it re-checks token, site, schema, links and
//!    the revision the editor started from (no silent overwrite, ADR 0010). The audit entry
//!    names every extension and field that changed the page (review P0-10, L3).
//!
//! The pipeline is the same for every store ([`PageTransaction`], ADR 0010). Hooks are
//! synchronous (wasmtime without `async`); they run on Tokio's blocking pool
//! ([`tokio::task::spawn_blocking`]) so they do not stall the executor, on any Tokio runtime.
//! Outside a Tokio runtime the pipeline refuses before any hook runs (fail closed, I12).
//! (ADR 0010 named `block_in_place`; it panics in runtime contexts that cannot be detected
//! beforehand, which `panic = "abort"` turns into a crash of the process, security review
//! P0-18, M2.)
//!
//! The transaction stays open while the hooks run; with PostgreSQL the site's row lock and a
//! connection of the pool are held that long. The bound is the sum of the hooks' deadlines
//! ([`crate::HostLimits`]) over at most [`MAX_HOOKS`] hooks. The caller limits how many
//! pipelines run at once, before it opens the transaction (otherwise waiting pipelines hold
//! connections too).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bastioncms_domain::{PageId, PrincipalId, ResourceRef, SiteId};
use bastioncms_keep::{AuditSource, PageTransaction, Revision, StoreError};
use bastioncms_portcullis::{PageInput, PageRejection, PageSchema, Untrusted, validate_page};
use bastioncms_warden::EditContent;
use tokio::runtime::Handle;

use crate::host::{
    CallError, ContentReader, ExtensionHost, ExtensionText, HookContext, HookOutcome, PageDraft,
};
use crate::manifest::ExtensionId;

/// Most hooks in one chain. A chain never fails on the number of audit sources: every patch
/// field is changed at most once per save (otherwise [`SaveError::ConflictingPatches`]), so a
/// save has at most one source per field, far below [`bastioncms_keep::MAX_AUDIT_SOURCES`].
pub const MAX_HOOKS: usize = 16;

/// A chain with more than [`MAX_HOOKS`] hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooManyHooks;

impl core::fmt::Display for TooManyHooks {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("too many hooks")
    }
}

impl core::error::Error for TooManyHooks {}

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
    /// page tree, taken from the transaction (review P0-10, M1); the chain carries no policy.
    ///
    /// # Errors
    ///
    /// [`TooManyHooks`] for more than [`MAX_HOOKS`] hooks: the chain bounds how long a save
    /// holds the site's lock.
    pub fn new(
        host: Arc<ExtensionHost>,
        hooks: Vec<ExtensionId>,
        reader: Arc<dyn ContentReader>,
    ) -> Result<Self, TooManyHooks> {
        if hooks.len() > MAX_HOOKS {
            return Err(TooManyHooks);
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
    /// The store refused the write.
    Store(StoreError),
    /// Not running on a Tokio runtime, or the hooks' worker thread failed or was abandoned;
    /// nothing was saved.
    Runtime,
    /// Too many hook chains are running on this host; nothing ran, try again later.
    Busy,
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
    /// A refusal of the store, so a pipeline can run inside a store transaction that rolls
    /// back on any error.
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Saves a page after its `before-save` hooks, in the order described in the module
/// documentation, within the caller's transaction of either store.
///
/// # Errors
///
/// See [`SaveError`]. On error nothing is saved; the caller's transaction is rolled back
/// when it returns the error.
pub async fn save_page_with_hooks<'b, T: PageTransaction<'b>>(
    tx: &mut T,
    chain: &HookChain,
    schema: &PageSchema,
    request: SaveRequest,
) -> Result<Revision, SaveError> {
    let SaveRequest {
        principal,
        site,
        page,
        mut input,
        expected,
    } = request;
    let Ok(runtime) = Handle::try_current() else {
        return Err(SaveError::Runtime);
    };
    let auth = tx
        .authorize::<EditContent>(principal, ResourceRef::Page(site, page))
        .map_err(|_| SaveError::NotPermitted)?;
    let tree = tx.site_tree(site).ok_or(SaveError::NotPermitted)?;
    // The hooks judge what would be stored: the checked, normalised fields (review P0-21,
    // M1). Invalid input stops here, before any extension runs.
    let checked = validate_page(Untrusted::new(input.clone()), schema, tree)
        .map_err(SaveError::Firewall)?
        .into_inner();
    let draft = PageDraft {
        title: checked.title().as_str().to_owned(),
        slug: checked.slug().as_str().to_owned(),
        teaser: checked.teaser().map(|teaser| teaser.as_str().to_owned()),
    };
    // Copies, because a call's state must be 'static; both are the store's own state.
    let context = HookContext::new(
        principal,
        Arc::new(tree.clone()),
        Arc::new(tx.policy().clone()),
        Arc::clone(&chain.reader),
    );

    let permit = chain.host.try_run_chain().ok_or(SaveError::Busy)?;
    let (host, hooks) = (Arc::clone(&chain.host), Arc::clone(&chain.hooks));
    // If this future is dropped (timeout, closed connection), the running hook finishes on
    // the worker, but no further hook starts; the permit counts the worker until it is done
    // (security review P0-18, N1). A panic in the worker (only with `panic = "unwind"`) fails
    // the save.
    let abandoned = Abandoned::default();
    let flag = abandoned.flag();
    let (input, sources) = runtime
        .spawn_blocking(move || {
            let _permit = permit;
            run_hooks(&host, &hooks, &context, &draft, &mut input, &flag)
                .map(|sources| (input, sources))
        })
        .await
        .map_err(|_| SaveError::Runtime)??;
    drop(abandoned);

    let tree = tx.site_tree(site).ok_or(SaveError::NotPermitted)?;
    let record = validate_page(Untrusted::new(input), schema, tree).map_err(SaveError::Firewall)?;
    tx.save(&auth, record, expected, &sources)
        .await
        .map_err(SaveError::Store)
}

/// Set when the save that started a hook chain is dropped before the chain finished.
#[derive(Default)]
struct Abandoned(Arc<AtomicBool>);

impl Abandoned {
    fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.0)
    }
}

impl Drop for Abandoned {
    fn drop(&mut self) {
        // Also set after a finished chain; nothing reads it then.
        self.0.store(true, Ordering::Release);
    }
}

/// Runs the hooks in order, each on the same checked `draft`, and applies their patches to
/// `input` only after the last hook accepted. Returns the audit sources: one per extension
/// and field it changed.
///
/// # Errors
///
/// [`SaveError::ConflictingPatches`] if two patches name the same field; otherwise as the
/// hooks fail. On error `input` is unchanged.
pub(crate) fn run_hooks(
    host: &ExtensionHost,
    hooks: &[ExtensionId],
    context: &HookContext,
    draft: &PageDraft,
    input: &mut PageInput,
    abandoned: &AtomicBool,
) -> Result<Vec<AuditSource>, SaveError> {
    let mut sources = Vec::new();
    let mut patches = Vec::new();
    for hook in hooks {
        if abandoned.load(Ordering::Acquire) {
            return Err(SaveError::Runtime);
        }
        match host
            .before_save(hook, draft, context)
            .map_err(SaveError::Hook)?
        {
            HookOutcome::Accept => {}
            HookOutcome::Reject(reason) => return Err(SaveError::Rejected(reason)),
            HookOutcome::Enrich(proposed) => {
                for patch in proposed {
                    if patches
                        .iter()
                        .any(|earlier: &crate::host::FieldPatch| earlier.field == patch.field)
                    {
                        return Err(SaveError::ConflictingPatches);
                    }
                    // Extension names and field names follow the rules of `AuditSource`; a
                    // mismatch would be a bug, and the save fails rather than go unrecorded.
                    let source = AuditSource::new(hook.as_str(), patch.field.as_str())
                        .ok_or(SaveError::Hook(CallError::BadResult))?;
                    sources.push(source);
                    patches.push(patch);
                }
            }
        }
    }
    for patch in patches {
        patch.apply_to(input);
    }
    Ok(sources)
}
