//! The steps of a save through the hooks, as a typestate (ADR 0014): [`prepare`] →
//! [`Prepared`], [`Prepared::run_hooks`] → [`Decided`], [`commit`]. Each state is consumed by the next step and cannot be copied; site, page,
//! input, expected revision and audit sources of the write come only from [`Decided`].

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bastioncms_domain::{PageId, PrincipalId, ResourceRef, SiteId};
use bastioncms_keep::{AuditSource, PageCheck, PageTransaction, Revision, StoreError};
use bastioncms_portcullis::{PageInput, PageSchema, Untrusted, validate_page};
use bastioncms_warden::{EditContent, ReadDraft};
use tokio::runtime::Handle;

use super::{HookChain, SaveError, SaveRequest};
use crate::admission::{ChainPermit, Refused};
use crate::host::{
    CallError, ExtensionHost, FieldPatch, HookOutcome, PageDraft, PageFields, StoredFields,
};
use crate::manifest::ExtensionId;

/// The Tokio runtime the hooks will run on; outside one nothing runs at all (I12).
pub(crate) fn runtime() -> Result<Handle, SaveError> {
    Handle::try_current().map_err(|_| SaveError::Runtime)
}

/// A save checked in step 1, ready for its hooks. It holds a place among the running chains
/// until its hooks are done.
pub(crate) struct Prepared {
    host: Arc<ExtensionHost>,
    hooks: Arc<[ExtensionId]>,
    runtime: Handle,
    permit: ChainPermit,
    request: SaveRequest,
    draft: PageDraft,
}

/// Step 1, in a check transaction: the right to edit, a place among the running chains, the
/// firewall, then the revision the editor started from. No hook has run; nothing is written.
///
/// # Security
///
/// The place is taken only after the right is proven: a user without it never occupies the
/// place of a page, the share of a site or the host's total (security review of the
/// rebuild, M1). Taking it never waits, so the check is not held longer.
pub(crate) async fn prepare<'b, C: PageCheck<'b>>(
    rx: &mut C,
    schema: &PageSchema,
    chain: &HookChain,
    runtime: Handle,
    request: SaveRequest,
) -> Result<Prepared, SaveError> {
    let SaveRequest {
        principal,
        site,
        page,
        ref input,
        expected,
    } = request;
    let auth = rx
        .authorize::<EditContent>(principal, ResourceRef::Page(site, page))
        .map_err(|_| SaveError::NotPermitted)?;
    let permit = chain
        .host
        .try_run_chain(site, page)
        .map_err(|refused| match refused {
            Refused::PageBusy => SaveError::PageBusy,
            Refused::Busy => SaveError::Busy,
        })?;
    let tree = rx.site_tree(site).ok_or(SaveError::NotPermitted)?;
    // The hooks judge what would be stored: the checked, normalised fields (review P0-21,
    // M1). Invalid input stops here, before any extension runs.
    let checked = validate_page(Untrusted::new(input.clone()), schema, tree)
        .map_err(SaveError::Firewall)?
        .into_inner();
    // The hooks decide on exactly the revision the editor started from.
    if rx.revision(&auth).await? != expected {
        return Err(SaveError::Store(StoreError::Conflict));
    }
    let new = PageFields {
        title: checked.title().as_str().to_owned(),
        slug: checked.slug().as_str().to_owned(),
        teaser: checked.teaser().map(|teaser| teaser.as_str().to_owned()),
        link: checked.link().map(bastioncms_keep::link_text),
    };
    // The stored state only if a hook declares it, and only if the user may read it: no hook
    // runs with less than it declared (ADR 0014, I12). Same snapshot as the revision above.
    let stored = if chain.host.needs_stored(&chain.hooks) {
        let read = rx
            .authorize::<ReadDraft>(principal, ResourceRef::Page(site, page))
            .map_err(|_| SaveError::InputUnavailable)?;
        match rx.stored_page(&read).await? {
            None if expected.is_none() => StoredFields::NeverSaved,
            // Same snapshot as the revision check: anything else is a broken guarantee, and
            // the hooks must not decide on it (defence in depth).
            None => return Err(SaveError::Store(StoreError::Conflict)),
            Some(stored) if Some(stored.revision) != expected.map(Revision::get) => {
                return Err(SaveError::Store(StoreError::Conflict));
            }
            Some(stored) => StoredFields::Saved(PageFields {
                title: stored.title,
                slug: stored.slug,
                teaser: stored.teaser,
                link: stored.link,
            }),
        }
    } else {
        StoredFields::NotRead
    };
    Ok(Prepared {
        host: Arc::clone(&chain.host),
        hooks: Arc::clone(&chain.hooks),
        runtime,
        permit,
        request,
        draft: PageDraft { new, stored },
    })
}

/// A save whose hooks all accepted: what step 3 writes. Not `Clone` (checked below),
/// consumed by [`commit`].
pub(crate) struct Decided {
    principal: PrincipalId,
    site: SiteId,
    page: PageId,
    input: PageInput,
    expected: Option<Revision>,
    sources: Vec<AuditSource>,
}

impl Prepared {
    /// Step 2, without a transaction: the hooks on Tokio's blocking pool. If this future is
    /// dropped (timeout, closed connection), the running hook finishes on the worker, but no
    /// further hook starts; the permit counts the worker until it is done (security review
    /// P0-18, N1). A panic in the worker (only with `panic = "unwind"`) fails the save.
    pub(crate) async fn run_hooks(self) -> Result<Decided, SaveError> {
        let Self {
            host,
            hooks,
            runtime,
            permit,
            request,
            draft,
        } = self;
        let SaveRequest {
            principal,
            site,
            page,
            mut input,
            expected,
        } = request;
        let abandoned = Abandoned::default();
        let flag = abandoned.flag();
        let (input, sources) = runtime
            .spawn_blocking(move || {
                let _permit = permit;
                run_hooks(&host, &hooks, &draft, &mut input, &flag).map(|sources| (input, sources))
            })
            .await
            .map_err(|_| SaveError::Runtime)??;
        drop(abandoned);
        Ok(Decided {
            principal,
            site,
            page,
            input,
            expected,
            sources,
        })
    }
}

/// Step 3, in a write transaction: a fresh token, the firewall again, saved with the
/// revision the editor started from.
pub(crate) async fn commit<'b, T: PageTransaction<'b>>(
    tx: &mut T,
    schema: &PageSchema,
    decided: Decided,
) -> Result<Revision, SaveError> {
    let Decided {
        principal,
        site,
        page,
        input,
        expected,
        sources,
    } = decided;
    let auth = tx
        .authorize::<EditContent>(principal, ResourceRef::Page(site, page))
        .map_err(|_| SaveError::NotPermitted)?;
    let tree = tx.site_tree(site).ok_or(SaveError::NotPermitted)?;
    let record = validate_page(Untrusted::new(input), schema, tree).map_err(SaveError::Firewall)?;
    tx.save(&auth, record, expected, &sources)
        .await
        .map_err(SaveError::Store)
}

// `Decided` must not be `Clone`: one decision, one write. If it were, both impls below would
// apply and the item lookup would be ambiguous, which does not compile.
trait AmbiguousIfClone<A> {
    fn check() {}
}
impl<T: ?Sized> AmbiguousIfClone<()> for T {}
struct IsClone;
impl<T: Clone> AmbiguousIfClone<IsClone> for T {}
const _: fn() = <Decided as AmbiguousIfClone<_>>::check;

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
    draft: &PageDraft,
    input: &mut PageInput,
    abandoned: &AtomicBool,
) -> Result<Vec<AuditSource>, SaveError> {
    let mut sources = Vec::new();
    let mut patches: Vec<FieldPatch> = Vec::new();
    for hook in hooks {
        if abandoned.load(Ordering::Acquire) {
            return Err(SaveError::Runtime);
        }
        match host.before_save(hook, draft).map_err(SaveError::Hook)? {
            HookOutcome::Accept => {}
            HookOutcome::Reject(reason) => return Err(SaveError::Rejected(reason)),
            HookOutcome::Enrich(proposed) => {
                for patch in proposed {
                    if patches.iter().any(|earlier| earlier.field == patch.field) {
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
