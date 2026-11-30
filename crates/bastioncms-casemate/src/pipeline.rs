//! Saving a page through its `before-save` hooks (P0-10).
//!
//! # Security
//!
//! The order is fixed:
//!
//! 1. The user's right to edit the page ([`EditContent`]) is checked in the store's
//!    transaction. Without it no hook runs (confused deputy: an extension never acts for a
//!    user on a page the user may not edit).
//! 2. The hooks run in order, each on a fresh instance, for that user. Reads are limited to
//!    what the user may read and the extension's capabilities allow; patches to fields
//!    outside the capabilities fail the save. Any hook error or rejection stops the save
//!    (fail closed, invariant I12).
//! 3. The patched input passes the content firewall as a whole (invariant I3).
//! 4. The store saves it with the user's token; it re-checks token, site, schema and links.

use std::sync::Arc;

use bastioncms_domain::{PageId, PrincipalId, ResourceRef, SiteId};
use bastioncms_keep::{Revision, StoreError, Transaction};
use bastioncms_portcullis::{PageInput, PageRejection, PageSchema, Untrusted, validate_page};
use bastioncms_warden::EditContent;

use crate::host::{
    CallError, ContentReader, ExtensionHost, ExtensionText, HookContext, HookOutcome, PageDraft,
};
use crate::manifest::ExtensionId;

/// The hooks that run before a page is saved, and what they may read.
pub struct HookChain<'h> {
    host: &'h ExtensionHost,
    hooks: Vec<ExtensionId>,
    reader: Arc<dyn ContentReader>,
}

impl core::fmt::Debug for HookChain<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HookChain")
            .field("hooks", &self.hooks)
            .finish_non_exhaustive()
    }
}

impl<'h> HookChain<'h> {
    /// Runs `hooks` in this order on `host`; `reader` serves `content.get`.
    ///
    /// # Security
    ///
    /// What the extensions may read for the user is decided with the store's own policy and
    /// page tree, taken from the transaction (review P0-10, M1); the chain carries no policy.
    #[must_use]
    pub fn new(
        host: &'h ExtensionHost,
        hooks: Vec<ExtensionId>,
        reader: Arc<dyn ContentReader>,
    ) -> Self {
        Self {
            host,
            hooks,
            reader,
        }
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
    /// The input, after the hooks' patches, did not pass the firewall.
    Firewall(PageRejection),
    /// The store refused the write.
    Store(StoreError),
}

impl core::fmt::Display for SaveError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("page was not saved")
    }
}

impl core::error::Error for SaveError {}

/// Saves a page after its `before-save` hooks, in the order described in the module
/// documentation.
///
/// # Errors
///
/// See [`SaveError`]. On error nothing is saved; inside [`InMemoryContentStore::transaction`]
/// the transaction is rolled back.
///
/// [`InMemoryContentStore::transaction`]: bastioncms_keep::InMemoryContentStore::transaction
pub fn save_page_with_hooks(
    tx: &mut Transaction<'_, '_>,
    chain: &HookChain<'_>,
    schema: &PageSchema,
    request: SaveRequest,
) -> Result<Revision, SaveError> {
    let SaveRequest {
        principal,
        site,
        page,
        mut input,
    } = request;
    let auth = tx
        .authorize::<EditContent>(principal, ResourceRef::Page(site, page))
        .map_err(|_| SaveError::NotPermitted)?;
    let tree = tx.tree(site).ok_or(SaveError::NotPermitted)?;
    // Copies, because a call's state must be 'static; both are the store's own state.
    let context = HookContext::new(
        principal,
        Arc::new(tree.clone()),
        Arc::new(tx.policy().clone()),
        Arc::clone(&chain.reader),
    );

    for hook in &chain.hooks {
        let draft = PageDraft {
            title: input.title.clone(),
            slug: input.slug.clone(),
            teaser: input.teaser.clone(),
        };
        match chain
            .host
            .before_save(hook, &draft, &context)
            .map_err(SaveError::Hook)?
        {
            HookOutcome::Accept => {}
            HookOutcome::Reject(reason) => return Err(SaveError::Rejected(reason)),
            HookOutcome::Enrich(patches) => {
                for patch in patches {
                    patch.apply_to(&mut input);
                }
            }
        }
    }

    let tree = tx.tree(site).ok_or(SaveError::NotPermitted)?;
    let record = validate_page(Untrusted::new(input), schema, tree).map_err(SaveError::Firewall)?;
    tx.save_page(&auth, record).map_err(SaveError::Store)
}
