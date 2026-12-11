//! The extension host: loading, limits, and the `before-save` call.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use std::time::Instant;

use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId};
use bastioncms_portcullis::{PageInput, Untrusted};
use bastioncms_warden::{Authorized, PolicyEngine, ReadDraft, with_brand};
use wasmtime::component::{Component, ComponentExportIndex, InstancePre, Linker, WasmStr};
use wasmtime::{Config, Engine, ResourceLimiter, Store, StoreContextMut, Trap};

use crate::capabilities::{Capabilities, ContentKind, PatchField};
use crate::limits::{
    EPOCH_TICK, HostLimits, MAX_FIELD_NAME_BYTES, MAX_PATCH_VALUE_BYTES, MAX_PATCHES, MAX_READS,
    MAX_REASON_BYTES,
};
use crate::manifest::{ExtensionId, ExtensionManifest, KeyId, PublisherKey, component_sha256};
use crate::world::{
    self, ADD_PATCH, BEFORE_SAVE, CONTENT_INTERFACE, GET, OUTCOME_INTERFACE, WorldMismatch,
};

/// Why the host could not be started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HostError {
    /// The WebAssembly engine refused the configuration.
    Engine,
    /// The epoch ticker thread could not be started.
    Ticker,
    /// Two publisher keys share a name.
    DuplicateKey,
}

impl core::fmt::Display for HostError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("extension host could not be started")
    }
}

impl core::error::Error for HostError {}

/// Why a component was not loaded. Variants are for logs; show a generic message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoadError {
    /// An extension with this name is already loaded.
    Duplicate,
    /// The component is larger than [`HostLimits::max_component_bytes`].
    TooLarge,
    /// The component bytes do not hash to the manifest's SHA-256.
    HashMismatch,
    /// The manifest names a key the host does not trust.
    UnknownKey,
    /// The signature does not verify.
    BadSignature,
    /// The bytes are not a valid component (or could not be compiled).
    InvalidComponent,
    /// The component imports something the host does not offer (WASI, sockets, ...).
    UnknownImport,
    /// The exports do not match the world `hook-extension`.
    WrongWorld,
}

impl core::fmt::Display for LoadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("extension could not be loaded")
    }
}

impl core::error::Error for LoadError {}

/// Why a hook call failed.
///
/// # Security
///
/// Every error means *reject* for the caller (fail closed, invariant I12): an extension that
/// times out, runs out of memory, traps or returns something malformed never lets a save
/// through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallError {
    /// No extension with this name is loaded.
    UnknownExtension,
    /// The data handed to the call exceeds [`HostLimits::max_input_bytes`].
    InputTooLarge,
    /// The call ran past its deadline and was interrupted.
    Timeout,
    /// The call hit the memory or table limit.
    ResourceLimit,
    /// The extension trapped (panic, unreachable, out of bounds, ...).
    Trap,
    /// The result does not match the world or exceeds a size limit.
    BadResult,
    /// The extension proposed a patch outside its capabilities.
    NotPermitted,
}

impl core::fmt::Display for CallError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("extension call failed")
    }
}

impl core::error::Error for CallError {}

/// The page data handed to `before-save`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageDraft {
    /// Title of the page.
    pub title: String,
    /// Slug of the page.
    pub slug: String,
    /// Optional teaser.
    pub teaser: Option<String>,
}

impl PageDraft {
    fn byte_len(&self) -> usize {
        self.title
            .len()
            .saturating_add(self.slug.len())
            .saturating_add(self.teaser.as_ref().map_or(0, String::len))
    }
}

/// Text returned by an extension.
///
/// # Security
///
/// Untrusted: there is no way to read it except [`ExtensionText::into_untrusted`], which
/// hands it to the content firewall. `Debug` does not print the content.
///
/// The content cannot be read directly:
///
/// ```compile_fail,E0616
/// fn peek(text: bastioncms_casemate::ExtensionText) -> String {
///     text.0
/// }
/// ```
///
/// Nor can text be made up outside this crate:
///
/// ```compile_fail,E0423
/// let forged = bastioncms_casemate::ExtensionText(String::from("trusted?"));
/// ```
#[derive(PartialEq, Eq)]
pub struct ExtensionText(String);

impl core::fmt::Debug for ExtensionText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ExtensionText(..)")
    }
}

impl ExtensionText {
    /// Hands the text on as untrusted input for the firewall.
    #[must_use]
    pub fn into_untrusted(self) -> Untrusted<String> {
        Untrusted::new(self.0)
    }
}

/// A change an extension proposes for one field.
#[derive(Debug, PartialEq, Eq)]
pub struct FieldPatch {
    /// The field; the extension holds `content.write` for it (checked by the host).
    pub field: PatchField,
    /// New value (untrusted, checked by the firewall).
    pub value: ExtensionText,
}

impl FieldPatch {
    /// Writes the patch into raw page input. The result is still untrusted and must pass
    /// the firewall as a whole.
    pub(crate) fn apply_to(self, input: &mut PageInput) {
        let value = self.value.0;
        match self.field {
            PatchField::Title => input.title = value,
            PatchField::Slug => input.slug = value,
            PatchField::Teaser => input.teaser = Some(value),
            PatchField::Link => input.link = Some(value),
        }
    }
}

/// A content item as a [`ContentReader`] returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentItem {
    /// The site of the item; must be the site of the token, checked by the host.
    pub site: SiteId,
    /// The page of the item; must be the page of the token, checked by the host.
    pub page: PageId,
    /// The content type, checked against the extension's `content.read` capability.
    pub kind: ContentKind,
    /// Title.
    pub title: String,
    /// Slug.
    pub slug: String,
    /// Teaser, if any.
    pub teaser: Option<String>,
}

/// Source of the content an extension may read through `content.get`.
///
/// # Security
///
/// The host calls [`ContentReader::read`] only with a token proving that the user the hook
/// runs for may read the page ([`ReadDraft`]). An implementation must return exactly the
/// page of `auth.resource()` and nothing else; the host refuses an item whose site or page
/// differs (review P0-10, L1). A store-backed reader must re-check the token's policy and tree
/// versions *and* its decision basis against its own state (see `Authorized::basis`). The
/// capability check on the content type happens in the host after the read, on the kind the
/// reader reports.
///
/// A reader cannot be asked without a read token; a token for another permission does not
/// compile:
///
/// ```compile_fail,E0308
/// use bastioncms_casemate::ContentReader;
/// use bastioncms_warden::{Authorized, EditContent};
///
/// fn peek(reader: &dyn ContentReader, auth: &Authorized<'_, EditContent>) {
///     let _ = reader.read(auth);
/// }
/// ```
pub trait ContentReader: Send + Sync {
    /// The page the token was issued for, if it exists.
    fn read(&self, auth: &Authorized<'_, ReadDraft>) -> Option<ContentItem>;
}

/// For whom and on which data a hook runs.
///
/// # Security
///
/// Only this crate builds a context, so no caller can run hooks for a user on a tree or
/// policy of its choosing (review P0-10, L2):
///
/// ```compile_fail,E0624
/// use std::sync::Arc;
/// use bastioncms_casemate::{ContentReader, HookContext};
/// use bastioncms_domain::{PageId, PageTree, PrincipalId, SiteId};
/// use bastioncms_warden::PolicyEngine;
///
/// fn forge(reader: Arc<dyn ContentReader>) -> HookContext {
///     HookContext::new(
///         PrincipalId::new(1),
///         Arc::new(PageTree::new(SiteId::new(1), PageId::new(1))),
///         Arc::new(PolicyEngine::default()),
///         reader,
///     )
/// }
/// ```
///
/// `tree` and `policy` must be the authoritative page tree of the page's site and the
/// current policy; reads are authorized against them. The extension never acts with more
/// rights than `principal` has (confused deputy).
#[derive(Clone)]
pub struct HookContext {
    principal: PrincipalId,
    tree: Arc<PageTree>,
    policy: Arc<PolicyEngine>,
    reader: Arc<dyn ContentReader>,
}

impl core::fmt::Debug for HookContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HookContext")
            .field("principal", &self.principal)
            .field("site", &self.tree.site())
            .finish_non_exhaustive()
    }
}

impl HookContext {
    /// A hook run for `principal` on a page of the site of `tree`. Crate-internal: only
    /// [`crate::save_page_with_hooks`] builds a context, after the user's right to edit the
    /// page was checked, from the store's own tree and policy (review P0-10, L2).
    #[must_use]
    pub(crate) fn new(
        principal: PrincipalId,
        tree: Arc<PageTree>,
        policy: Arc<PolicyEngine>,
        reader: Arc<dyn ContentReader>,
    ) -> Self {
        Self {
            principal,
            tree,
            policy,
            reader,
        }
    }

    /// The principal the hook runs for.
    #[must_use]
    pub const fn principal(&self) -> PrincipalId {
        self.principal
    }

    /// Reads a page of the context's site if the user may read it and the extension may read
    /// its content type. Every refusal is `None`, like a missing page.
    fn read(&self, capabilities: &Capabilities, page: PageId) -> Option<ContentItem> {
        let resource = ResourceRef::Page(self.tree.site(), page);
        let item = with_brand(|brand| {
            let auth = self
                .policy
                .authorize::<ReadDraft>(brand, &self.tree, self.principal, resource)
                .ok()?;
            self.reader.read(&auth)
        })?;
        let requested = (item.site, item.page) == (self.tree.site(), page);
        (requested && capabilities.may_read(&item.kind)).then_some(item)
    }
}

/// Decision of a `before-save` hook.
#[derive(Debug, PartialEq, Eq)]
pub enum HookOutcome {
    /// Save unchanged.
    Accept,
    /// Refuse the save with a reason for the editor.
    Reject(ExtensionText),
    /// Save with these changes, after they passed the firewall.
    Enrich(Vec<FieldPatch>),
}

/// Store data of one call: enforces the memory and table limits, collects the patches proposed
/// via `outcome.add-patch`, and remembers why a call failed, so the resulting trap can be told
/// apart from other traps.
struct CallState {
    capabilities: Arc<Capabilities>,
    context: HookContext,
    reads: usize,
    deadline: Instant,
    max_memory_bytes: usize,
    max_table_elements: usize,
    memory_bytes_used: usize,
    table_elements_used: usize,
    limit_hit: bool,
    patches: Vec<FieldPatch>,
    /// Why a host function stopped the call; the first reason wins. Every host function traps
    /// right after recording it.
    failure: Option<CallError>,
}

impl CallState {
    /// Records why a host function stops the call (the first reason wins).
    fn fail(&mut self, reason: CallError) {
        self.failure.get_or_insert(reason);
    }

    fn new(limits: &HostLimits, capabilities: Arc<Capabilities>, context: HookContext) -> Self {
        Self {
            capabilities,
            context,
            reads: 0,
            deadline: Instant::now()
                .checked_add(limits.call_deadline())
                .unwrap_or_else(Instant::now),
            max_memory_bytes: limits.max_memory_bytes(),
            max_table_elements: limits.max_table_elements(),
            memory_bytes_used: 0,
            table_elements_used: 0,
            limit_hit: false,
            patches: Vec::new(),
            failure: None,
        }
    }
}

/// Reads a string from guest memory while it is valid (during the host call) and copies it
/// only if it fits `max_bytes`. UTF-8 is validated in place; the work is bounded by the guest
/// memory limit.
fn read_guest_text(
    store: &StoreContextMut<'_, CallState>,
    text: &WasmStr,
    max_bytes: usize,
) -> Option<ExtensionText> {
    let text = text.to_str(store).ok()?;
    (text.len() <= max_bytes).then(|| ExtensionText(text.into_owned()))
}

/// Host side of `outcome.add-patch`. Traps the extension and marks the call as a bad result
/// after [`MAX_PATCHES`] patches or for an oversized or invalid string, or as not permitted
/// for a field outside its `content.write` capability. The field is checked before the value
/// is read.
fn add_patch(
    mut store: StoreContextMut<'_, CallState>,
    (field, value): (WasmStr, WasmStr),
) -> wasmtime::Result<()> {
    if store.data().patches.len() >= MAX_PATCHES {
        store.data_mut().fail(CallError::BadResult);
        return Err(wasmtime::format_err!("patch refused"));
    }
    let Some(name) = read_guest_text(&store, &field, MAX_FIELD_NAME_BYTES) else {
        store.data_mut().fail(CallError::BadResult);
        return Err(wasmtime::format_err!("patch refused"));
    };
    let field = PatchField::parse(&name.0).filter(|&f| store.data().capabilities.may_write(f));
    let Some(field) = field else {
        store.data_mut().fail(CallError::NotPermitted);
        return Err(wasmtime::format_err!("patch not permitted"));
    };
    let Some(value) = read_guest_text(&store, &value, MAX_PATCH_VALUE_BYTES) else {
        store.data_mut().fail(CallError::BadResult);
        return Err(wasmtime::format_err!("patch refused"));
    };
    store.data_mut().patches.push(FieldPatch { field, value });
    Ok(())
}

/// What `content.get` returns: kind, title, slug, teaser.
type ContentTuple = (String, String, String, Option<String>);

/// Host side of `content.get`. Traps the extension after [`MAX_READS`] reads, and when the
/// call's deadline has passed: epoch interruption only stops wasm code, so host work is
/// checked against the wall clock before each read (review P0-10, N1). A single slow read is
/// not interrupted; the call then fails at the next epoch check in the guest, so the overrun is
/// bounded by one read.
fn content_get(
    mut store: StoreContextMut<'_, CallState>,
    (page,): (u64,),
) -> wasmtime::Result<(Option<ContentTuple>,)> {
    let state = store.data_mut();
    if Instant::now() >= state.deadline {
        state.fail(CallError::Timeout);
        return Err(wasmtime::format_err!("deadline passed"));
    }
    if state.reads >= MAX_READS {
        state.fail(CallError::BadResult);
        return Err(wasmtime::format_err!("too many reads"));
    }
    state.reads = state.reads.saturating_add(1);
    let item = state.context.read(&state.capabilities, PageId::new(page));
    Ok((item.map(|item| {
        (
            item.kind.as_str().to_owned(),
            item.title,
            item.slug,
            item.teaser,
        )
    }),))
}

/// Instances, memories and tables one component instantiation may create. A component holds
/// a few core instances and tables for its modules and shims. The memory and table limits are
/// sums over all of them (review P0-09, L1), so these counts only bound bookkeeping.
const MAX_INSTANCES: usize = 16;
const MAX_MEMORIES: usize = 2;
const MAX_TABLES: usize = 8;

/// `used - current + desired`, or `None` on overflow (treated as over the limit).
fn grown_total(used: usize, current: usize, desired: usize) -> Option<usize> {
    used.checked_sub(current)?.checked_add(desired)
}

impl ResourceLimiter for CallState {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        match grown_total(self.memory_bytes_used, current, desired) {
            Some(total) if total <= self.max_memory_bytes => {
                self.memory_bytes_used = total;
                Ok(true)
            }
            _ => {
                self.limit_hit = true;
                Ok(false)
            }
        }
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        match grown_total(self.table_elements_used, current, desired) {
            Some(total) if total <= self.max_table_elements => {
                self.table_elements_used = total;
                Ok(true)
            }
            _ => {
                self.limit_hit = true;
                Ok(false)
            }
        }
    }

    fn instances(&self) -> usize {
        MAX_INSTANCES
    }

    fn tables(&self) -> usize {
        MAX_TABLES
    }

    fn memories(&self) -> usize {
        MAX_MEMORIES
    }
}

/// Advances the engine's epoch every [`EPOCH_TICK`] until dropped.
struct EpochTicker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl EpochTicker {
    fn start(engine: Engine) -> Result<Self, HostError> {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("casemate-epoch".to_owned())
            .spawn(move || {
                while !flag.load(Ordering::Relaxed) {
                    std::thread::sleep(EPOCH_TICK);
                    engine.increment_epoch();
                }
            })
            .map_err(|_| HostError::Ticker)?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            // A panicked ticker has nothing left to clean up.
            drop(thread.join());
        }
    }
}

struct Loaded {
    pre: InstancePre<CallState>,
    before_save: ComponentExportIndex,
    capabilities: Arc<Capabilities>,
}

/// Loads signed extension components at startup and runs their hooks.
///
/// # Security
///
/// - A component is compiled only after its size, hash and signature have been checked;
///   there is no cache and no way to load precompiled code (ADR 0005, invariant I10).
/// - The world imports only `outcome` and `content`: no WASI, no files, no sockets, no clocks
///   (invariant I8). Components with other imports are refused when loaded.
/// - Reads and patches are limited to the signed capabilities, intersected with the rights of
///   the user the hook runs for.
/// - Every call gets a fresh instance in a fresh store, with a memory and table limit and a
///   wall-clock deadline enforced by epoch interruption. Nothing survives between calls.
/// - Everything an extension returns is [`ExtensionText`] and must pass the firewall.
pub struct ExtensionHost {
    engine: Engine,
    linker: Linker<CallState>,
    limits: HostLimits,
    keys: BTreeMap<KeyId, PublisherKey>,
    extensions: BTreeMap<ExtensionId, Loaded>,
    /// One permit per running hook chain (see [`HostLimits::max_running_chains`]).
    running_chains: Arc<tokio::sync::Semaphore>,
    // Declared last so the ticker stops after everything else is dropped.
    _ticker: EpochTicker,
}

impl core::fmt::Debug for ExtensionHost {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExtensionHost")
            .field("limits", &self.limits)
            .field("keys", &self.keys.keys().collect::<Vec<_>>())
            .field("extensions", &self.extensions.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl ExtensionHost {
    /// Starts a host that trusts signatures of `keys`. Without keys nothing can be loaded.
    ///
    /// # Errors
    ///
    /// [`HostError::DuplicateKey`], [`HostError::Engine`], [`HostError::Ticker`].
    pub fn new(limits: HostLimits, keys: Vec<PublisherKey>) -> Result<Self, HostError> {
        let mut trusted = BTreeMap::new();
        for key in keys {
            if trusted.insert(key.id().clone(), key).is_some() {
                return Err(HostError::DuplicateKey);
            }
        }

        let mut config = Config::new();
        config.wasm_component_model(true);
        config.epoch_interruption(true);
        config.max_wasm_stack(512 * 1024);
        let engine = Engine::new(&config).map_err(|_| HostError::Engine)?;

        // The only interfaces the world imports.
        let mut linker = Linker::new(&engine);
        linker
            .instance(OUTCOME_INTERFACE)
            .and_then(|mut outcome| outcome.func_wrap(ADD_PATCH, add_patch))
            .map_err(|_| HostError::Engine)?;
        linker
            .instance(CONTENT_INTERFACE)
            .and_then(|mut content| content.func_wrap(GET, content_get))
            .map_err(|_| HostError::Engine)?;

        let ticker = EpochTicker::start(engine.clone())?;
        let running_chains = Arc::new(tokio::sync::Semaphore::new(limits.max_running_chains()));
        Ok(Self {
            engine,
            linker,
            running_chains,
            limits,
            keys: trusted,
            extensions: BTreeMap::new(),
            _ticker: ticker,
        })
    }

    /// The limits of this host.
    #[must_use]
    pub const fn limits(&self) -> &HostLimits {
        &self.limits
    }

    /// Whether an extension with this name is loaded.
    #[must_use]
    pub fn is_loaded(&self, id: &ExtensionId) -> bool {
        self.extensions.contains_key(id)
    }

    /// Checks and compiles a component. Order: size, hash, signature, then compilation, then
    /// the world check; untrusted bytes are never compiled before the signature verified.
    ///
    /// # Errors
    ///
    /// See [`LoadError`]. On error nothing is loaded.
    pub fn load(
        &mut self,
        manifest: &ExtensionManifest,
        component: &[u8],
    ) -> Result<(), LoadError> {
        if self.extensions.contains_key(&manifest.id) {
            return Err(LoadError::Duplicate);
        }
        if component.len() > self.limits.max_component_bytes() {
            return Err(LoadError::TooLarge);
        }
        if component_sha256(component) != manifest.sha256 {
            return Err(LoadError::HashMismatch);
        }
        let key = self.keys.get(&manifest.key).ok_or(LoadError::UnknownKey)?;
        if !key.verifies(manifest) {
            return Err(LoadError::BadSignature);
        }

        let compiled =
            Component::new(&self.engine, component).map_err(|_| LoadError::InvalidComponent)?;
        world::check(&self.engine, &compiled).map_err(|mismatch| match mismatch {
            WorldMismatch::Import => LoadError::UnknownImport,
            WorldMismatch::Export => LoadError::WrongWorld,
        })?;
        let before_save = compiled
            .get_export_index(None, BEFORE_SAVE)
            .ok_or(LoadError::WrongWorld)?;
        let pre = self
            .linker
            .instantiate_pre(&compiled)
            .map_err(|_| LoadError::UnknownImport)?;
        self.extensions.insert(
            manifest.id.clone(),
            Loaded {
                pre,
                before_save,
                capabilities: Arc::new(manifest.capabilities.clone()),
            },
        );
        Ok(())
    }

    /// Calls the `before-save` hook of an extension on a fresh instance, for the user and site
    /// of `context`.
    ///
    /// # Security
    ///
    /// The extension may read only pages the user may read and whose content type its
    /// capabilities name, and may patch only fields its capabilities name. Crate-internal:
    /// only [`crate::save_page_with_hooks`] calls it, after checking the user's right to edit
    /// the page (review P0-10, L2).
    ///
    /// # Errors
    ///
    /// See [`CallError`]; every error must be treated as a rejection.
    /// A permit to run one hook chain, or `None` if [`HostLimits::max_running_chains`] chains
    /// are running. Never waits: a save that waited would hold its transaction meanwhile.
    pub(crate) fn try_run_chain(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.running_chains).try_acquire_owned().ok()
    }

    pub(crate) fn before_save(
        &self,
        id: &ExtensionId,
        page: &PageDraft,
        context: &HookContext,
    ) -> Result<HookOutcome, CallError> {
        let extension = self.extensions.get(id).ok_or(CallError::UnknownExtension)?;
        if page.byte_len() > self.limits.max_input_bytes() {
            return Err(CallError::InputTooLarge);
        }

        let state = CallState::new(
            &self.limits,
            Arc::clone(&extension.capabilities),
            context.clone(),
        );
        let mut store = Store::new(&self.engine, state);
        store.limiter(|state| state);
        store.set_epoch_deadline(self.limits.deadline_ticks());
        store.epoch_deadline_trap();

        let instance = extension
            .pre
            .instantiate(&mut store)
            .map_err(|error| classify(&store, &error))?;
        let func = instance
            .get_typed_func::<HookParams<'_>, HookReturn>(&mut store, extension.before_save)
            .map_err(|_| CallError::BadResult)?;
        let (result,) = func
            .call(
                &mut store,
                (
                    page.title.as_str(),
                    page.slug.as_str(),
                    page.teaser.as_deref(),
                ),
            )
            .map_err(|error| classify(&store, &error))?;
        assemble(result, store.data_mut())
    }
}

/// Turns the returned value and the patches of one call into the outcome. Fails closed if any
/// host function marked the call as bad, even if the guest returned normally (review P0-09, N2).
fn assemble(result: Result<(), String>, state: &mut CallState) -> Result<HookOutcome, CallError> {
    if let Some(failure) = state.failure {
        return Err(failure);
    }
    match result {
        Err(reason) if reason.len() <= MAX_REASON_BYTES => {
            Ok(HookOutcome::Reject(ExtensionText(reason)))
        }
        Err(_) => Err(CallError::BadResult),
        Ok(()) => {
            let patches = core::mem::take(&mut state.patches);
            if patches.is_empty() {
                Ok(HookOutcome::Accept)
            } else {
                Ok(HookOutcome::Enrich(patches))
            }
        }
    }
}

/// Parameters of `before-save`: title, slug, teaser.
type HookParams<'a> = (&'a str, &'a str, Option<&'a str>);
/// Result of `before-save`. The reason is a single string: copying it is bounded by the guest
/// memory limit, and it is checked against [`MAX_REASON_BYTES`] right after.
type HookReturn = (Result<(), String>,);

fn classify(store: &Store<CallState>, error: &wasmtime::Error) -> CallError {
    let state = store.data();
    if let Some(failure) = state.failure {
        failure
    } else if state.limit_hit {
        CallError::ResourceLimit
    } else if matches!(error.downcast_ref::<Trap>(), Some(Trap::Interrupt)) {
        CallError::Timeout
    } else {
        CallError::Trap
    }
}

#[cfg(test)]
#[path = "host_tests.rs"]
mod tests;
