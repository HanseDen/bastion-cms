//! Casemate: the WebAssembly extension host of BastionCMS.
//!
//! Extensions are signed WebAssembly components for the WIT world `hook-extension`
//! (`wit/hook-extension.wit`, version 0). The host checks size, hash and signature, compiles
//! the component at startup and calls its `before-save` hook on a fresh instance per call.
//!
//! Every extension has signed [`Capabilities`]: which content types it may read
//! (`content.get`) and which page fields it may patch. Both are intersected with the rights of
//! the user the hook runs for; [`save_page_with_hooks`] runs the hooks between the user's
//! authorization and the content firewall (P0-10).
//!
//! # Security
//!
//! This crate is a trust boundary.
//!
//! - Invariant I1: only signed components are loaded, and only through
//!   [`ExtensionHost::load`]; there is no other way to bring code into the process.
//! - Invariant I8: the world imports only the host interfaces `outcome` and `content`; no
//!   WASI, no files, no sockets, no clocks.
//! - Invariant I5: an extension without capabilities can neither read content nor patch
//!   fields; the capabilities are part of the signed message.
//! - Invariant I10: no `unsafe`, no precompiled artifacts, no compilation cache (ADR 0005).
//! - Invariant I12: every error of a hook call means rejection.
//! - Every call has a memory limit, a table limit and a wall-clock deadline; an extension
//!   that loops or hoards memory is stopped and the host keeps serving other calls.
//! - Results are [`ExtensionText`]: untrusted, only readable through the firewall.
//!
//! Every host function needs negative tests with a deliberately malicious test extension
//! (`test-extensions/`).

mod admission;
mod capabilities;
mod host;
mod limits;
mod manifest;
mod pipeline;
mod world;

pub use capabilities::{Capabilities, ContentKind, PatchField};
pub use host::{
    CallError, ContentItem, ContentReader, ExtensionHost, ExtensionText, FieldPatch, HookContext,
    HookOutcome, HostError, LoadError, PageDraft,
};
pub use limits::{
    HostLimits, MAX_FIELD_NAME_BYTES, MAX_PATCH_VALUE_BYTES, MAX_PATCHES, MAX_READS,
    MAX_REASON_BYTES,
};
pub use manifest::{
    ExtensionId, ExtensionManifest, IdError, KeyError, KeyId, MAX_ID_LEN, PublisherKey,
    SIGNING_DOMAIN, component_sha256, signing_message,
};
pub use pipeline::{
    ChainError, HookChain, MAX_HOOKS, SaveError, SaveRequest, save_page_with_hooks,
    save_page_with_hooks_in_memory,
};
