//! Casemate: the WebAssembly extension host of BastionCMS.
//!
//! Extensions are signed WebAssembly components for the WIT world `hook-extension`
//! (`wit/hook-extension.wit`, version 0). The host checks size, hash and signature, compiles
//! the component at startup and calls its `before-save` hook on a fresh instance per call.
//!
//! Task P0-10 adds capabilities and the intersection with the rights of the current user.
//!
//! # Security
//!
//! This crate is a trust boundary.
//!
//! - Invariant I1: only signed components are loaded, and only through
//!   [`ExtensionHost::load`]; there is no other way to bring code into the process.
//! - Invariant I8: the world imports nothing; no WASI, no files, no sockets, no clocks.
//! - Invariant I10: no `unsafe`, no precompiled artifacts, no compilation cache (ADR 0005).
//! - Invariant I12: every error of a hook call means rejection.
//! - Every call has a memory limit, a table limit and a wall-clock deadline; an extension
//!   that loops or hoards memory is stopped and the host keeps serving other calls.
//! - Results are [`ExtensionText`]: untrusted, only readable through the firewall.
//!
//! Every host function needs negative tests with a deliberately malicious test extension
//! (`test-extensions/`).

mod host;
mod limits;
mod manifest;
mod world;

pub use host::{
    CallError, ExtensionHost, ExtensionText, FieldPatch, HookOutcome, HostError, LoadError,
    PageDraft,
};
pub use limits::{
    HostLimits, MAX_FIELD_NAME_BYTES, MAX_PATCH_VALUE_BYTES, MAX_PATCHES, MAX_REASON_BYTES,
};
pub use manifest::{
    ExtensionId, ExtensionManifest, IdError, KeyError, KeyId, MAX_ID_LEN, PublisherKey,
    SIGNING_DOMAIN, component_sha256, signing_message,
};
