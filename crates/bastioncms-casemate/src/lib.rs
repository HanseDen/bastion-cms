//! Casemate: the WebAssembly extension host of BastionCMS.
//!
//! Planned in tasks P0-09 and P0-10 (`docs/plan/phase-0.md`):
//!
//! - wasmtime with the component model, pooling allocator, memory and epoch limits;
//! - no WASI filesystem, no sockets, no high-resolution clocks;
//! - host functions check the extension's capabilities on every call and use the
//!   intersection of extension capabilities and the current user's rights;
//! - extensions return structured data or render trees, never raw HTML.
//!
//! # Security
//!
//! This crate is a trust boundary. Every host function needs negative tests with
//! a deliberately malicious test extension.
