//! Template sandbox and context-aware output encoding of BastionCMS.
//!
//! Planned in tasks P0-06 and P0-12 (`docs/plan/phase-0.md`):
//!
//! - an `Html` type that only this crate (and the sanitizer) can construct;
//! - escaping by context (HTML text, attribute, URL); script and style contexts are blocked;
//! - a template engine without file access, without a `raw` filter and with limits
//!   for run time, recursion and output size.
//!
//! # Security
//!
//! This crate is a trust boundary (invariant I2).
