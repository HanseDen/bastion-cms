//! Keep, read side: read-only repositories for delivery (ADR 0006).
//!
//! Planned in task P0-11 (`docs/plan/phase-0.md`). Gatehouse depends only on this crate,
//! never on `bastioncms-keep`; a CI check verifies that with `cargo tree`.
//!
//! # Security
//!
//! This crate must not contain any write path. The database role `bastion_delivery` is
//! read-only and remains the actual guarantee; the crate boundary keeps write code out of
//! the delivery binary.
