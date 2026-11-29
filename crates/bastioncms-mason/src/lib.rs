//! Mason: the CLI for setup and migrations.
//!
//! Planned in task P0-13 (`docs/plan/phase-0.md`).
//!
//! # Security
//!
//! Every write goes through Warden, Portcullis and Keep with a service principal; the CLI
//! has no direct database access of its own.
