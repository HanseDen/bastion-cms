//! Gatehouse: the delivery binary of BastionCMS.
//!
//! Planned in task P0-13 (`docs/plan/phase-0.md`).
//!
//! # Security
//!
//! Depends only on the read side of Keep (`bastioncms-keep-read`), never on
//! `bastioncms-keep`; `scripts/check-delivery-deps.sh` verifies that.
