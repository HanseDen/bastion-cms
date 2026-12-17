//! Resource limits of the extension host.

use core::time::Duration;

/// Interval of the epoch ticker. The call deadline is rounded up to whole ticks.
pub(crate) const EPOCH_TICK: Duration = Duration::from_millis(5);

/// Longest accepted reject reason in bytes.
pub const MAX_REASON_BYTES: usize = 1024;
/// Most patches one hook call may propose.
pub const MAX_PATCHES: usize = 64;
/// Longest accepted field name of a patch in bytes.
pub const MAX_FIELD_NAME_BYTES: usize = 64;
/// Longest accepted patch value in bytes.
pub const MAX_PATCH_VALUE_BYTES: usize = 64 * 1024;
/// Most `content.get` calls per hook call.
pub const MAX_READS: usize = 16;

/// Limits for loading and running extensions.
///
/// # Security
///
/// The defaults are conservative and at the same time the upper bounds: the setters only
/// tighten (invariant I9). Configuration can make the host stricter, never looser.
///
/// Host memory per call is bounded too, though not by the `ResourceLimiter`: up to
/// [`MAX_PATCHES`] copied patches, and the reject reason, which is copied before its length
/// is checked. Strings are validated (and transcoded, if the guest declared UTF-16) in host
/// code before the length check, so one oversized string costs one pass over at most
/// `max_memory_bytes` (about 1.5 times that when transcoded) and then ends the call
/// (review P0-09, L1). Tighten `max_memory_bytes` to lower this bound per concurrent call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostLimits {
    max_component_bytes: usize,
    max_memory_bytes: usize,
    max_table_elements: usize,
    max_input_bytes: usize,
    call_deadline: Duration,
    max_running_chains: usize,
    max_running_chains_per_site: usize,
}

impl Default for HostLimits {
    fn default() -> Self {
        Self {
            max_component_bytes: 4 * 1024 * 1024,
            max_memory_bytes: 16 * 1024 * 1024,
            max_table_elements: 10_000,
            max_input_bytes: 256 * 1024,
            call_deadline: Duration::from_millis(100),
            // well below Tokio's blocking pool (512 threads by default)
            max_running_chains: 64,
            // a quarter of the total: at least four sites can save at their limit at once
            max_running_chains_per_site: 16,
        }
    }
}

impl HostLimits {
    /// Lowers the largest accepted component size (bytes of the `.wasm` file).
    #[must_use]
    pub fn tighten_component_bytes(mut self, bytes: usize) -> Self {
        self.max_component_bytes = self.max_component_bytes.min(bytes);
        self
    }

    /// Lowers the linear memory one call may use in total.
    #[must_use]
    pub fn tighten_memory_bytes(mut self, bytes: usize) -> Self {
        self.max_memory_bytes = self.max_memory_bytes.min(bytes);
        self
    }

    /// Lowers the number of table elements one call may use.
    #[must_use]
    pub fn tighten_table_elements(mut self, elements: usize) -> Self {
        self.max_table_elements = self.max_table_elements.min(elements);
        self
    }

    /// Lowers the size of the data handed to one call.
    #[must_use]
    pub fn tighten_input_bytes(mut self, bytes: usize) -> Self {
        self.max_input_bytes = self.max_input_bytes.min(bytes);
        self
    }

    /// Shortens the wall-clock deadline of one call (instantiation included).
    #[must_use]
    pub fn tighten_call_deadline(mut self, deadline: Duration) -> Self {
        self.call_deadline = self.call_deadline.min(deadline);
        self
    }

    /// Lowers how many hook chains may run at once, across all saves of this host. A chain
    /// counts until its worker thread is done, even if the save was abandoned (security
    /// review P0-18, N1).
    #[must_use]
    pub fn tighten_running_chains(mut self, chains: usize) -> Self {
        self.max_running_chains = self.max_running_chains.min(chains);
        self
    }

    /// Lowers how many hook chains one site may run at once, so that one site cannot use up
    /// [`Self::max_running_chains`] for all others (ADR 0014).
    #[must_use]
    pub fn tighten_running_chains_per_site(mut self, chains: usize) -> Self {
        self.max_running_chains_per_site = self.max_running_chains_per_site.min(chains);
        self
    }

    /// Largest accepted component size in bytes.
    #[must_use]
    pub const fn max_component_bytes(&self) -> usize {
        self.max_component_bytes
    }

    /// Linear memory one call may use in total, in bytes.
    #[must_use]
    pub const fn max_memory_bytes(&self) -> usize {
        self.max_memory_bytes
    }

    /// Table elements one call may use.
    #[must_use]
    pub const fn max_table_elements(&self) -> usize {
        self.max_table_elements
    }

    /// Size of the data handed to one call, in bytes.
    #[must_use]
    pub const fn max_input_bytes(&self) -> usize {
        self.max_input_bytes
    }

    /// Wall-clock deadline of one call.
    #[must_use]
    pub const fn call_deadline(&self) -> Duration {
        self.call_deadline
    }

    /// Hook chains that may run at once.
    #[must_use]
    pub const fn max_running_chains(&self) -> usize {
        self.max_running_chains
    }

    /// Hook chains one site may run at once.
    #[must_use]
    pub const fn max_running_chains_per_site(&self) -> usize {
        self.max_running_chains_per_site
    }

    /// The deadline in epoch ticks, rounded up, at least one tick.
    pub(crate) fn deadline_ticks(&self) -> u64 {
        let tick = EPOCH_TICK.as_nanos().max(1);
        let ticks = self.call_deadline.as_nanos().div_ceil(tick).max(1);
        u64::try_from(ticks).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setters_only_tighten() {
        let base = HostLimits::default();
        let looser = base
            .tighten_component_bytes(usize::MAX)
            .tighten_memory_bytes(usize::MAX)
            .tighten_table_elements(usize::MAX)
            .tighten_input_bytes(usize::MAX)
            .tighten_call_deadline(Duration::from_hours(1))
            .tighten_running_chains(usize::MAX)
            .tighten_running_chains_per_site(usize::MAX);
        assert_eq!(looser, base, "loosening must have no effect");

        let stricter = base
            .tighten_component_bytes(1)
            .tighten_memory_bytes(2)
            .tighten_table_elements(3)
            .tighten_input_bytes(4)
            .tighten_call_deadline(Duration::from_millis(5))
            .tighten_running_chains(6)
            .tighten_running_chains_per_site(7);
        assert_eq!(stricter.max_component_bytes(), 1);
        assert_eq!(stricter.max_memory_bytes(), 2);
        assert_eq!(stricter.max_table_elements(), 3);
        assert_eq!(stricter.max_input_bytes(), 4);
        assert_eq!(stricter.call_deadline(), Duration::from_millis(5));
        assert_eq!(stricter.max_running_chains(), 6);
        assert_eq!(stricter.max_running_chains_per_site(), 7);
        // tightening twice keeps the stricter value
        assert_eq!(stricter.tighten_memory_bytes(100).max_memory_bytes(), 2);
    }

    #[test]
    fn deadline_is_rounded_up_to_whole_ticks() {
        let limits = HostLimits::default();
        assert_eq!(limits.deadline_ticks(), 20);
        let tiny = limits.tighten_call_deadline(Duration::from_nanos(1));
        assert_eq!(tiny.deadline_ticks(), 1);
        let zero = limits.tighten_call_deadline(Duration::ZERO);
        assert_eq!(
            zero.deadline_ticks(),
            1,
            "a zero deadline still gets one tick"
        );
        let odd = limits.tighten_call_deadline(Duration::from_millis(11));
        assert_eq!(odd.deadline_ticks(), 3);
    }
}
