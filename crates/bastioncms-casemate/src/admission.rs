//! How many hook chains may run at once: in total, per site and per page (ADR 0014, Nr. 5).
//!
//! # Security
//!
//! The permit is taken in the check transaction of a save, after the user's right to edit
//! the page was proven, and held until its hooks are done, also when the save is abandoned
//! (the worker owns it). Admission never waits.
//!
//! The counts hold per host process. With several replicas of the backend, each counts on
//! its own (N replicas: up to N chains of one page); integrity does not depend on it, a
//! second save of the same revision ends in `Conflict` (ADR 0014, Nachtrag).
//!
//! A poisoned lock (a panic while counting, which nothing inside the lock can cause) makes
//! every later admission refuse until the process restarts: fail closed.
//! A site cannot take more than its share, so it cannot block the other sites; a page runs at
//! most one chain, so parallel saves of one page cannot waste hooks (they would end in
//! `Conflict` anyway).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use bastioncms_domain::{PageId, SiteId};

use crate::limits::HostLimits;

/// Why a chain was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// A chain for the same page is running.
    PageBusy,
    /// The site's share or the host's total is used up.
    Busy,
}

/// The running chains of one host.
///
/// Shared counters across the saves of all threads; the mutex guards only these counters,
/// never extension code or I/O (deliberate shared state, not a substitute for ownership).
#[derive(Debug)]
pub(crate) struct ChainAdmission {
    running: Arc<Mutex<Running>>,
    max_total: usize,
    max_per_site: usize,
}

#[derive(Debug, Default)]
struct Running {
    total: usize,
    sites: BTreeMap<SiteId, usize>,
    pages: BTreeSet<(SiteId, PageId)>,
}

impl ChainAdmission {
    pub(crate) fn new(limits: &HostLimits) -> Self {
        Self {
            running: Arc::new(Mutex::new(Running::default())),
            max_total: limits.max_running_chains(),
            max_per_site: limits.max_running_chains_per_site(),
        }
    }

    /// A permit for one chain on `page` of `site`, or why there is none. Never waits.
    pub(crate) fn try_admit(&self, site: SiteId, page: PageId) -> Result<ChainPermit, Refused> {
        // A poisoned lock means a panic while counting: refuse (fail closed, I12).
        let mut running = self.running.lock().map_err(|_| Refused::Busy)?;
        if running.pages.contains(&(site, page)) {
            return Err(Refused::PageBusy);
        }
        let on_site = running.sites.get(&site).copied().unwrap_or(0);
        if running.total >= self.max_total || on_site >= self.max_per_site {
            return Err(Refused::Busy);
        }
        running.total = running.total.saturating_add(1);
        running.sites.insert(site, on_site.saturating_add(1));
        running.pages.insert((site, page));
        Ok(ChainPermit {
            running: Arc::clone(&self.running),
            site,
            page,
        })
    }
}

/// One admitted chain; dropping it frees its place.
#[derive(Debug)]
#[must_use = "the chain counts only while the permit lives"]
pub(crate) struct ChainPermit {
    running: Arc<Mutex<Running>>,
    site: SiteId,
    page: PageId,
}

impl Drop for ChainPermit {
    fn drop(&mut self) {
        // Free the place even after a panic elsewhere; a place that stays taken would only
        // refuse more, never admit more.
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        running.total = running.total.saturating_sub(1);
        if let Some(count) = running.sites.get_mut(&self.site) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                running.sites.remove(&self.site);
            }
        }
        running.pages.remove(&(self.site, self.page));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: SiteId = SiteId::new(1);
    const B: SiteId = SiteId::new(2);

    fn admission(total: usize, per_site: usize) -> ChainAdmission {
        ChainAdmission::new(
            &HostLimits::default()
                .tighten_running_chains(total)
                .tighten_running_chains_per_site(per_site),
        )
    }

    fn page(n: u64) -> PageId {
        PageId::new(n)
    }

    #[test]
    fn one_chain_per_page() {
        let admission = admission(8, 8);
        let first = admission.try_admit(A, page(1)).unwrap();
        assert_eq!(
            admission.try_admit(A, page(1)).unwrap_err(),
            Refused::PageBusy
        );
        // the same page id on another site is another page
        let _other_site = admission.try_admit(B, page(1)).unwrap();
        let _other_page = admission.try_admit(A, page(2)).unwrap();
        drop(first);
        let _again = admission.try_admit(A, page(1)).unwrap();
    }

    #[test]
    fn a_site_cannot_take_more_than_its_share() {
        let admission = admission(8, 2);
        let held: Vec<_> = (1..=2)
            .map(|n| admission.try_admit(A, page(n)).unwrap())
            .collect();
        assert_eq!(admission.try_admit(A, page(3)).unwrap_err(), Refused::Busy);
        // ADR 0014: site A has used its share, site B is not busy
        let _b = admission.try_admit(B, page(1)).unwrap();
        drop(held);
        let _a = admission.try_admit(A, page(3)).unwrap();
    }

    #[test]
    fn the_total_bounds_all_sites() {
        let admission = admission(2, 8);
        let _a = admission.try_admit(A, page(1)).unwrap();
        let b = admission.try_admit(B, page(1)).unwrap();
        assert_eq!(
            admission.try_admit(SiteId::new(3), page(1)).unwrap_err(),
            Refused::Busy
        );
        drop(b);
        let _c = admission.try_admit(SiteId::new(3), page(1)).unwrap();
    }

    #[test]
    fn a_zero_limit_admits_nothing() {
        assert_eq!(
            admission(0, 8).try_admit(A, page(1)).unwrap_err(),
            Refused::Busy
        );
        assert_eq!(
            admission(8, 0).try_admit(A, page(1)).unwrap_err(),
            Refused::Busy
        );
    }

    #[test]
    fn places_are_freed_completely() {
        let admission = admission(1, 1);
        for _ in 0..3 {
            let permit = admission.try_admit(A, page(1)).unwrap();
            drop(permit);
        }
        let running = admission.running.lock().unwrap();
        assert_eq!(running.total, 0);
        assert!(running.sites.is_empty());
        assert!(running.pages.is_empty());
    }

    #[test]
    fn many_parallel_saves_of_one_page_run_one_chain() {
        // ADR 0014: 64 parallel saves of the same page, at most one chain runs
        let admission = Arc::new(admission(64, 64));
        let admitted = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..64)
                .map(|_| {
                    let admission = Arc::clone(&admission);
                    scope.spawn(move || admission.try_admit(A, page(1)).ok())
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        // permits are still held here (in `admitted`), so no second one could start
        assert_eq!(admitted.iter().flatten().count(), 1);
    }
}
