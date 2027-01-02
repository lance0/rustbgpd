//! A complete address census, not per-path observer bookkeeping. Changes
//! behind the cursor dirty the next pass; they never restart the current one.
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, Prefix};
use tokio::sync::watch;
use tokio::time::Instant;

use super::{Discovery, RibManager, RibUpdate, RoutePageVersion};
use crate::manager::{first_group_order::Intake, trackable_next_hop};
use crate::prefix_map::FamilyPrefixMap;

const POLL: Duration = Duration::from_millis(250);
const MIN_GAP: Duration = Duration::from_secs(1);
/// How long a complete kernel answer may affect route selection without renewal.
pub const NEXT_HOP_EXPIRY: Duration = Duration::from_secs(10);

/// The most recent complete observation. Preserve the set's identity while
/// renewing an unchanged answer so a heartbeat never causes a route walk.
#[derive(Clone, Default)]
pub struct NextHopVerdicts {
    /// Completion time on the daemon's monotonic clock, before any queueing.
    pub completed: Option<Instant>,
    /// Confirmed, stable losses only. Everything else ranks as reachable.
    pub down: Arc<HashSet<IpAddr>>,
}

#[derive(Default)]
struct Census {
    unicast: Discovery<IpAddr>,
    vpn: Discovery<IpAddr>,
    found: HashMap<IpAddr, u8>,
}

pub(in crate::manager) struct Tracking {
    ranges: FamilyPrefixMap<u8>,
    inventory: watch::Sender<Arc<HashMap<IpAddr, u8>>>,
    answers: watch::Receiver<NextHopVerdicts>,
    version: Option<RoutePageVersion>,
    census: Option<Census>,
    poll_at: Instant,
    scan_after: Instant,
    walk_after: Instant,
}

impl Tracking {
    pub(super) fn finished(&mut self) {
        self.walk_after = Instant::now() + MIN_GAP;
    }

    pub(super) fn due(&self) -> bool {
        self.census.is_some()
            || self.poll_at <= Instant::now()
            || self.answers.has_changed().unwrap_or(false)
    }

    // Wake the idle actor on publication. The ordinary timer still drives
    // discovery, deferred admission and expiry, even after the sender exits.
    pub(in crate::manager) async fn wake(&mut self) {
        tokio::select! {
            () = tokio::time::sleep_until(self.poll_at) => {}
            Ok(()) = self.answers.changed() => self.poll_at = Instant::now(),
        }
    }

    fn page(&mut self, manager: &RibManager) {
        let Some(census) = &mut self.census else {
            return;
        };
        let scan = if census.unicast.pending() {
            census.unicast.mismatches(manager, |rib, slot| {
                let r = rib.unicast_slot(slot)?;
                trackable_next_hop(r.origin_type, r.next_hop)
            });
            &mut census.unicast
        } else {
            census.vpn.mismatches(manager, |rib, slot| {
                let r = rib.vpn_slot(slot)?;
                trackable_next_hop(r.origin_type, r.next_hop)
            });
            &mut census.vpn
        };
        for addr in scan.ready.by_ref() {
            let host = match addr {
                IpAddr::V4(ip) => Prefix::V4(Ipv4Prefix::new(ip, 32)),
                IpAddr::V6(ip) => Prefix::V6(Ipv6Prefix::new(ip, 128)),
            };
            if let Some(&len) = self.ranges.cover(&host).last() {
                census.found.insert(addr, len);
            }
        }
        if !census.unicast.pending() && !census.vpn.pending() {
            self.inventory
                .send_replace(Arc::new(std::mem::take(&mut census.found)));
            self.census = None;
            self.scan_after = Instant::now() + MIN_GAP;
        }
    }

    fn poll(&mut self, manager: &RibManager) -> Option<RibUpdate> {
        let now = Instant::now();
        if now < self.poll_at && !self.answers.has_changed().unwrap_or(false) {
            return None;
        }
        // Consume the wake even if fenced. Admission below always reads the
        // latest value, and the ordinary poll retries without a busy loop.
        self.answers.mark_unchanged();
        self.poll_at = now + POLL;
        if self.census.is_none()
            && now >= self.scan_after
            && (self.version.is_none() || self.version != manager.route_page_table_version)
        {
            self.version = manager.route_page_table_version;
            let mut census = Census::default();
            manager.next_hop_frontier(&mut census.unicast, &mut census.vpn);
            self.census = Some(census);
        }
        // Read the latest answer only at admission. Do not enqueue generations
        // behind a running page, withdrawal, policy transaction or release.
        if now < self.walk_after
            || manager.release_owns_selection()
            || manager.validation_walk.is_some()
            || manager.waiting_validation.is_some()
            || manager.first_group_commit_remaining == Some(0)
        {
            return None;
        }
        let answers = self.answers.borrow_and_update();
        let current = manager.down_next_hops.as_ref();
        let down = if answers
            .completed
            .is_some_and(|at| now < at + NEXT_HOP_EXPIRY)
            && !answers.down.is_empty()
        {
            if current.is_some_and(|old| Arc::ptr_eq(old, &answers.down)) {
                return None;
            }
            Arc::clone(&answers.down)
        } else {
            if current.is_none_or(|old| old.is_empty()) {
                return None;
            }
            Arc::default()
        };
        let update = RibUpdate::NextHopSnapshot { down };
        matches!(
            manager.primary_intake_for(&crate::manager::intake::Input::new(&update)),
            Intake::Apply
        )
        .then_some(update)
    }
}

impl RibManager {
    /// Enable next-hop observation. Each inventory names the longest configured
    /// prefix length per live address. The sender and receiver are latest-only;
    /// neither kernel I/O nor a slow reader can block the actor.
    #[must_use]
    pub fn with_next_hop_tracking(
        mut self,
        ranges: Vec<Prefix>,
        inventory: watch::Sender<Arc<HashMap<IpAddr, u8>>>,
        answers: watch::Receiver<NextHopVerdicts>,
    ) -> Self {
        let now = Instant::now();
        let mut watched = FamilyPrefixMap::default();
        for prefix in ranges {
            *watched.entry_or_default(prefix) = prefix.prefix_len();
        }
        self.next_hop_tracking = Some(Box::new(Tracking {
            ranges: watched,
            inventory,
            answers,
            version: None,
            census: None,
            poll_at: now,
            scan_after: now,
            walk_after: now,
        }));
        self
    }

    pub(super) fn advance_tracking(&mut self) -> bool {
        let Some(mut tracking) = self.next_hop_tracking.take() else {
            return false;
        };
        let update = tracking.poll(self);
        if update.is_none() {
            tracking.page(self);
        }
        self.next_hop_tracking = Some(tracking);
        if let Some(update) = update {
            self.handle_update(update);
        }
        true
    }
}
