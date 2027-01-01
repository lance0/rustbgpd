//! An ordinary unicast departure selects routes from its detached source in
//! physical slot pages. The actor distributes changes over key/member pages. A shared stage
//! owns the actor until its last member has consumed the previous group state.
//!
//! The source's VPN and then EVPN routes follow the last unicast page. Each of
//! their pages is selected and sent as if a source had withdrawn its keys, so
//! nothing but the detached table and the scan position lives between two pages.
//!
//! A source whose routes stay, stale, runs the same job. Its table stays in
//! place, and each page re-selects the next prefixes of it.

use rustbgpd_telemetry::metrics::RibActorWorkUnit;
use rustbgpd_wire::EvpnRouteKey;

use super::distribution::ReleaseDistribution;
use super::graceful_restart::{EndOfRibSweep, RetentionMark, RetentionPages};
use super::helpers::{LOCAL_PEER, prefix_family, unicast_deferral_exempt};
use super::initial_member_replay::{PacedFallbackCause, PacedJob};
use super::intake::{RouteInput, operation};
use super::peer_lifecycle::AfterDeparture;
use super::private_departure::PrivateTables;
use super::{Afi, HashMap, HashSet, Overtake, PeerId, Prefix, RibManager, RibUpdate, Safi};
use crate::adj_rib_in::AdjRibIn;
use crate::route::{FlowSpecKey, Route, VpnRibRouteKey};
use crate::update::{ExactExportKey, WireRoutesReceived};
use std::collections::hash_set;

const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
const VPNV4: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const VPNV6: (Afi, Safi) = (Afi::Ipv6, Safi::MplsVpn);

pub(super) const KEYS_PER_PAGE: usize = 16;
/// Keys in a pressured shared group page and in the widest quiet private or
/// `FlowSpec` page. One poll stages the whole page, so this bounds per-key
/// stage work rather than member work.
pub(super) const WIDE_KEYS_PER_PAGE: usize = 256;
pub(super) const MEMBERS_PER_PAGE: usize = 8;
/// A teardown above this many receiver-keys is paced instead of running in
/// one actor turn.
const PACED_DEPARTURE_RECEIVER_KEYS: usize = 256;
/// Receiver-keys one departure poll may visit. At the measured 18-38 ns per
/// group receiver-key this is about 0.3-0.6 ms of work between yields; a
/// smaller poll spends more on the turn seam than on the walk.
pub(super) const RECEIVER_ROWS_PER_POLL: usize = 16_384;
/// Members one departure poll may visit, whatever the page width. Each member
/// also costs an envelope, a commit and an End-of-RIB check that the
/// receiver-key budget does not count.
pub(super) const DEPARTURE_MEMBERS_PER_POLL: usize = 256;
/// Keys in a quiet shared group page: the keys of one ordinary route chunk,
/// so its stage poll does no more work than an ordinary UPDATE turn. Every
/// page visits each member once, and that visit costs more than its keys, so
/// the width does not shrink with the roster. A typical departure of up to
/// this many keys reaches each member once.
const QUIET_GROUP_KEYS_PER_PAGE: usize = super::ROUTES_RECEIVED_CHUNK_SIZE;
/// Receiver-keys in a quiet private or `FlowSpec` page. An arrival waits for
/// the whole page, and each private receiver-key costs about 0.4 µs, so these
/// pages narrow as the roster grows.
pub(super) const QUIET_PAGE_RECEIVER_KEYS: usize = 65_536;
/// Receiver-keys in one quiet private or `FlowSpec` unit, or a whole quiet
/// ranked group page (subject to the 16-key floor). An arrival waits for
/// every member of a ranked page, including its per-client corrections, and
/// for every ranked group that sends the family: those share
/// [`WIDE_KEYS_PER_PAGE`].
pub(super) const QUIET_UNIT_RECEIVER_KEYS: usize = 8_192;
/// Wall-clock budget for consecutive quiet units in one actor turn. It sits
/// well below the waiting-UPDATE delay bar. A unit starts only if one as long
/// as the departure's longest so far still ends within it.
pub(super) const QUIET_LOOP_BUDGET: std::time::Duration = std::time::Duration::from_millis(10);
/// The same budget for delivery units that take the readiness lane and keep
/// their worker from every other task. One unit also stops before the first
/// member past it: a receiver-key can cost a whole export policy evaluation,
/// which the receiver-key budgets do not see.
pub(super) const DELIVERY_UNIT_BUDGET: std::time::Duration =
    std::time::Duration::from_micros(2_500);

/// Whether the delivery unit that began at `started`, a [`quiet_clock`]
/// reading, leaves its remaining members to the next unit.
pub(super) fn delivery_unit_spent(started: std::time::Instant) -> bool {
    quiet_clock() - started >= DELIVERY_UNIT_BUDGET
}

/// The quiet loop's clock. Tests give each unit a fixed cost instead.
pub(super) fn quiet_clock() -> std::time::Instant {
    #[cfg(test)]
    if let Some((now, ..)) = QUIET_CLOCK.get() {
        return now;
    }
    std::time::Instant::now()
}

#[cfg(test)]
thread_local! {
    static QUIET_CLOCK: std::cell::Cell<Option<(std::time::Instant, [std::time::Duration; 2])>> =
        const { std::cell::Cell::new(None) };
    static ROW_COST: std::cell::Cell<std::time::Duration> =
        const { std::cell::Cell::new(std::time::Duration::ZERO) };
}

/// Let every receiver-row also advance the fake clock.
#[cfg(test)]
pub(super) fn set_quiet_row_cost(cost: std::time::Duration) {
    ROW_COST.set(cost);
}

/// Run the quiet loop on a fake clock that advances `[departure, primary]`
/// per unit, by whether the unit advanced the departure or dispatched
/// primary work.
#[cfg(test)]
pub(super) fn set_quiet_unit_costs(costs: Option<[std::time::Duration; 2]>) {
    QUIET_CLOCK.set(costs.map(|costs| (std::time::Instant::now(), costs)));
}

#[cfg(test)]
pub(super) fn charge_quiet_unit(departed: bool) {
    if let Some((now, costs)) = QUIET_CLOCK.get() {
        QUIET_CLOCK.set(Some((now + costs[usize::from(!departed)], costs)));
    }
}

/// Members one quiet delivery unit covers for a page of `keys` receiver-keys.
pub(super) fn quiet_delivery_members(keys: usize) -> usize {
    (QUIET_UNIT_RECEIVER_KEYS / keys.max(1)).clamp(1, DEPARTURE_MEMBERS_PER_POLL)
}

#[derive(Clone, Copy)]
enum PrimaryTurn {
    AfterBatch { head: Option<u64>, offset: usize },
    CheckFrom { head: Option<u64>, offset: usize },
    Fenced,
}

impl PrimaryTurn {
    fn with_head(pages: usize, head: Option<u64>, offset: usize) -> Self {
        if pages == 1 {
            Self::CheckFrom { head, offset }
        } else {
            Self::AfterBatch { head, offset }
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Exporters {
    Private,
    PlainGroups,
    /// All receivers grouped, and this many groups rank per client. Each
    /// ranks every key of a page for itself.
    RankedGroups(usize),
    /// Plain groups plus this family's private receivers. Only the latter
    /// need narrow key slices.
    MixedPlain(usize),
    Mixed,
}

enum PrimaryHead {
    Independent(usize),
    CheckFrom(usize),
    Fenced,
}

enum Page {
    Unicast(Box<ReleaseDistribution>),
    FlowSpec {
        keys: HashSet<FlowSpecKey>,
        next: usize,
    },
}

/// Unicast rows a departure selects in pages.
enum SourceInput {
    Detached(Box<AdjRibIn>),
    Retained(Box<RetentionPages>),
}

impl SourceInput {
    /// The job's detached table and retained pages.
    fn into_parts(self) -> (Option<Box<AdjRibIn>>, Option<Box<RetentionPages>>) {
        match self {
            Self::Detached(rib) => (Some(rib), None),
            Self::Retained(pages) => (None, Some(pages)),
        }
    }
}

pub(super) struct SourceDeparture {
    pub(super) source: PeerId,
    /// Nonordinary resets have a terminal action and take one unit per poll.
    pub(super) after: Option<super::peer_lifecycle::AfterDeparture>,
    private: PrivateTables,
    // Outbound-only retirement has no deferred selection or rejection cleanup.
    pub(super) private_only: bool,
    // The source owned an Adj-RIB-In, so its completion is logged.
    had_input: bool,
    peers: Vec<PeerId>,
    // Retain the identities independently of the consuming iterator. FIFO
    // lookahead can prove a new unicast message independent in O(message rows).
    affected: HashSet<Prefix>,
    detached: Option<Box<AdjRibIn>>,
    // The source's table stays in the manager. Exclusive with `detached`.
    retention: Option<Box<RetentionPages>>,
    later: LaterPages,
    // Sorted keys removed from the trie. A parked UPDATE needs the exact
    // original source footprint through the final admission seam.
    retired_prefixes: Vec<Prefix>,
    best: HashSet<Prefix>,
    held: HashSet<Prefix>,
    unicast: [Vec<Prefix>; 2],
    exporters: [Exporters; 2],
    flowspec: hash_set::IntoIter<FlowSpecKey>,
    // Families held through the last page, with their full key counts.
    // FlowSpec selection has already removed every withdrawn winner.
    family_keys: HashMap<(Afi, Safi), usize>,
    page: Option<Page>,
    pub(super) refusals: RefusalCleanup,
    /// Clients that sent all they owed after a policy change, each with the
    /// start of that change. The last pages can still withdraw a route that
    /// the earlier policy let through and the scan no longer found.
    pub(super) unsettled: HashMap<PeerId, tokio::time::Instant>,
    primary: PrimaryTurn,
    /// Receiver-keys of the open key page: its keys toward the whole roster.
    page_rows: usize,
    /// What the unit that just ran leaves of [`QUIET_LOOP_BUDGET`].
    quiet_run_limit: Option<std::time::Duration>,
    /// Input slots, retired conflict keys, and delivered receiver-keys since the departure began or
    /// last let a parked UPDATE pass. One may pass per
    /// [`RECEIVER_ROWS_PER_POLL`] of them, so the UPDATEs admitted during a
    /// departure are bounded by its own work, whatever its page width.
    progress: usize,
}

/// How a departure ends the clients' refusals of the source's routes.
#[derive(Default)]
pub(super) struct RefusalCleanup {
    /// Clients with more refusals than one turn reads. Each page looks up its
    /// own prefixes in their sets. Empty if the pages miss some of the
    /// source's routes or the lookups cost more than a page allows; then
    /// these clients count as the others.
    pub(super) looked_up: Vec<PeerId>,
    /// Large clients lost the lookup, and no fallback counts this departure.
    pub(super) uncounted: bool,
    /// The other clients. After the last page a turn prunes whole sets, up to
    /// about [`super::ROUTES_RECEIVED_CHUNK_SIZE`] entries.
    others: Option<Vec<PeerId>>,
}

impl RefusalCleanup {
    /// The most keys a page may look up. An UPDATE between two pages can raise
    /// the highest refused path ID, which makes the next pages narrower. Above
    /// the limit at the start, the next page with keys to look up ends the
    /// lookups.
    fn width(&self, path_id_max: u32) -> usize {
        QUIET_PAGE_RECEIVER_KEYS
            .checked_div(self.looked_up.len() * (path_id_max as usize + 1))
            .unwrap_or(usize::MAX)
            .max(KEYS_PER_PAGE)
    }
}

/// Position in the source's routes that follow its unicast routes.
#[derive(Default)]
struct LaterPages {
    /// Next slot in the search for the EVPN routes to withdraw first.
    scan: usize,
    /// Next index bucket (shard, bucket) of the source's EVPN table.
    bucket: (usize, usize),
    /// The same position in the source's VPN indexes, path ID zero first.
    vpn_bucket: (usize, usize),
    /// EVPN keys whose delivery is not complete.
    page: HashSet<EvpnRouteKey>,
}

impl SourceDeparture {
    fn private_only(source: PeerId, private: PrivateTables, had_input: bool) -> Self {
        Self {
            source,
            after: None,
            private,
            private_only: true,
            had_input,
            peers: Vec::new(),
            affected: HashSet::new(),
            detached: None,
            retention: None,
            later: LaterPages::default(),
            retired_prefixes: Vec::new(),
            best: HashSet::new(),
            held: HashSet::new(),
            unicast: Default::default(),
            exporters: [Exporters::Private; 2],
            flowspec: HashSet::new().into_iter(),
            family_keys: HashMap::new(),
            page: None,
            refusals: RefusalCleanup::default(),
            unsettled: HashMap::new(),
            primary: PrimaryTurn::CheckFrom {
                head: None,
                offset: 0,
            },
            page_rows: 0,
            quiet_run_limit: None,
            progress: 0,
        }
    }

    /// A retention that deleted no route, so it ends no client's refusal.
    fn kept_every_route(&self) -> bool {
        self.retention
            .as_ref()
            .is_some_and(|pages| self.retired_prefixes.is_empty() && !pages.source_left_any())
    }

    /// Whether some of the source's prefixes have not been selected yet.
    fn input_pending(&self) -> bool {
        self.detached.is_some() || self.retention.as_ref().is_some_and(|work| !work.done)
    }

    fn hold_later_families(&mut self) {
        if let Some(rib) = &self.detached {
            // The table does not count the two VPN families apart.
            for (family, count) in [
                (EVPN, rib.evpn_len()),
                (VPNV4, rib.vpn_len()),
                (VPNV6, rib.vpn_len()),
            ] {
                if count != 0 {
                    self.family_keys.insert(family, count);
                }
            }
        }
    }

    pub(super) fn holds_family(&self, family: (Afi, Safi)) -> bool {
        self.family_keys.contains_key(&family)
    }

    pub(super) fn family_keys(&self, family: (Afi, Safi)) -> usize {
        self.family_keys.get(&family).copied().unwrap_or(0)
    }

    pub(super) fn peer_batch(&self, after: Option<PeerId>, limit: usize) -> Vec<PeerId> {
        let at = after.map_or(0, |after| self.peers.partition_point(|&peer| peer <= after));
        self.peers[at..].iter().take(limit).copied().collect()
    }

    fn next_page(&mut self, quiet: bool, path_id_max: u32) -> Option<Page> {
        // An arrival waits for the pinned page to reach its entire roster:
        // a plain group page keeps its width whatever the roster, but quiet
        // private and ranked pages narrow as the roster grows. A waiting
        // UPDATE keeps the pressured width.
        // A fenced head cannot run before the departure ends, so only an
        // empty FIFO keeps a seam for an arrival just after the empty
        // observation, even when the wider page could consume the remainder.
        // Another source-input page already guarantees a seam after these keys.
        let seam = !matches!(self.primary, PrimaryTurn::Fenced)
            && self.detached.as_ref().is_none_or(|rib| rib.is_empty())
            && self.retention.as_ref().is_none_or(|work| work.done);
        let private_width =
            (QUIET_PAGE_RECEIVER_KEYS / self.peers.len().max(1)).clamp(1, WIDE_KEYS_PER_PAGE);
        let page_width = |remaining: usize, queued_width: usize, quiet_width: usize| {
            if quiet && seam {
                quiet_width.min(remaining.saturating_sub(1).max(1))
            } else if quiet {
                quiet_width
            } else {
                queued_width
            }
        };
        for (index, keys) in self.unicast.iter_mut().enumerate() {
            if !keys.is_empty() {
                let key_limit = match self.exporters[index] {
                    Exporters::PlainGroups => {
                        page_width(keys.len(), WIDE_KEYS_PER_PAGE, QUIET_GROUP_KEYS_PER_PAGE)
                    }
                    Exporters::Private => page_width(keys.len(), KEYS_PER_PAGE, private_width),
                    Exporters::MixedPlain(private) => {
                        // Do not extend the wait of a head already inspected for
                        // admission. Otherwise charge the whole roster, including
                        // private receivers, before pinning a shared stage.
                        let waiting = matches!(
                            self.primary,
                            PrimaryTurn::CheckFrom { head: Some(_), .. }
                                | PrimaryTurn::AfterBatch { head: Some(_), .. }
                        );
                        // Only groups amortize staging. Limit the private walk
                        // between admissions to one ordinary route chunk, but
                        // never shrink it below one private slice.
                        let width = (RECEIVER_ROWS_PER_POLL / self.peers.len())
                            .min(super::ROUTES_RECEIVED_CHUNK_SIZE / private)
                            .clamp(KEYS_PER_PAGE, WIDE_KEYS_PER_PAGE);
                        // Refusals are retired for the entire outer page in
                        // one unit. Keep that scan on its former key bound.
                        let narrow = width.min(KEYS_PER_PAGE);
                        if self.refusals.looked_up.is_empty() {
                            page_width(keys.len(), if waiting { narrow } else { width }, width)
                        } else {
                            page_width(keys.len(), narrow, narrow)
                        }
                    }
                    Exporters::RankedGroups(groups) => {
                        let width = (QUIET_UNIT_RECEIVER_KEYS / self.peers.len())
                            .min(WIDE_KEYS_PER_PAGE / groups)
                            .max(KEYS_PER_PAGE);
                        page_width(keys.len(), KEYS_PER_PAGE, width)
                    }
                    Exporters::Mixed => page_width(keys.len(), KEYS_PER_PAGE, KEYS_PER_PAGE),
                }
                .min(self.refusals.width(path_id_max));
                let mut page: HashSet<_> =
                    keys.drain(keys.len().saturating_sub(key_limit)..).collect();
                self.page_rows = page.len() * self.peers.len();
                let held = page
                    .extract_if(|prefix| self.held.contains(prefix))
                    .collect();
                let best = page.intersection(&self.best).copied().collect();
                let afi = [Afi::Ipv4, Afi::Ipv6][index];
                return Some(Page::Unicast(Box::new(ReleaseDistribution::for_departure(
                    afi,
                    page,
                    best,
                    held,
                    self.exporters[index],
                ))));
            }
        }
        let width = page_width(self.flowspec.len(), KEYS_PER_PAGE, private_width);
        let keys: HashSet<_> = self.flowspec.by_ref().take(width).collect();
        self.page_rows = keys.len() * self.peers.len();
        (!keys.is_empty()).then_some(Page::FlowSpec { keys, next: 0 })
    }

    /// `input` is the source's table in the manager.
    fn independent_routes(
        &self,
        input: Option<&AdjRibIn>,
        offset: usize,
        peer: PeerId,
        announced: &[Route],
        withdrawn: &[(Prefix, u32)],
    ) -> PrimaryHead {
        if peer == self.source {
            return PrimaryHead::Fenced;
        }
        let rows = announced.len() + withdrawn.len();
        // Nothing to conflict with: a job that only retires outbound tables
        // or delivers `FlowSpec` rules owns no unicast key.
        let input = match &self.retention {
            Some(_) => input,
            None => (self.detached.as_deref()).filter(|rib| !rib.unicast_departed()),
        };
        if self.affected.is_empty() && self.retired_prefixes.is_empty() && input.is_none() {
            return PrimaryHead::Independent(rows);
        }
        let end = (offset + KEYS_PER_PAGE).min(rows);
        for index in offset..end {
            #[cfg(test)]
            super::tests::source_departure::HEAD_KEY_INSPECTIONS
                .set(super::tests::source_departure::HEAD_KEY_INSPECTIONS.get() + 1);
            let prefix = if index < announced.len() {
                &announced[index].prefix
            } else {
                &withdrawn[index - announced.len()].0
            };
            if self.affected.contains(prefix)
                || self.retired_prefixes.binary_search(prefix).is_ok()
                || self
                    .retention
                    .as_ref()
                    .is_some_and(|pages| pages.source_left(prefix))
                || input.is_some_and(|rib| rib.has_departing_prefix(prefix))
            {
                return PrimaryHead::Fenced;
            }
        }
        if end == rows {
            PrimaryHead::Independent(end)
        } else {
            PrimaryHead::CheckFrom(end)
        }
    }

    /// Whether a message of at most one seam's rows commutes with this
    /// departure: another source, and no key the departure still owes.
    pub(super) fn independent(
        &self,
        ribs: &HashMap<PeerId, AdjRibIn>,
        update: &RibUpdate,
        shape: RouteInput,
    ) -> bool {
        let op = operation(update);
        matches!(
            self.classify(ribs.get(&self.source), op, shape, 0),
            PrimaryHead::Independent(_)
        )
    }

    fn classify(
        &self,
        input: Option<&AdjRibIn>,
        op: &RibUpdate,
        shape: RouteInput,
        offset: usize,
    ) -> PrimaryHead {
        let Some((peer, announced, withdrawn)) = shape.unicast_rows(op) else {
            return if self.owns_no_key_of(op, shape) {
                PrimaryHead::Independent(0)
            } else {
                PrimaryHead::Fenced
            };
        };
        self.independent_routes(input, offset, peer, announced, withdrawn)
    }

    /// EVPN and VPN routes of another source pass between any two pages, the
    /// unicast ones included. No EVPN or VPN page is half done then, and no
    /// selection of these families reads the detached table: a key they share
    /// with it is settled early, and its own page changes nothing. Held, one
    /// such UPDATE would hold everything queued behind it as well.
    fn owns_no_key_of(&self, op: &RibUpdate, shape: RouteInput) -> bool {
        let peer = match (shape, op) {
            (RouteInput::Vpn, RibUpdate::VpnRoutesReceived { peer, .. }) => peer,
            (
                RouteInput::Batch {
                    flowspec: false, ..
                },
                RibUpdate::RoutesReceived {
                    peer,
                    announced,
                    withdrawn,
                    ..
                }
                | RibUpdate::WireRoutesReceived(WireRoutesReceived {
                    peer,
                    announced,
                    withdrawn,
                    ..
                }),
            ) if announced.is_empty() && withdrawn.is_empty() => peer,
            _ => return false,
        };
        *peer != self.source
    }
}

impl RibManager {
    pub(super) fn departure_fanout_refusal(
        &self,
        keys: usize,
        ordinary: bool,
    ) -> Option<PacedFallbackCause> {
        if !ordinary {
            Some(PacedFallbackCause::IneligibleShape)
        } else if keys.saturating_mul(self.outbound_peers.len()) <= PACED_DEPARTURE_RECEIVER_KEYS {
            Some(PacedFallbackCause::SmallDeparture)
        } else if self.source_departure.is_some() {
            Some(PacedFallbackCause::SlotBusy)
        } else {
            None
        }
    }

    /// A private receiver that selects its own winner among all candidates,
    /// as the private export walk decides it.
    pub(in crate::manager) fn private_per_client_best(&self, peer: PeerId) -> bool {
        self.peer_per_client_best.contains(&peer)
    }

    /// The private export walk ranks this receiver's candidates by its ORR
    /// vantage when that vantage resolved in the current SPF results.
    pub(in crate::manager) fn orr_vantage_resolved(&self, peer: PeerId) -> bool {
        self.peer_orr_vantage
            .get(&peer)
            .is_some_and(|vantage| self.orr.spf.contains_key(vantage))
    }

    // Membership and capabilities are fenced for the departure. Grouped
    // ranking has its own candidate budget. Private candidate walks do not.
    fn departure_exporters(&self, peers: &[PeerId], afi: Afi) -> Exporters {
        let family = (afi, Safi::Unicast);
        let mut grouped = false;
        let mut private = 0;
        let mut add_path = false;
        // Memberless groups also stage the page.
        let ranked = (self.group_ribs.values())
            .filter(|group| group.per_client_best && group.sendable.contains(&family))
            .count();
        for &peer in peers {
            if !self
                .peer_sendable_families
                .get(&peer)
                .is_some_and(|families| families.contains(&family))
            {
                continue;
            }
            if let Some(gid) = self.grouped_member_of(peer) {
                if !self.group_ribs.contains_key(&gid) {
                    return Exporters::Mixed;
                }
                grouped = true;
            } else {
                if self.private_per_client_best(peer) || self.orr_vantage_resolved(peer) {
                    return Exporters::Mixed;
                }
                private += 1;
                add_path |= self
                    .peer_add_path_send_families
                    .get(&peer)
                    .is_some_and(|families| families.contains(&family));
            }
        }
        match (grouped, private, ranked) {
            (true, 0, 0) => Exporters::PlainGroups,
            (true, 0, _) => Exporters::RankedGroups(ranked),
            (true, _, 0) => Exporters::MixedPlain(private),
            (false, 1.., _) if !add_path => Exporters::Private,
            _ => Exporters::Mixed,
        }
    }

    pub(super) fn start_source_departure(
        &mut self,
        source: PeerId,
        affected: HashSet<Prefix>,
        best: HashSet<Prefix>,
        fs_affected: &HashSet<FlowSpecKey>,
    ) {
        self.install_source_departure(source, affected, best, fs_affected, None);
    }

    /// Mark a retained table stale and re-select it in pages, and promote the
    /// GR-stale rows of `promote` as their pages come.
    pub(super) fn start_paged_retention(
        &mut self,
        source: PeerId,
        mark: Option<RetentionMark>,
        promote: Vec<(Afi, Safi)>,
    ) {
        self.start_retention_pages(source, RetentionPages::new(mark, promote));
    }

    /// Resolve in pages the routes that `source`, connected again, did not
    /// send before its End-of-RIB.
    pub(super) fn start_paged_end_of_rib(&mut self, source: PeerId, sweep: EndOfRibSweep) {
        let owed = (self.ribs.get(&source))
            .is_some_and(|rib| rib.owes_end_of_rib(sweep.family, sweep.gr, sweep.llgr));
        self.start_retention_pages(source, RetentionPages::for_end_of_rib(sweep, owed));
    }

    fn start_retention_pages(&mut self, source: PeerId, pages: RetentionPages) {
        self.make_room_for_releases();
        self.install_source_departure(
            source,
            HashSet::new(),
            HashSet::new(),
            &HashSet::new(),
            Some(SourceInput::Retained(Box::new(pages))),
        );
    }

    /// The few routes of the families without input pages leave in this turn,
    /// but the clients get the `FlowSpec` withdrawals in the first pages. The
    /// other clients' RT-Constrain filters come from their own routes, so the
    /// source's do not change what VPN and EVPN routes they get.
    pub(super) fn start_detached_source_departure(&mut self, source: PeerId, mut rib: AdjRibIn) {
        self.make_room_for_releases();
        let (flowspec, labeled, rtc) = rib.take_unpaged_routes();
        let vpn_lookups = usize::from(rib.vpn_slot_count() != 0)
            * (self.refused_labeled_path_id_max as usize + 1);
        self.with_peer_teardown_readiness(|manager| {
            if !labeled.is_empty() {
                manager.recompute_labeled_keys(&labeled);
            }
            if !rtc.is_empty() {
                manager.recompute_rtc_keys(&rtc);
            }
        });
        self.install_source_departure(
            source,
            HashSet::new(),
            HashSet::new(),
            &flowspec,
            Some(SourceInput::Detached(Box::new(rib))),
        );
        // No page looks up the refusals of the routes that left above, and
        // the VPN lookups have the same limit as the unicast ones.
        if let Some(work) = &mut self.source_departure
            && !work.refusals.looked_up.is_empty()
            && (labeled.len() + rtc.len() != 0
                || work.refusals.looked_up.len() * vpn_lookups
                    > QUIET_PAGE_RECEIVER_KEYS / KEYS_PER_PAGE)
        {
            work.refusals.looked_up.clear();
            work.refusals.uncounted = true;
        }
    }

    /// Whether the live job re-selects a table whose rows turned stale.
    pub(super) fn paging_retention(&self) -> bool {
        self.source_departure
            .as_ref()
            .is_some_and(|work| work.retention.is_some())
    }

    /// Whether the live job still has routes of its source to mark or remove.
    /// One that only delivers does not.
    pub(super) fn paging_source_input(&self) -> bool {
        self.paging_retention()
            || (self.source_departure.as_ref()).is_some_and(|work| work.input_pending())
    }

    fn departure_unicast_keys(
        &mut self,
        affected: &HashSet<Prefix>,
        best: &HashSet<Prefix>,
    ) -> (HashSet<Prefix>, [Vec<Prefix>; 2]) {
        self.invalidate_flowspec_dependencies(affected);
        let _ = self.observe_conditional_advertisement_prefixes(affected.iter());
        let local = self.ribs.get(&LOCAL_PEER);
        let readiness = self.replacement_readiness.clone();
        let checkpoint = || super::replacement_readiness_checkpoint(&readiness, false);
        let mut held = HashSet::new();
        let mut unicast = [Vec::new(), Vec::new()];
        for &key in affected {
            checkpoint();
            if self.selection_deferred(prefix_family(&key))
                && !best.contains(&key)
                && !local.is_some_and(|rib| rib.iter_prefix(&key).any(unicast_deferral_exempt))
            {
                if self.helper_stale_exempt.is_empty() {
                    continue;
                }
                // A frozen winner stays off the group stage. A helper may
                // nevertheless have lost a stale path for this identity.
                held.insert(key);
            }
            unicast[usize::from(matches!(key, Prefix::V6(_)))].push(key);
        }
        let unicast_keys = unicast.iter().map(Vec::len).sum::<usize>();
        if unicast_keys > held.len() {
            self.fib_candidate_changes_tx
                .send_modify(|generation| *generation = generation.wrapping_add(1));
        }
        (held, unicast)
    }

    fn install_source_departure(
        &mut self,
        source: PeerId,
        affected: HashSet<Prefix>,
        best: HashSet<Prefix>,
        fs_affected: &HashSet<FlowSpecKey>,
        input: Option<SourceInput>,
    ) {
        debug_assert!(self.source_departure.is_none());
        let (detached, retention) = input.map_or_else(Default::default, SourceInput::into_parts);
        let (held, unicast) = self.departure_unicast_keys(&affected, &best);
        let readiness = self.replacement_readiness.clone();
        let checkpoint = || super::replacement_readiness_checkpoint(&readiness, false);
        let flowspec = if fs_affected.is_empty() {
            HashSet::new()
        } else {
            self.select_flowspec_departure_keys(fs_affected)
        };
        let mut family_keys = HashMap::new();
        for key in &flowspec {
            checkpoint();
            *family_keys.entry(key.family()).or_default() += 1;
        }
        for keys in &unicast {
            if let Some(key) = keys.first() {
                family_keys.insert(prefix_family(key), keys.len());
            }
        }
        let end_of_rib = retention.as_ref().and_then(|pages| pages.end_of_rib());
        let retained = retention.as_ref().and_then(|_| self.ribs.get(&source));
        if let Some(sweep) = end_of_rib {
            // The source's other family does not change. This one is held
            // even if empty, so that the job completes it.
            let held = retained.map_or(0, |rib| {
                rib.unicast_lens()[usize::from(sweep.family.0 == Afi::Ipv6)]
            });
            family_keys.insert(sweep.family, held);
        } else if let Some(rib) = detached.as_deref().or(retained) {
            for (afi, count) in [Afi::Ipv4, Afi::Ipv6].into_iter().zip(rib.unicast_lens()) {
                if count != 0 {
                    family_keys.insert((afi, Safi::Unicast), count);
                }
            }
        }
        if detached.is_none() && family_keys.is_empty() {
            return;
        }
        // At End-of-RIB the source is back and may get another path to a
        // prefix it no longer announces.
        let absent = end_of_rib.is_none().then_some(source);
        let mut peers: Vec<_> = self
            .outbound_peers
            .keys()
            .copied()
            .filter(|&peer| Some(peer) != absent)
            .collect();
        peers.sort_unstable();
        let exporters = [Afi::Ipv4, Afi::Ipv6].map(|afi| self.departure_exporters(&peers, afi));
        let pages = unicast
            .iter()
            .zip(exporters)
            .map(|(keys, kind)| {
                keys.len().div_ceil(if kind == Exporters::PlainGroups {
                    WIDE_KEYS_PER_PAGE
                } else {
                    KEYS_PER_PAGE
                })
            })
            .sum::<usize>()
            + flowspec.len().div_ceil(KEYS_PER_PAGE);
        let mut work = Box::new(SourceDeparture {
            source,
            after: retention.is_some().then_some(match end_of_rib {
                Some(sweep) => AfterDeparture::EndOfRib(sweep),
                None => AfterDeparture::Retention,
            }),
            peers,
            affected,
            detached,
            private: PrivateTables::default(),
            private_only: false,
            had_input: retention.is_none(),
            retention,
            later: LaterPages::default(),
            retired_prefixes: Vec::new(),
            best,
            held,
            unicast,
            exporters,
            flowspec: flowspec.into_iter(),
            family_keys,
            page: None,
            refusals: self.departure_refusals(absent, fs_affected),
            unsettled: HashMap::new(),
            // With a single key batch, the first safe seam is also the last
            // chance to admit an independent message before all its rows are sent.
            primary: PrimaryTurn::with_head(pages, None, 0),
            page_rows: 0,
            quiet_run_limit: None,
            progress: 0,
        });
        work.hold_later_families();
        self.check_departure_head(&mut work, pages);
        self.source_departure = Some(work);
    }

    fn check_departure_head(&mut self, work: &mut SourceDeparture, pages: usize) {
        // A queued head that cannot commute, such as the next PeerDown, waits
        // for the whole departure. Fence it now so the first page runs quiet.
        self.parked.peek(&mut self.rx);
        if let Some((update, shape)) = self.parked.classified_head() {
            let parked_head = self.parked.head_seq();
            let input = self.ribs.get(&work.source);
            work.primary = match work.classify(input, operation(update), shape, 0) {
                PrimaryHead::Fenced => PrimaryTurn::Fenced,
                PrimaryHead::Independent(next) | PrimaryHead::CheckFrom(next) => {
                    PrimaryTurn::with_head(pages, parked_head, next)
                }
            };
        } else if work.unicast.iter().zip(work.exporters).any(|(keys, kind)| {
            matches!(kind, Exporters::MixedPlain(_))
                && !keys.is_empty()
                && keys.len() <= WIDE_KEYS_PER_PAGE
        }) {
            // With no inspected head, one mixed page can consume several
            // estimated batches. Check for an arrival across the setup yield.
            work.primary = PrimaryTurn::CheckFrom {
                head: None,
                offset: 0,
            };
        }
    }

    /// Nothing admissible waits behind the departure. A fenced FIFO head
    /// cannot run before the departure ends, so wider pages only bring it
    /// forward. A lagging receiver stops the loop, not a pinned page.
    pub(super) fn source_departure_quiet(&self) -> bool {
        let fenced = self
            .source_departure
            .as_ref()
            .is_some_and(|work| matches!(work.primary, PrimaryTurn::Fenced));
        (fenced || self.primary_backlog() == 0) && self.departure_receivers_ready()
    }

    pub(super) fn unicast_departure_open(&self) -> bool {
        self.source_departure
            .as_ref()
            .is_some_and(|work| matches!(work.page, Some(Page::Unicast(_))))
    }

    pub(super) fn departure_loop_ready(&self) -> bool {
        if self.unicast_departure_open() {
            self.departure_receivers_ready()
        } else {
            self.source_departure_quiet()
        }
    }

    fn departure_receivers_ready(&self) -> bool {
        self.dirty_peers.is_empty()
            && self.force_outbound_peers.is_empty()
            && self.owing_peers.is_empty()
            && self.helper_stale_exempt.is_empty()
    }

    /// Whether the live departure has a page in progress.
    pub(super) fn departure_page_open(&self) -> bool {
        self.source_departure
            .as_ref()
            .is_some_and(|work| work.page.is_some())
    }

    pub(super) fn departure_input_page_due(&self) -> bool {
        self.source_departure.as_ref().is_some_and(|work| {
            (work.input_pending() || self.pending_evpn_fanout.is_some())
                && work.page.is_none()
                && work.flowspec.len() == 0
                && work.unicast.iter().all(Vec::is_empty)
        })
    }

    /// EVPN routes in one page of a departure. The keys go to every client in
    /// turn, and each can cost a whole export policy evaluation.
    pub(super) fn evpn_departure_page_rows(&self) -> usize {
        (QUIET_UNIT_RECEIVER_KEYS / self.outbound_peers.len().max(1))
            .clamp(KEYS_PER_PAGE, WIDE_KEYS_PER_PAGE)
            .min(self.retention_page_rows())
    }

    /// VPN routes in one page of a departure. An update group evaluates a key
    /// once for all of its members, and each group evaluates every key.
    pub(super) fn vpn_departure_page_rows(&self) -> usize {
        let mut groups = HashSet::new();
        let grouped = (self.outbound_peers.keys()).all(|&peer| {
            (self.vpn_grouped_member_of(peer)).is_some_and(|gid| {
                groups.insert(gid);
                true
            }) || (self.peer_sendable_families.get(&peer))
                .is_none_or(|families| families.iter().all(|&(_, safi)| safi != Safi::MplsVpn))
        });
        if !grouped {
            return self.evpn_departure_page_rows();
        }
        (QUIET_PAGE_RECEIVER_KEYS / self.outbound_peers.len().max(1))
            .min(QUIET_UNIT_RECEIVER_KEYS / groups.len().max(1))
            .clamp(KEYS_PER_PAGE, super::ROUTES_RECEIVED_CHUNK_SIZE)
            .min(self.retention_page_rows())
    }

    /// Select and send the next page of the source's VPN routes, or of its
    /// EVPN routes once those are gone. An EVPN unit ends between two clients
    /// once it has used [`DELIVERY_UNIT_BUDGET`], and the next one goes on.
    fn advance_departure_later_page(&mut self) {
        let mut vpn = HashSet::new();
        if self.pending_evpn_fanout.is_some() {
            self.advance_evpn_fanout();
        } else {
            let vpn_width = self.vpn_departure_page_rows();
            let width = self.evpn_departure_page_rows();
            let readiness = self.replacement_readiness.clone();
            #[cfg(test)]
            let observer = self.replacement_readiness_test_hook.clone();
            let work = self
                .source_departure
                .as_mut()
                .expect("departure owns the actor");
            let rib = work.detached.as_mut().expect("detached source");
            let vpn_page = rib.vpn_slot_count() != 0;
            let mut visited = 0;
            let mut visit = || {
                visited += 1;
                super::replacement_readiness_checkpoint_at(
                    &readiness,
                    "peer_adj_in_retirement",
                    false,
                );
                #[cfg(test)]
                if let Some(observer) = &observer {
                    observer(if vpn_page {
                        "peer_down_collect_vpn"
                    } else {
                        "peer_down_collect_evpn"
                    });
                }
            };
            let mut evpn = HashSet::new();
            // Remote routers fail over a whole segment or service on a few
            // routes, so these leave first. They stay in the table, and their
            // own page changes nothing.
            if vpn_page {
                match rib.take_vpn_departure_page(
                    &mut work.later.vpn_bucket,
                    QUIET_UNIT_RECEIVER_KEYS,
                    vpn_width.min(work.refusals.width(self.refused_labeled_path_id_max)),
                    &mut visit,
                ) {
                    Some(keys) => vpn = keys,
                    None => rib.free_departure_slots(true, QUIET_UNIT_RECEIVER_KEYS, visit),
                }
            } else if work.later.scan < rib.evpn_slot_count() {
                evpn = rib.evpn_segment_keys(
                    &mut work.later.scan,
                    QUIET_UNIT_RECEIVER_KEYS,
                    width,
                    visit,
                );
            } else {
                match rib.take_evpn_departure_page(
                    &mut work.later.bucket,
                    QUIET_UNIT_RECEIVER_KEYS,
                    width,
                    &mut visit,
                ) {
                    Some(keys) => evpn = keys,
                    None => rib.free_departure_slots(false, QUIET_UNIT_RECEIVER_KEYS, visit),
                }
            }
            work.progress += visited + (vpn.len() + evpn.len()) * work.peers.len();
            if vpn_page {
                self.recompute_and_distribute_vpn(&vpn, None, None);
            } else {
                self.recompute_and_distribute_evpn_paced(&evpn);
            }
            self.source_departure
                .as_mut()
                .expect("departure owns the actor")
                .later
                .page = evpn;
        }
        if self.pending_evpn_fanout.is_some() {
            return;
        }
        let work = self
            .source_departure
            .as_mut()
            .expect("departure owns the actor");
        let delivered = std::mem::take(&mut work.later.page);
        if (work.detached.as_ref())
            .is_some_and(|rib| rib.vpn_slot_count() + rib.evpn_slot_count() == 0)
        {
            work.detached = None;
        }
        if let PrimaryTurn::AfterBatch { head, offset } = work.primary {
            work.primary = PrimaryTurn::CheckFrom { head, offset };
        }
        self.forget_delivered_refusals((delivered.into_iter().map(ExactExportKey::Evpn)).chain(
            (vpn.into_iter()).map(|key| {
                // Each path of a prefix has a key, and the lookup covers
                // every path ID.
                ExactExportKey::Vpn(VpnRibRouteKey { path_id: 0, ..key })
            }),
        ));
    }

    fn select_departure_input_page(&mut self) {
        if self.pending_evpn_fanout.is_some()
            || (self.source_departure.as_ref())
                .and_then(|work| work.detached.as_ref())
                .is_some_and(|rib| {
                    rib.unicast_departed() && rib.vpn_slot_count() + rib.evpn_slot_count() != 0
                })
        {
            self.advance_departure_later_page();
            return;
        }
        let work = self
            .source_departure
            .as_mut()
            .expect("departure owns the actor");
        let readiness = self.replacement_readiness.clone();
        if let Some(mut pages) = work.retention.take() {
            let source = work.source;
            let mut progress = 0;
            let affected = self.retention_page(source, &mut pages, &mut || {
                progress += 1;
                super::replacement_readiness_checkpoint_at(&readiness, "gr_page", false);
            });
            let work = self
                .source_departure
                .as_mut()
                .expect("departure owns the actor");
            work.retention = Some(pages);
            work.progress += progress;
            self.select_departure_page(affected);
            return;
        }
        let multi_path = self.has_unicast_multi_path();
        let candidate_budget = crate::loc_rib::page_candidate_budget();
        let rows = self.retention_page_rows();
        let ribs = &self.ribs;
        let prefix_peers = &self.unicast_prefix_peers;
        let work = self
            .source_departure
            .as_mut()
            .expect("departure owns the actor");
        let rib = work.detached.as_mut().expect("detached source");
        let mut affected = HashSet::new();
        #[cfg(feature = "bench-internals")]
        let retirement = super::bench_support::retirement_begin(|| (rib.len(), 0));
        let done = rib.retire_unicast_departure_page(
            rows,
            candidate_budget,
            &mut affected,
            &mut work.retired_prefixes,
            |prefix| Self::unicast_candidate_count_in(ribs, prefix_peers, prefix, multi_path),
            || {
                work.progress += 1;
                super::replacement_readiness_checkpoint_at(
                    &readiness,
                    "peer_adj_in_retirement",
                    false,
                );
                #[cfg(test)]
                if let Some(observer) = &self.replacement_readiness_test_hook {
                    observer("peer_down_collect_unicast");
                }
            },
        );
        #[cfg(feature = "bench-internals")]
        super::bench_support::retirement_page_end(1, retirement, rib.len(), done);
        #[cfg(feature = "bench-internals")]
        let selected_last_slot = rib.unicast_slots_retired();
        if done && rib.vpn_slot_count() + rib.evpn_slot_count() == 0 {
            work.detached = None;
        }
        self.select_departure_page(affected);
        #[cfg(feature = "bench-internals")]
        if selected_last_slot && let Some(probe) = &self.departure_probe {
            probe.selection_finished(false);
        }
    }

    /// Select one page of the source's prefixes and queue their delivery.
    fn select_departure_page(&mut self, affected: HashSet<Prefix>) {
        let best = self.recompute_best(&affected);
        let (held, unicast) = self.departure_unicast_keys(&affected, &best);
        let work = self
            .source_departure
            .as_mut()
            .expect("departure owns the actor");
        work.affected = affected;
        work.best = best;
        work.held = held;
        work.unicast = unicast;
        if let PrimaryTurn::AfterBatch { head, offset } = work.primary {
            work.primary = PrimaryTurn::CheckFrom { head, offset };
        }
    }

    pub(super) fn attach_private_departure(
        &mut self,
        source: PeerId,
        mut tables: PrivateTables,
        had_input: bool,
    ) {
        // A live job frees rows only after delivery. Otherwise small tables
        // share this poll's retirement allowance, including on GR entry.
        let inline_entries = if self.source_departure.is_some() {
            0
        } else {
            crate::loc_rib::registration_page_rows()
        };
        if tables.visible_entries() <= inline_entries {
            tables.retire_page(self);
        }
        if tables.is_empty() {
            return;
        }
        if let Some(job) = self.source_departure.as_mut() {
            job.private.append(tables).finish(self);
        } else {
            self.source_departure = Some(Box::new(SourceDeparture::private_only(
                source, tables, had_input,
            )));
        }
    }

    pub(super) fn departure_private_page_due(&self) -> bool {
        self.source_departure.as_ref().is_some_and(|work| {
            !work.private.is_empty()
                && !work.input_pending()
                && work.page.is_none()
                && work.unicast.iter().all(Vec::is_empty)
                && work.flowspec.len() == 0
        })
    }

    /// This delivery unit takes the readiness lane without a handoff.
    pub(super) fn limit_quiet_run(&mut self) {
        if let Some(work) = self.source_departure.as_mut() {
            work.quiet_run_limit = Some(DELIVERY_UNIT_BUDGET);
        }
    }

    /// The limit that the last unit sets for the quiet run.
    pub(super) fn take_quiet_run_limit(&mut self) -> Option<std::time::Duration> {
        self.source_departure
            .as_mut()
            .and_then(|work| work.quiet_run_limit.take())
    }

    pub(super) fn advance_source_departure(&mut self) {
        if self.departure_input_page_due() {
            let started = std::time::Instant::now();
            self.with_peer_teardown_page_readiness(Self::select_departure_input_page);
            self.metrics
                .observe_rib_actor_work(RibActorWorkUnit::SourceDepartureInput, started.elapsed());
            return;
        }
        // Check again at every unit, including inside a pinned page.
        let quiet = self.source_departure_quiet();
        #[cfg(test)]
        if quiet {
            super::tests::source_departure::after_empty_fifo();
        }
        let work = self
            .source_departure
            .as_mut()
            .expect("departure owns the actor");
        let page = work.page.take().or_else(|| {
            let page = work.next_page(quiet, self.refused_path_id_max);
            #[cfg(test)]
            if page.is_some() {
                DEPARTURE_PAGES.set(DEPARTURE_PAGES.get() + 1);
                PAGE_IN_PROGRESS.set(true);
            }
            page
        });
        let Some(mut page) = page else {
            if !work.private.is_empty() {
                let started = std::time::Instant::now();
                let mut tables = std::mem::take(&mut work.private);
                let retired = tables.retire_page(self);
                self.metrics.observe_rib_actor_work(
                    RibActorWorkUnit::SourceDeparturePrivate,
                    started.elapsed(),
                );
                let work = self.source_departure.as_mut().expect("active departure");
                work.private = tables;
                work.progress += retired;
                if let PrimaryTurn::AfterBatch { head, offset } = work.primary {
                    work.primary = PrimaryTurn::CheckFrom { head, offset };
                }
                return;
            }
            let (source, private_only, had_input) =
                (work.source, work.private_only, work.had_input);
            if self.prune_departure_refusals() {
                return;
            }
            let work = self.source_departure.as_mut().expect("active departure");
            let after = work.after.take();
            let unsettled = std::mem::take(&mut work.unsettled);
            self.source_departure = None;
            self.unsettle_all(unsettled);
            // The last admitted export can release the final strong reference
            // to a departed route's attributes. Use the same retirement owner
            // as synchronous teardown once the rejection proofs are consumed.
            if private_only {
                // A sweep during the job kept sets that only its detached
                // rows still held. Leave them to the next deadline sweep.
                if self.attr_intern.gc_round_active() {
                    self.attr_intern_gc_displaced = self.attr_intern_gc_displaced.max(1);
                }
                self.arm_attr_gc();
            } else {
                super::with_executor_handoff(|| {
                    self.with_replacement_readiness(|manager| {
                        manager.begin_peer_attribute_gc_round();
                    });
                });
            }
            self.end_source_departure(source, after);
            if had_input {
                super::slice_timing::source_departure_finished(source);
            }
            return;
        };
        let done = match &mut page {
            Page::Unicast(pass) => self.advance_departure_unicast(pass, quiet),
            Page::FlowSpec { keys, next } => {
                let members = if quiet {
                    quiet_delivery_members(keys.len()).max(MEMBERS_PER_PAGE)
                } else {
                    MEMBERS_PER_PAGE.min(RECEIVER_ROWS_PER_POLL / keys.len())
                };
                let end = (*next + members).min(work.peers.len());
                let peers = work.peers[*next..end].to_vec();
                let last = end == work.peers.len();
                let visited = self.distribute_flowspec_departure_page(keys, &peers, last);
                *next += visited;
                last && visited == peers.len()
            }
        };
        let work = self
            .source_departure
            .as_mut()
            .expect("departure remains live through publication");
        if !done {
            work.page = Some(page);
            return;
        }
        work.progress += std::mem::take(&mut work.page_rows);
        if let PrimaryTurn::AfterBatch { head, offset } = work.primary {
            work.primary = PrimaryTurn::CheckFrom { head, offset };
        }
        self.forget_page_refusals(&page);
    }

    fn advance_departure_unicast(&mut self, pass: &mut ReleaseDistribution, quiet: bool) -> bool {
        // Corrections, restoration and delivery can each spend the entire
        // pressured receiver budget. Do not stack two walks.
        let stop = !quiet && pass.walks_members();
        let done = self.poll_unicast_release_distribution(pass, quiet);
        if stop {
            self.source_departure
                .as_mut()
                .expect("active departure")
                .quiet_run_limit = Some(std::time::Duration::ZERO);
        }
        done
    }

    fn end_source_departure(&mut self, source: PeerId, after: Option<AfterDeparture>) {
        self.finish_source_departure_markers();
        if let Some(after) = after {
            after.finish(self, source);
        }
        // The hold may have waited only for these pages.
        self.settle_selection_sessions();
    }

    /// Choose the clients whose refusals the pages look up. `absent` is a
    /// source that receives nothing.
    fn departure_refusals(
        &self,
        absent: Option<PeerId>,
        rules: &HashSet<FlowSpecKey>,
    ) -> RefusalCleanup {
        let path_id_max = self.refused_path_id_max;
        let mut looked_up: Vec<_> = (self.peer_unexportable.iter())
            .filter(|&(&peer, keys)| {
                Some(peer) != absent && keys.len() > super::ROUTES_RECEIVED_CHUNK_SIZE
            })
            .map(|(&peer, _)| peer)
            .collect();
        // Pages skip the prefixes of a selection hold and the FlowSpec rules
        // whose winner does not change, such as one that had none.
        let lost = !looked_up.is_empty()
            && (self.selection_deferred_any()
                || !rules.is_empty()
                || looked_up.len() * (path_id_max as usize + 1)
                    > QUIET_PAGE_RECEIVER_KEYS / KEYS_PER_PAGE);
        if lost {
            looked_up.clear();
        }
        RefusalCleanup {
            looked_up,
            uncounted: lost,
            others: None,
        }
    }

    fn forget_page_refusals(&mut self, page: &Page) {
        #[cfg(test)]
        PAGE_IN_PROGRESS.set(false);
        if let Page::Unicast(delivered) = page {
            self.forget_delivered_refusals(
                (delivered.prefixes.iter()).map(|&prefix| ExactExportKey::Unicast(prefix, 0)),
            );
        }
    }

    /// Forget what clients with many refusals were refused of a delivered
    /// page's `keys` that have no route left. Until its delivery a refusal
    /// is what suppresses a withdrawal the client must not get.
    fn forget_delivered_refusals(&mut self, keys: impl Iterator<Item = ExactExportKey>) {
        let work = self.source_departure.as_mut().expect("active departure");
        if work.refusals.looked_up.is_empty() || work.kept_every_route() {
            return;
        }
        // However fast this unit is, it ends the quiet run.
        work.quiet_run_limit = Some(std::time::Duration::ZERO);
        let clients = std::mem::take(&mut work.refusals.looked_up);
        let unicast_max = self.refused_path_id_max;
        let vpn_max = self.refused_labeled_path_id_max;
        let looked_up = self.with_replacement_readiness(|manager| {
            let readiness = manager.replacement_readiness.clone();
            let mut checkpoint = || {
                super::replacement_readiness_checkpoint_at(
                    &readiness,
                    "exact_rejection_retirement",
                    false,
                );
            };
            let mut gone: HashSet<_> = keys.collect();
            gone.retain(|key| {
                checkpoint();
                !manager.exact_export_nlri_is_live(key, &mut checkpoint)
            });
            // An UPDATE can have raised the highest path ID since the job
            // chose these clients or since the page got its width.
            let path_id_max = match gone.iter().next() {
                Some(ExactExportKey::Unicast(..)) => unicast_max,
                Some(ExactExportKey::Vpn(_)) => vpn_max,
                _ => 0,
            };
            if gone.len().max(KEYS_PER_PAGE) * clients.len() * (path_id_max as usize + 1)
                > QUIET_PAGE_RECEIVER_KEYS
            {
                return false;
            }
            for &peer in &clients {
                let mut forget = |key| {
                    checkpoint();
                    if (manager.peer_unexportable.get(&peer))
                        .is_some_and(|refusals| refusals.contains(&key))
                        && !manager.peer_owes_proofless_grouped_withdrawal(peer, &key)
                    {
                        manager.set_exact_export_rejection(peer, key, false);
                    }
                };
                for key in &gone {
                    match key {
                        &ExactExportKey::Unicast(prefix, _) => (0..=unicast_max)
                            .for_each(|id| forget(ExactExportKey::Unicast(prefix, id))),
                        ExactExportKey::Vpn(key) => (0..=vpn_max).for_each(|path_id| {
                            forget(ExactExportKey::Vpn(VpnRibRouteKey {
                                path_id,
                                ..key.clone()
                            }));
                        }),
                        _ => forget(key.clone()),
                    }
                }
            }
            true
        });
        let work = self.source_departure.as_mut().expect("active departure");
        if looked_up {
            work.refusals.looked_up = clients;
        } else {
            work.refusals.uncounted = true;
        }
    }

    /// Prune the refusals of the next clients that no page looked up. Returns
    /// whether clients are left for another turn.
    fn prune_departure_refusals(&mut self) -> bool {
        let work = self.source_departure.as_mut().expect("active departure");
        if work.private_only || work.kept_every_route() {
            return false;
        }
        if std::mem::take(&mut work.refusals.uncounted) {
            let source = work.source;
            self.note_paced_fallback(
                PacedJob::SourceDeparture,
                PacedFallbackCause::IneligibleShape,
                source,
            );
        }
        let work = self.source_departure.as_mut().expect("active departure");
        // However fast this unit is, it ends the quiet run.
        work.quiet_run_limit = Some(std::time::Duration::ZERO);
        let RefusalCleanup {
            looked_up, others, ..
        } = &mut work.refusals;
        let unpruned = others.get_or_insert_with(|| {
            (self.peer_unexportable.keys().copied())
                .filter(|peer| !looked_up.contains(peer))
                .collect()
        });
        let mut entries = 0;
        let mut overlay = HashMap::new();
        while entries < super::ROUTES_RECEIVED_CHUNK_SIZE
            && let Some(peer) = unpruned.pop()
        {
            if let Some(keys) = self.peer_unexportable.remove(&peer) {
                entries += keys.len();
                overlay.insert(peer, keys);
            }
        }
        let more = !unpruned.is_empty();
        work.progress += entries;
        if more && let PrimaryTurn::AfterBatch { head, offset } = work.primary {
            work.primary = PrimaryTurn::CheckFrom { head, offset };
        }
        super::with_executor_handoff(|| {
            self.with_replacement_readiness(|manager| manager.prune_client_rejections(overlay));
        });
        more
    }

    /// Run one departure unit or one primary dispatch. Returns `false` when
    /// the turn applied primary work, which ends a quiet run of units.
    ///
    /// `first` says this is the first unit of its actor poll. A parked UPDATE
    /// passes the head only then, so the read-ahead that finds it and its
    /// dispatch never follow departure units in one poll.
    pub(super) fn poll_source_departure_unit(&mut self, first: bool) -> bool {
        // An admitted UPDATE must apply through its final route chunk before
        // another batch can stage. A noncommuting FIFO head stays in place.
        if !self.pending_route_batches.is_empty() {
            debug_assert!(
                self.source_departure
                    .as_ref()
                    .is_some_and(|work| work.page.is_none())
            );
            self.traced_route_chunk();
            if self.source_departure.is_some() {
                self.advance_first_group_build_during_departure();
            }
            return false;
        }
        if self
            .source_departure
            .as_ref()
            .is_some_and(|work| work.after.is_some())
        {
            if self.can_observe_page_cutoff() {
                let deadlines = self.protocol_deadlines();
                self.observe_page_cutoffs(deadlines, tokio::time::Instant::now());
            }
            if self.stale_expiry.is_some() || self.expiry_cutoffs.any_exhausted() {
                // This source's disjointness proof does not cover another
                // peer (or another timer) at the same drained cutoff.
                self.advance_departure_retirement_page();
                return true;
            }
        }
        // The clients that this EVPN page has not reached come before input.
        if self.pending_evpn_fanout.is_some() {
            self.advance_departure_retirement_page();
            return true;
        }
        let work = self
            .source_departure
            .as_mut()
            .expect("departure owns the actor");
        if let PrimaryTurn::CheckFrom { head, offset } = work.primary {
            work.primary = PrimaryTurn::AfterBatch {
                head: None,
                offset: 0,
            };
            debug_assert!(work.page.is_none());
            self.parked.peek(&mut self.rx);
            let current_head = self.parked.head_seq();
            if let Some(head) = head {
                debug_assert_eq!(
                    current_head,
                    Some(head),
                    "departure offset belongs to a different parked head"
                );
            }
            if let Some((update, shape)) = self.parked.classified_head() {
                let head = self.parked.head_seq();
                let input = self.ribs.get(&work.source);
                match work.classify(input, operation(update), shape, offset) {
                    PrimaryHead::CheckFrom(offset) => {
                        work.primary = PrimaryTurn::CheckFrom { head, offset };
                        return false;
                    }
                    PrimaryHead::Fenced => work.primary = PrimaryTurn::Fenced,
                    PrimaryHead::Independent(end) => {
                        // A disjoint route stays at the FIFO head if a writer or replay holds it.
                        work.primary = PrimaryTurn::AfterBatch { head, offset: end };
                        if let Some(update) = self.try_recv_primary() {
                            self.source_departure
                                .as_mut()
                                .expect("live departure")
                                .primary = PrimaryTurn::AfterBatch {
                                head: None,
                                offset: 0,
                            };
                            self.handle_update(update);
                            return false;
                        }
                    }
                }
            }
        }
        // A key-page seam after enough of the departure's own work: one
        // parked UPDATE may pass a head that waits for the whole departure,
        // such as the next session end.
        let seam = self
            .source_departure
            .as_ref()
            .is_some_and(|work| work.page.is_none() && work.progress >= RECEIVER_ROWS_PER_POLL);
        if seam && !first {
            // Later in a poll the seam only ends the run of units, when
            // something is queued behind the head: the next poll opens here.
            if self.primary_backlog() > 1 {
                return false;
            }
        } else if seam {
            use rustbgpd_telemetry::metrics::RibInboundOvertakeSeam::Departure;
            match self.take_overtake(Departure) {
                Overtake::Admit(update) => {
                    if let Some(work) = self.source_departure.as_mut() {
                        work.progress = 0;
                    }
                    self.handle_update(*update);
                    return false;
                }
                // The read-ahead hashed rows: no departure unit joins it.
                Overtake::Read => return false,
                Overtake::Keep => {}
            }
        }
        self.advance_departure_retirement_page();
        true
    }

    /// Advance one retirement page and, if it was a retirement page, give the
    /// active first-group build one private discovery or repair page. The
    /// build never registers, publishes, or starts a replay through this seam.
    fn advance_departure_retirement_page(&mut self) {
        let retirement_page = self.departure_input_page_due() || self.departure_private_page_due();
        self.advance_source_departure();
        if retirement_page && self.source_departure.is_some() {
            self.advance_first_group_build_during_departure();
        }
    }
}

#[cfg(test)]
impl SourceDeparture {
    pub(super) fn whole_table(&self) -> bool {
        self.retention.is_none() && self.had_input
    }
}

#[cfg(test)]
impl RibManager {
    /// One departure unit or primary dispatch at the start of a poll.
    pub(super) fn poll_source_departure_turn(&mut self) -> bool {
        self.poll_source_departure_unit(true)
    }

    pub(super) fn left_prefix_capacity(&self) -> usize {
        self.source_departure
            .as_ref()
            .and_then(|work| work.retention.as_ref())
            .map_or(0, |pages| pages.left_capacity())
    }

    pub(super) fn retired_source_prefixes(&self) -> usize {
        self.source_departure
            .as_ref()
            .map_or(0, |work| work.retired_prefixes.len())
    }

    /// Whether the open page restored RS counts for a member page that has
    /// not yet received its emission.
    pub(super) fn departure_rs_restore_pinned(&self) -> bool {
        self.source_departure
            .as_ref()
            .and_then(|work| work.page.as_ref())
            .is_some_and(|page| matches!(page, Page::Unicast(pass) if pass.rs_restore_pinned()))
    }
}

#[cfg(test)]
thread_local! {
    static RECEIVER_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static DEPARTURE_PAGES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PAGE_IN_PROGRESS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FLOWSPEC_WITHDRAWAL_WORK: std::cell::Cell<(usize, usize, usize)> =
        const { std::cell::Cell::new((0, 0, 0)) };
}

#[cfg(test)]
pub(super) fn count_flowspec_withdrawal(clones: usize, probes: usize, removals: usize) {
    let (staged, lookups, removed) = FLOWSPEC_WITHDRAWAL_WORK.get();
    FLOWSPEC_WITHDRAWAL_WORK.set((staged + clones, lookups + probes, removed + removals));
}

#[cfg(test)]
pub(super) fn take_flowspec_withdrawal_work() -> (usize, usize, usize) {
    FLOWSPEC_WITHDRAWAL_WORK.take()
}

#[cfg(test)]
pub(super) fn inspect_receiver_row() {
    RECEIVER_ROWS.set(RECEIVER_ROWS.get() + 1);
    if let Some((now, costs)) = QUIET_CLOCK.get() {
        QUIET_CLOCK.set(Some((now + ROW_COST.get(), costs)));
    }
}

#[cfg(test)]
pub(super) fn take_receiver_rows() -> usize {
    RECEIVER_ROWS.replace(0)
}

/// Key pages departures have opened on this thread since the last call.
#[cfg(test)]
pub(super) fn take_departure_pages() -> usize {
    DEPARTURE_PAGES.replace(0)
}

/// Whether a departure on this thread has begun a key page and not ended it,
/// also in the middle of a turn.
#[cfg(test)]
pub(super) fn departure_page_in_progress() -> bool {
    PAGE_IN_PROGRESS.get()
}

#[cfg(test)]
mod turn_tests {
    use super::*;
    use rustbgpd_telemetry::BgpMetrics;
    use std::net::Ipv4Addr;
    use tokio::sync::mpsc;

    fn departing() -> (mpsc::Sender<RibUpdate>, RibManager) {
        let (tx, rx) = mpsc::channel(4);
        let mut manager = RibManager::new(rx, mpsc::channel(1).1, None, None, BgpMetrics::new());
        let prefix = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(Ipv4Addr::LOCALHOST, 32));
        manager.start_source_departure(
            PeerId::from_addr(Ipv4Addr::LOCALHOST.into()),
            HashSet::from([prefix]),
            HashSet::new(),
            &HashSet::new(),
        );
        // Selection and receiver delivery can take separate turns.
        manager.advance_source_departure();
        while manager.source_departure.as_ref().unwrap().page.is_some() {
            manager.advance_source_departure();
        }
        (tx, manager)
    }

    #[test]
    fn mixed_page_count_preserves_the_soak_width_and_the_large_roster_floor() {
        for (roster, private, expected) in [(26_u32, 4, 4), (1_600, 1, 64), (1_600, 1_599, 64)] {
            let (_tx, mut manager) = departing();
            let work = manager.source_departure.as_mut().unwrap();
            work.peers = (0..roster)
                .map(|n| PeerId::from_addr(Ipv4Addr::from(0x0a00_0000 + n).into()))
                .collect();
            work.exporters[0] = Exporters::MixedPlain(private);
            work.unicast[0] = (0..1_024_u32)
                .map(|n| Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(Ipv4Addr::from(n), 32)))
                .collect();
            let mut pages = 0;
            while let Some(Page::Unicast(_)) = work.next_page(false, 0) {
                pages += 1;
            }
            assert_eq!(pages, expected, "{roster} receivers, {private} private");
        }
    }

    #[test]
    fn a_later_unit_yields_only_with_work_behind_the_fenced_head() {
        for (progress, queued, yields) in [
            (RECEIVER_ROWS_PER_POLL - 1, 2, false),
            (RECEIVER_ROWS_PER_POLL, 1, false),
            (RECEIVER_ROWS_PER_POLL, 2, true),
        ] {
            let (tx, mut manager) = departing();
            for n in 1..=queued {
                tx.try_send(RibUpdate::PeerDown {
                    peer: PeerId::from_addr(Ipv4Addr::new(192, 0, 2, n).into()),
                    session_id: 0,
                })
                .unwrap();
            }
            let work = manager.source_departure.as_mut().unwrap();
            work.primary = PrimaryTurn::Fenced;
            work.progress = progress;
            assert_eq!(!manager.poll_source_departure_unit(false), yields);
            assert_eq!(manager.source_departure.is_some(), yields);
        }
    }

    #[test]
    fn a_full_refusal_page_gives_the_next_update_a_turn() {
        let (_tx, mut manager) = departing();
        for n in [1, 2] {
            let peer = PeerId::from_addr(Ipv4Addr::new(192, 0, 2, n).into());
            for i in 0..super::super::ROUTES_RECEIVED_CHUNK_SIZE {
                let addr = Ipv4Addr::from(u32::try_from(i).unwrap());
                let prefix = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(addr, 32));
                manager.set_exact_export_rejection(peer, ExactExportKey::Unicast(prefix, 0), true);
            }
        }
        assert!(manager.poll_source_departure_turn());
        assert_eq!(manager.peer_unexportable.len(), 1);
        let work = manager.source_departure.as_ref().unwrap();
        assert!(matches!(work.primary, PrimaryTurn::CheckFrom { .. }));
        assert!(manager.poll_source_departure_turn());
        assert!(manager.peer_unexportable.is_empty());
        assert!(manager.source_departure.is_none());
    }
}
