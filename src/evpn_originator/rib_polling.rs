use super::{
    Arc, BTreeMap, BTreeSet, BgpMetrics, EthernetSegmentIdentifier, EvpnInstanceId,
    EvpnInstanceTable, EvpnRibRoute, EvpnRoute, EvpnRouteEvent, EvpnRouteKey, IpAddr, MacAddress,
    OriginatedLocalMacCounts, OriginatorState, PathAttribute, ProjectedEvpnRoute, RemoteMacIpView,
    RemoteMacIpViewMap, RemoteMacView, RemoteMacViewMap, RibQueryError, RibUpdate, broadcast, mpsc,
    oneshot, project_evpn_routes, warn,
};
use crate::evpn_originator::duplicate_mac::{
    remote_route_processing_suppressed, suppress_local_originations_for_mac,
};
use rustbgpd_evpn::is_same_segment_peer;

type MacWinnerKey = (EvpnInstanceId, MacAddress, IpAddr, Option<u32>);

/// Subscribe to the RIB's EVPN route-event broadcast. Returns `None`
/// if the RIB channel is full / closed or if the reply was dropped —
/// the originator's 5 s poll backstop covers both cases.
pub(super) async fn subscribe_evpn_events(
    rib_tx: &mpsc::Sender<RibUpdate>,
) -> Option<broadcast::Receiver<Arc<EvpnRouteEvent>>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    rib_tx
        .send(RibUpdate::SubscribeEvpnRouteEvents { reply: reply_tx })
        .await
        .ok()?;
    reply_rx.await.ok()
}

/// Receive next event, or park forever if we never got a subscription
/// (poll-only mode). Parking on `pending` lets the surrounding
/// `tokio::select!` continue to service the other arms.
pub(super) async fn recv_evpn_event(
    rx: &mut Option<broadcast::Receiver<Arc<EvpnRouteEvent>>>,
) -> Result<Arc<EvpnRouteEvent>, broadcast::error::RecvError> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct ReadyEvpnEventDrain {
    /// Ready events consumed from the broadcast receiver after the triggering
    /// event. The triggering event itself is not included.
    pub(super) drained_events: usize,
    /// Whether the ready backlog includes a Type 2 invalidation.
    pub(super) requires_repoll: bool,
    /// Number of lagged events reported while draining.
    pub(super) lagged_events: u64,
    /// Whether the broadcast channel closed while draining.
    pub(super) closed: bool,
}

pub(super) fn evpn_event_requires_repoll(event: &EvpnRouteEvent) -> bool {
    matches!(event.key, EvpnRouteKey::MacIp { .. })
}

pub(super) fn drain_ready_evpn_events(
    rx: &mut broadcast::Receiver<Arc<EvpnRouteEvent>>,
) -> ReadyEvpnEventDrain {
    let mut drain = ReadyEvpnEventDrain::default();
    // Consume the backlog present at entry. Chasing an indefinitely replenished
    // stream would prevent both the authoritative query and local observations.
    let mut remaining = rx.len();
    while remaining > 0 {
        match rx.try_recv() {
            Ok(event) => {
                drain.requires_repoll |= evpn_event_requires_repoll(&event);
                drain.drained_events += 1;
                remaining -= 1;
            }
            Err(broadcast::error::TryRecvError::Empty) => break,
            Err(broadcast::error::TryRecvError::Lagged(skipped)) => {
                drain.lagged_events = drain.lagged_events.saturating_add(skipped);
                remaining =
                    remaining.saturating_sub(usize::try_from(skipped).unwrap_or(usize::MAX));
            }
            Err(broadcast::error::TryRecvError::Closed) => {
                drain.closed = true;
                break;
            }
        }
    }
    drain
}

/// Apply originator actions caused by a remote route change.
///
/// RFC 7432 §15.1 counts MAC moves that a PE "detects ... via local
/// learning". A remote announcement or withdrawal on its own makes us
/// withdraw or re-advertise, but it is not a locally detected move, so it
/// never feeds the duplicate-MAC detector. Otherwise a peer could announce
/// and withdraw a MAC we own until the detector quarantined it, which
/// withdraws our route and filters remote FDB programming for the
/// recovery period.
#[expect(
    clippy::too_many_arguments,
    reason = "RIB writes need the originator state and every actor output"
)]
async fn apply_remote_driven_actions(
    actions: Vec<rustbgpd_evpn::OriginationAction>,
    vni: EvpnInstanceId,
    mac: MacAddress,
    state: &mut OriginatorState,
    inst: &rustbgpd_evpn::EvpnInstance,
    rib_tx: &mpsc::Sender<RibUpdate>,
    metrics: &BgpMetrics,
    originated_local_mac_counts: &OriginatedLocalMacCounts,
    vni_to_esi: &BTreeMap<EvpnInstanceId, EthernetSegmentIdentifier>,
) {
    let actions = state.prepare_peer_sync_actions(vni, mac, actions);
    super::rib_write::apply_actions(
        &mut state.pending_rib_ops,
        actions,
        inst,
        rib_tx,
        metrics,
        originated_local_mac_counts,
        vni_to_esi,
    )
    .await;
}

/// Re-poll the RIB, build fresh contender views (both MAC-only and
/// MAC+IP), diff against the cached state, and fire
/// `on_remote_changed` / `on_remote_ip_changed` for any tracked
/// `(MAC)` or `(MAC, IP)` whose view changed.
#[expect(
    clippy::too_many_lines,
    reason = "MAC-only and MAC-plus-IP diffs remain adjacent to preserve symmetry"
)]
pub(super) async fn repoll_rib(
    instances: &EvpnInstanceTable,
    rib_tx: &mpsc::Sender<RibUpdate>,
    state: &mut OriginatorState,
    metrics: &BgpMetrics,
    originated_local_mac_counts: &OriginatedLocalMacCounts,
    vni_to_esi: &std::collections::BTreeMap<EvpnInstanceId, EthernetSegmentIdentifier>,
) -> Result<(), RibQueryError> {
    state.remote_snapshot_ready = false;
    let routes = query_evpn_routes(rib_tx).await?;
    let peer_sync_sequences = build_peer_sync_sequences(instances, &routes, vni_to_esi);
    let peer_sync_changed: Vec<_> = peer_sync_sequences
        .iter()
        .filter_map(|(key, sequence)| {
            (state.peer_sync_sequences.get(key) != Some(sequence)).then_some(*key)
        })
        .collect();
    state.peer_sync_sequences = peer_sync_sequences;
    let (new_mac_view, new_mac_ip_view) = build_remote_views(instances, &routes, vni_to_esi);
    // The MAC view already selects the highest sequence across the admitted
    // MAC-only and MAC/IP siblings. Index owners by IP once per snapshot so a
    // local binding activation only visits the owners of that IP (RFC 9721 §6.6).
    state.remote_ip_owners.clear();
    for &(vni, mac, ip) in new_mac_ip_view.keys() {
        if let Some(view) = new_mac_view.get(&(vni, mac)) {
            state
                .remote_ip_owners
                .entry((vni, ip))
                .or_default()
                .insert(mac, view.mobility_sequence.unwrap_or(0));
        }
    }
    let mut suppressed_remote_diffs: BTreeSet<(EvpnInstanceId, MacAddress)> = BTreeSet::new();
    // RFC 7432 §15 decisions for every MAC-only and MAC/IP route of a MAC
    // are staged here first, and peer-sync sequences are adopted only
    // once all of that MAC's contenders reflect this snapshot. Adopting
    // after the first changed binding would weigh a sibling binding
    // against its stale contender: it could be re-advertised and then
    // withdrawn again by its own diff in the same poll.
    let mut staged: BTreeMap<(EvpnInstanceId, MacAddress), Vec<rustbgpd_evpn::OriginationAction>> =
        BTreeMap::new();

    // --- MAC-only contender diff ---
    let mut mac_affected: Vec<(EvpnInstanceId, MacAddress)> = Vec::new();
    for k in new_mac_view.keys() {
        if state.remote_mac_view.get(k) != new_mac_view.get(k) {
            mac_affected.push(*k);
        }
    }
    for k in state.remote_mac_view.keys() {
        if !new_mac_view.contains_key(k) {
            mac_affected.push(*k);
        }
    }
    for (vni, mac) in mac_affected {
        let Some(inst) = instances.get(vni) else {
            continue;
        };
        if remote_route_processing_suppressed(state, vni, mac) {
            suppressed_remote_diffs.insert((vni, mac));
            continue;
        }
        let actions = {
            let view = new_mac_view.get(&(vni, mac));
            let Some(orig) = state.mac_originators.get_mut(&vni) else {
                continue;
            };
            orig.on_remote_changed(mac, view, inst.local_vtep_ip)
        };
        if !actions.is_empty() {
            staged.entry((vni, mac)).or_default().extend(actions);
        }
    }

    // --- MAC+IP contender diff ---
    let mut mac_ip_affected: Vec<(EvpnInstanceId, MacAddress, IpAddr)> = Vec::new();
    for k in new_mac_ip_view.keys() {
        if state.remote_mac_ip_view.get(k) != new_mac_ip_view.get(k) {
            mac_ip_affected.push(*k);
        }
    }
    for k in state.remote_mac_ip_view.keys() {
        if !new_mac_ip_view.contains_key(k) {
            mac_ip_affected.push(*k);
        }
    }
    for (vni, mac, ip) in mac_ip_affected {
        let Some(inst) = instances.get(vni) else {
            continue;
        };
        if remote_route_processing_suppressed(state, vni, mac) {
            suppressed_remote_diffs.insert((vni, mac));
            continue;
        }
        let actions = {
            let view = new_mac_ip_view.get(&(vni, mac, ip));
            let Some(orig) = state.mac_ip_originators.get_mut(&vni) else {
                continue;
            };
            orig.on_remote_ip_changed(mac, ip, view, inst.local_vtep_ip)
        };
        if !actions.is_empty() {
            staged.entry((vni, mac)).or_default().extend(actions);
        }
    }

    for (vni, mac) in suppressed_remote_diffs {
        let Some(inst) = instances.get(vni) else {
            continue;
        };
        suppress_local_originations_for_mac(
            vni,
            mac,
            state,
            inst,
            None,
            rib_tx,
            metrics,
            originated_local_mac_counts,
            vni_to_esi,
        )
        .await;
    }

    super::duplicate_ip::observe_remote(&new_mac_ip_view, state, instances, metrics);
    for (vni, mac) in peer_sync_changed {
        if !remote_route_processing_suppressed(state, vni, mac) {
            staged.entry((vni, mac)).or_default();
        }
    }
    for ((vni, mac), actions) in staged {
        let Some(inst) = instances.get(vni) else {
            continue;
        };
        apply_remote_driven_actions(
            actions,
            vni,
            mac,
            state,
            inst,
            rib_tx,
            metrics,
            originated_local_mac_counts,
            vni_to_esi,
        )
        .await;
    }

    state.remote_mac_view = new_mac_view;
    state.remote_mac_ip_view = new_mac_ip_view;
    state.remote_snapshot_ready = true;
    Ok(())
}

/// React to a push-notified EVPN best-path change.
///
/// Each [`EvpnRouteEvent`] is keyed by the full [`EvpnRouteKey`]
/// (which includes RD), but the originator's `remote_view` is keyed
/// by `(VNI, MAC)`. The two key spaces are not 1:1 — multiple
/// PEs may advertise the same `(VNI, MAC)` under their own RDs (RFC
/// 7432 §7.9.5), and `crates/evpn::project_evpn_routes` picks the
/// per-`(VNI, MAC)` winner across **all** of them by mobility
/// sequence + next-hop. Applying a single event as a delta would
/// silently get this wrong:
///
///   - PE-A advertises seq=10, PE-B advertises seq=1 under another
///     RD. A PE-B Added event would overwrite the cached view with
///     the worse candidate.
///   - PE-B is the projected winner and PE-A withdraws. A PE-A
///     Withdrawn event would clear the cached view even though
///     PE-B's path still wins.
///
/// The conservative fix is to use the event purely as a wakeup
/// signal: any Type 2 event triggers a full [`repoll_rib`], which
/// re-runs the projection from scratch and converges on the right
/// answer without the originator trying to reimplement projection
/// state. This still meets the Gate 7c sub-second goal — the event
/// fires synchronously off `recompute_and_distribute_evpn`, well
/// inside the previous 5 s `poll_tick` window — at the cost of one
/// `QueryEvpnRoutes` round-trip per Type 2 event.
///
/// A future optimization can cache `BTreeMap<EvpnRouteKey,
/// RemoteMacView>` and recompute the projected `(VNI, MAC)` winner
/// from that cache on each event without a RIB query, but that
/// reimplements projection state and is deferred until measured to
/// matter.
///
/// Non-Type-2 events return early — the originator does not react
/// to Type 1/3/4/5 best-path changes today.
#[cfg(test)]
pub(super) async fn handle_evpn_event(
    event: &EvpnRouteEvent,
    instances: &EvpnInstanceTable,
    state: &mut OriginatorState,
    rib_tx: &mpsc::Sender<RibUpdate>,
    metrics: &BgpMetrics,
    originated_local_mac_counts: &OriginatedLocalMacCounts,
    vni_to_esi: &std::collections::BTreeMap<EvpnInstanceId, EthernetSegmentIdentifier>,
) {
    if !evpn_event_requires_repoll(event) {
        return;
    }
    if let Err(e) = repoll_rib(
        instances,
        rib_tx,
        state,
        metrics,
        originated_local_mac_counts,
        vni_to_esi,
    )
    .await
    {
        warn!(error = %e, "EVPN originator: event-triggered repoll failed");
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "RIB poll reconciliation needs the snapshot, generation, and actor outputs"
)]
pub(super) async fn handle_evpn_event_coalesced(
    event: Arc<EvpnRouteEvent>,
    rx: &mut Option<broadcast::Receiver<Arc<EvpnRouteEvent>>>,
    instances: &EvpnInstanceTable,
    state: &mut OriginatorState,
    rib_tx: &mpsc::Sender<RibUpdate>,
    metrics: &BgpMetrics,
    originated_local_mac_counts: &OriginatedLocalMacCounts,
    vni_to_esi: &std::collections::BTreeMap<EvpnInstanceId, EthernetSegmentIdentifier>,
) {
    let drain = rx.as_mut().map(drain_ready_evpn_events).unwrap_or_default();
    if !evpn_event_requires_repoll(&event)
        && !drain.requires_repoll
        && drain.lagged_events == 0
        && state.remote_snapshot_ready
        && !drain.closed
    {
        return;
    }
    if drain.lagged_events > 0 {
        warn!(
            skipped = drain.lagged_events,
            "EVPN originator: event broadcast lagged while coalescing; skipped events are absorbed by the authoritative full repoll"
        );
    }
    if drain.closed {
        warn!("EVPN originator: RIB event broadcast closed; reverting to poll-only");
        *rx = None;
    }
    if let Err(e) = repoll_rib(
        instances,
        rib_tx,
        state,
        metrics,
        originated_local_mac_counts,
        vni_to_esi,
    )
    .await
    {
        warn!(
            error = %e,
            coalesced_events = drain.drained_events,
            lagged_events = drain.lagged_events,
            "EVPN originator: event-triggered repoll failed"
        );
    }
}

/// Sequence floors for locally scoped peer-sync routes. Unlike mobility
/// contenders, these never feed duplicate detection. The instance's Ethernet
/// Tag is the local origination scope; an exact configured RT match is
/// required for adoption.
fn build_peer_sync_sequences(
    instances: &EvpnInstanceTable,
    routes: &[EvpnRibRoute],
    vni_to_esi: &BTreeMap<EvpnInstanceId, EthernetSegmentIdentifier>,
) -> BTreeMap<(EvpnInstanceId, MacAddress), u32> {
    let mut sequences = BTreeMap::new();
    for route in routes {
        let EvpnRoute::MacIp(mac_ip) = &route.route else {
            continue;
        };
        let Ok(vni) = EvpnInstanceId::new(mac_ip.label1.as_vni()) else {
            continue;
        };
        let Some(inst) = instances.get(vni) else {
            continue;
        };
        if !inst.imports_mac_ip(mac_ip, route.next_hop, &route.attributes)
            || !vni_to_esi
                .get(&vni)
                .is_some_and(|local| is_same_segment_peer(mac_ip.esi, *local))
        {
            continue;
        }
        let sequence = extract_mac_mobility_full(&route.attributes).1.unwrap_or(0);
        sequences
            .entry((vni, mac_ip.mac))
            .and_modify(|current: &mut u32| *current = (*current).max(sequence))
            .or_insert(sequence);
    }
    sequences
}

/// `(sticky, esi)` of each projected route keyed by the fields
/// `project_evpn_routes` keeps on its winner, so the MAC-only view can
/// recover the attributes the collapsed `RemoteMacEntry` drops.
fn sticky_and_esi_by_mac_winner(
    projected: &[(ProjectedEvpnRoute, bool)],
) -> BTreeMap<MacWinnerKey, (bool, EthernetSegmentIdentifier)> {
    let mut by_winner = BTreeMap::new();
    for (route, sticky) in projected {
        let raw_vni = route.label1.as_vni();
        if raw_vni == 0 {
            continue;
        }
        let Ok(vni) = rustbgpd_evpn::EvpnInstanceId::new(raw_vni) else {
            continue;
        };
        // Routes sharing this key tie on sequence and next hop; keep the one
        // `project_evpn_routes` prefers so the recovered attributes belong
        // to its actual winner, whatever order the RIB yielded them in.
        by_winner
            .entry((vni, route.mac, route.next_hop, route.mobility_sequence))
            .and_modify(|kept: &mut (&ProjectedEvpnRoute, bool)| {
                if route.preference_cmp(kept.0).is_gt() {
                    *kept = (route, *sticky);
                }
            })
            .or_insert((route, *sticky));
    }
    by_winner
        .into_iter()
        .map(|(key, (route, sticky))| (key, (sticky, route.esi)))
        .collect()
}

/// Build both contender maps from a flat set of best-path
/// `EvpnRibRoute`s. Requires local Type 2 import eligibility before losing
/// attributes. Drops self-NH routes per the module-level
/// "self-origination filter" rule, and drops routes advertised by a PE
/// on the VNI's own Ethernet Segment (`vni_to_esi`, RFC 9721 §6.4):
/// those are peer-sync routes, not mobility contenders, so they must
/// never reach an originator or count as a duplicate-MAC move. This is
/// the only producer of both maps, so filtering here covers every
/// learn, remote-change, replay, and `view_present` path at once.
///
/// MAC-only and MAC+IP are independent advertisements per RFC 9135
/// §7.2.3, so the two maps are constructed independently:
///
/// - `RemoteMacViewMap` — the existing per-`(VNI, MAC)` view; reuses
///   `project_evpn_routes` which collapses by `(VNI, MAC)`.
/// - `RemoteMacIpViewMap` — per-`(VNI, MAC, IP)` view for MAC+IP
///   contention; built inline because `project_evpn_routes`
///   intentionally drops the IP. Same self-NH filter, same total order
///   ([`ProjectedEvpnRoute::preference_cmp`]: higher seq, then lower
///   `next_hop` per RFC 7432 §15.1, then the remaining route fields).
pub(super) fn build_remote_views(
    instances: &EvpnInstanceTable,
    routes: &[EvpnRibRoute],
    vni_to_esi: &BTreeMap<EvpnInstanceId, EthernetSegmentIdentifier>,
) -> (RemoteMacViewMap, RemoteMacIpViewMap) {
    let projected: Vec<(ProjectedEvpnRoute, bool)> = routes
        .iter()
        .filter_map(|r| {
            let EvpnRoute::MacIp(macip) = &r.route else {
                return None;
            };
            let vni = EvpnInstanceId::new(macip.label1.as_vni()).ok()?;
            let instance = instances.get(vni)?;
            if !instance.imports_mac_ip(macip, r.next_hop, &r.attributes) {
                return None;
            }
            let local_esi = vni_to_esi.get(&vni).copied();
            if local_esi.is_some_and(|local| is_same_segment_peer(macip.esi, local)) {
                return None;
            }
            let (sticky, seq) = extract_mac_mobility_full(&r.attributes);
            Some((
                ProjectedEvpnRoute {
                    rd: macip.rd,
                    mac: macip.mac,
                    host_ip: macip.ip,
                    label1: macip.label1,
                    next_hop: r.next_hop,
                    mobility_sequence: seq,
                    // Originator views must keep the highest sequence across RDs
                    // so `mac_contender_seq`, `remote_ip_owners`, and `remote_seq + 1`
                    // bumps are never hidden behind a lower-sequence sticky route;
                    // the winner's actual `sticky` bit rides in the tuple alongside.
                    sticky: false,
                    esi: macip.esi,
                    ethernet_tag: macip.ethernet_tag,
                },
                sticky,
            ))
        })
        .collect();
    let attrs_by_winner = sticky_and_esi_by_mac_winner(&projected);

    // --- MAC-only map (collapses to per-(VNI, MAC) winner) ---
    let table = project_evpn_routes(instances, projected.iter().map(|(p, _)| p.clone()));
    let mut mac_view: RemoteMacViewMap = BTreeMap::new();
    for ((vni, mac), entry) in table.iter() {
        let (sticky, esi) = attrs_by_winner
            .get(&(*vni, *mac, entry.remote_vtep_ip, entry.mobility_sequence))
            .copied()
            .unwrap_or((false, EthernetSegmentIdentifier::ZERO));
        mac_view.insert(
            (*vni, *mac),
            RemoteMacView {
                mac: *mac,
                mobility_sequence: entry.mobility_sequence,
                sticky,
                next_hop: entry.remote_vtep_ip,
                esi,
            },
        );
    }

    // --- MAC+IP map (per-(VNI, MAC, IP) winner) ---
    //
    // Walk the projected set, drop self-NH and IP-less rows, group
    // by (VNI, MAC, IP), keep the contender `preference_cmp` prefers.
    let mut staged: BTreeMap<(EvpnInstanceId, MacAddress, IpAddr), &(ProjectedEvpnRoute, bool)> =
        BTreeMap::new();
    for tup in &projected {
        let p = &tup.0;
        let Some(ip) = p.host_ip else {
            continue;
        };
        let raw_vni = p.label1.as_vni();
        if raw_vni == 0 {
            continue;
        }
        let Ok(vni) = rustbgpd_evpn::EvpnInstanceId::new(raw_vni) else {
            continue;
        };
        let Some(local_inst) = instances.get(vni) else {
            continue;
        };
        if p.next_hop == local_inst.local_vtep_ip {
            continue;
        }
        let key = (vni, p.mac, ip);
        match staged.get(&key) {
            None => {
                staged.insert(key, tup);
            }
            Some(existing) => {
                if p.preference_cmp(&existing.0).is_gt() {
                    staged.insert(key, tup);
                }
            }
        }
    }

    let mut mac_ip_view: RemoteMacIpViewMap = BTreeMap::new();
    for ((vni, mac, ip), tup) in staged {
        let p = &tup.0;
        let sticky = tup.1;
        mac_ip_view.insert(
            (vni, mac, ip),
            RemoteMacIpView {
                mac,
                ip,
                mobility_sequence: p.mobility_sequence,
                sticky,
                next_hop: p.next_hop,
                esi: p.esi,
            },
        );
    }

    (mac_view, mac_ip_view)
}

/// Extract `(sticky, mobility_seq)` from a route's path attributes.
pub(super) fn extract_mac_mobility_full(attrs: &[PathAttribute]) -> (bool, Option<u32>) {
    for attr in attrs {
        let Some(ecs) = attr.extended_communities() else {
            continue;
        };
        for ec in ecs {
            if let Some((sticky, seq)) = ec.as_mac_mobility() {
                return (sticky, Some(seq));
            }
        }
    }
    (false, None)
}

pub(super) async fn query_evpn_routes(
    rib_tx: &mpsc::Sender<RibUpdate>,
) -> Result<Vec<EvpnRibRoute>, RibQueryError> {
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    rib_tx
        // Whole-table by design: the originator reconciles against every
        // EVPN route type it may have advertised.
        .send(RibUpdate::QueryEvpnRoutes {
            filter: None,
            reply: reply_tx,
        })
        .await
        .map_err(|_| RibQueryError::SendFailed)?;
    reply_rx.await.map_err(|_| RibQueryError::ReplyDropped)
}

#[cfg(test)]
mod partial_extended_community_tests {
    use rustbgpd_rib::PeerId;
    use std::time::Instant;

    use rustbgpd_evpn::EvpnInstanceTable;
    use rustbgpd_rib::AttrSet;
    use rustbgpd_rib::route::RouteOrigin;
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, ExtendedCommunity, MplsLabel,
        PathAttribute, RouteDistinguisher,
    };

    use super::*;
    use crate::test_support::{evpn_instance, ip as ipa, mac, rd, vni};

    fn contender(attribute: PathAttribute) -> EvpnRibRoute {
        EvpnRibRoute {
            route: EvpnRoute::MacIp(EvpnMacIp {
                rd: RouteDistinguisher::ZERO,
                esi: EthernetSegmentIdentifier::ZERO,
                ethernet_tag: EthernetTagId(0),
                mac: mac(0xaa),
                ip: Some(ipa("192.0.2.10")),
                label1: MplsLabel::new(100),
                label2: None,
            }),
            next_hop: ipa("10.0.0.2"),
            link_local_next_hop: None,
            peer: PeerId::from_addr(ipa("10.0.0.99")),
            attributes: AttrSet::new(vec![attribute]),
            received_at: Instant::now(),
            origin_type: RouteOrigin::Ebgp,
            peer_router_id: "10.0.0.99".parse().unwrap(),
            is_stale: false,
            is_llgr_stale: false,
        }
    }

    #[test]
    fn partial_mac_mobility_preserves_sticky_sequence_contender_state() {
        let mobility = ExtendedCommunity::mac_mobility(true, 7);
        let rt = rustbgpd_evpn::RouteTarget::TwoOctetAs {
            asn: 65000,
            value: 100,
        }
        .to_extended_community();
        let canonical = contender(PathAttribute::ExtendedCommunities(vec![rt, mobility]));
        let partial = contender(PathAttribute::ExtendedCommunitiesPartial(vec![
            rt, mobility,
        ]));
        let mut instances = EvpnInstanceTable::new();
        instances
            .insert(evpn_instance(
                65_000,
                100,
                100,
                Some("br100".to_string()),
                false,
            ))
            .unwrap();

        let no_segments = BTreeMap::new();
        let canonical_views = build_remote_views(&instances, &[canonical], &no_segments);
        let partial_views = build_remote_views(&instances, &[partial], &no_segments);
        assert_eq!(partial_views, canonical_views);

        let mac_view = partial_views
            .0
            .get(&(vni(100), mac(0xaa)))
            .expect("partial contender produces MAC state");
        assert!(mac_view.sticky);
        assert_eq!(mac_view.mobility_sequence, Some(7));
        let mac_ip_view = partial_views
            .1
            .get(&(vni(100), mac(0xaa), ipa("192.0.2.10")))
            .expect("partial contender produces MAC+IP state");
        assert!(mac_ip_view.sticky);
        assert_eq!(mac_ip_view.mobility_sequence, Some(7));
    }

    #[test]
    fn same_vtep_same_sequence_tie_resolves_to_lower_rd_in_either_order() {
        // One VTEP advertises the same MAC+IP under two RDs at the same
        // sequence, with different sticky bits and ESIs. Both views must
        // report the lower-RD route whatever order the RIB yields them in.
        let rt = rustbgpd_evpn::RouteTarget::TwoOctetAs {
            asn: 65000,
            value: 100,
        }
        .to_extended_community();
        let tied = |rd_value: u32, sticky: bool, esi: EthernetSegmentIdentifier| {
            let mut route = contender(PathAttribute::ExtendedCommunities(vec![
                rt,
                ExtendedCommunity::mac_mobility(sticky, 4),
            ]));
            let EvpnRoute::MacIp(mac_ip) = &mut route.route else {
                unreachable!("contender builds a MAC/IP route");
            };
            mac_ip.rd = rd(65000, rd_value);
            mac_ip.esi = esi;
            route
        };
        let low_rd = tied(1, true, EthernetSegmentIdentifier::new([7; 10]));
        let high_rd = tied(2, false, EthernetSegmentIdentifier::ZERO);
        let mut instances = EvpnInstanceTable::new();
        instances
            .insert(evpn_instance(
                65_000,
                100,
                100,
                Some("br100".to_string()),
                false,
            ))
            .unwrap();
        let no_segments = BTreeMap::new();

        for routes in [
            [low_rd.clone(), high_rd.clone()],
            [high_rd.clone(), low_rd.clone()],
        ] {
            let (mac_views, mac_ip_views) = build_remote_views(&instances, &routes, &no_segments);
            let mac_view = &mac_views[&(vni(100), mac(0xaa))];
            assert!(mac_view.sticky);
            assert_eq!(mac_view.esi, EthernetSegmentIdentifier::new([7; 10]));
            let mac_ip_view = &mac_ip_views[&(vni(100), mac(0xaa), ipa("192.0.2.10"))];
            assert!(mac_ip_view.sticky);
            assert_eq!(mac_ip_view.esi, EthernetSegmentIdentifier::new([7; 10]));
        }
    }

    #[test]
    fn absent_sequence_ties_with_zero_in_both_remote_views() {
        let rt = rustbgpd_evpn::RouteTarget::TwoOctetAs {
            asn: 65000,
            value: 100,
        }
        .to_extended_community();
        let mut absent = contender(PathAttribute::ExtendedCommunities(vec![rt]));
        let EvpnRoute::MacIp(mac_ip) = &mut absent.route else {
            unreachable!("contender builds a MAC/IP route");
        };
        mac_ip.rd = rd(65000, 1);
        mac_ip.esi = EthernetSegmentIdentifier::new([7; 10]);
        let mut zero = contender(PathAttribute::ExtendedCommunities(vec![
            rt,
            ExtendedCommunity::mac_mobility(false, 0),
        ]));
        zero.next_hop = ipa("10.0.0.3");
        let mut instances = EvpnInstanceTable::new();
        instances
            .insert(evpn_instance(65_000, 100, 100, None, false))
            .unwrap();
        let no_segments = BTreeMap::new();

        let views: Vec<_> = [[absent.clone(), zero.clone()], [zero, absent]]
            .into_iter()
            .map(|routes| build_remote_views(&instances, &routes, &no_segments))
            .collect();
        for (mac_views, mac_ip_views) in views {
            let mac_view = &mac_views[&(vni(100), mac(0xaa))];
            let mac_ip_view = &mac_ip_views[&(vni(100), mac(0xaa), ipa("192.0.2.10"))];
            for (next_hop, sequence, sticky, esi) in [
                (
                    mac_view.next_hop,
                    mac_view.mobility_sequence,
                    mac_view.sticky,
                    mac_view.esi,
                ),
                (
                    mac_ip_view.next_hop,
                    mac_ip_view.mobility_sequence,
                    mac_ip_view.sticky,
                    mac_ip_view.esi,
                ),
            ] {
                assert_eq!(next_hop, ipa("10.0.0.2"));
                assert_eq!(sequence, None);
                assert!(!sticky);
                assert_eq!(esi, EthernetSegmentIdentifier::new([7; 10]));
            }
        }
    }

    #[test]
    fn remote_views_keep_highest_sequence_over_lower_seq_sticky_across_rds() {
        let rt = rustbgpd_evpn::RouteTarget::TwoOctetAs {
            asn: 65_000,
            value: 100,
        }
        .to_extended_community();
        let mut sticky = contender(PathAttribute::ExtendedCommunities(vec![
            rt,
            ExtendedCommunity::mac_mobility(true, 0),
        ]));
        if let EvpnRoute::MacIp(macip) = &mut sticky.route {
            macip.rd = rd(1, 100);
        }
        sticky.next_hop = ipa("10.0.0.4");

        let mut non_sticky = contender(PathAttribute::ExtendedCommunities(vec![
            rt,
            ExtendedCommunity::mac_mobility(false, 7),
        ]));
        if let EvpnRoute::MacIp(macip) = &mut non_sticky.route {
            macip.rd = rd(2, 100);
        }
        non_sticky.next_hop = ipa("10.0.0.3");

        let mut instances = EvpnInstanceTable::new();
        instances
            .insert(evpn_instance(65_000, 100, 100, None, false))
            .unwrap();
        let no_segments = BTreeMap::new();

        for routes in [
            vec![sticky.clone(), non_sticky.clone()],
            vec![non_sticky, sticky],
        ] {
            let (mac_views, mac_ip_views) = build_remote_views(&instances, &routes, &no_segments);
            let mac_view = &mac_views[&(vni(100), mac(0xaa))];
            let mac_ip_view = &mac_ip_views[&(vni(100), mac(0xaa), ipa("192.0.2.10"))];
            for (next_hop, seq, is_sticky) in [
                (
                    mac_view.next_hop,
                    mac_view.mobility_sequence,
                    mac_view.sticky,
                ),
                (
                    mac_ip_view.next_hop,
                    mac_ip_view.mobility_sequence,
                    mac_ip_view.sticky,
                ),
            ] {
                assert_eq!(next_hop, ipa("10.0.0.3"));
                assert_eq!(seq, Some(7));
                assert!(!is_sticky);
            }
        }
    }
}
