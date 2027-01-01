//! RFC 9324 local re-evaluation: a VRP or ASPA change re-runs import policy
//! over retained input instead of asking the peer for Route Refresh.

use super::*;
use crate::{ImportRevalidation, ValidationDelta};
use rustbgpd_rpki::{AspaRecord, AspaTable, ValidationSnapshot, VrpEntry, VrpTable};
use tokio::sync::watch;

mod owed_slot;
mod pre_policy;

const VALID: [u8; 4] = [192, 0, 2, 0];
const INVALID: [u8; 4] = [198, 51, 100, 0];
const OTHER: [u8; 4] = [203, 0, 113, 0];

fn prefix(addr: [u8; 4]) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(addr), 24)
}

fn vrp(addr: [u8; 4], origin_asn: u32) -> VrpEntry {
    VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::from(addr)),
        prefix_len: 24,
        max_len: 24,
        origin_asn,
    }
}

fn vrps(entries: Vec<VrpEntry>) -> ValidationSnapshot {
    ValidationSnapshot::new(Some(Arc::new(VrpTable::new(entries))), None)
}

fn deny_invalid(rpki: bool) -> PolicyChain {
    import_chain(vec![deny_invalid_statement(rpki)])
}

fn import_chain(entries: Vec<PolicyStatement>) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Permit,
    }])
}

fn deny_invalid_statement(rpki: bool) -> PolicyStatement {
    let mut statement = PolicyStatement {
        prefix: None,
        ge: None,
        le: None,
        action: PolicyAction::Deny,
        match_community: vec![],
        match_as_path: None,
        match_neighbor_set: None,
        match_route_type: None,
        match_evpn_route_type: None,
        match_rpki_validation: None,
        match_aspa_validation: None,
        match_as_path_length_ge: None,
        match_as_path_length_le: None,
        match_local_pref_ge: None,
        match_local_pref_le: None,
        match_med_ge: None,
        match_med_le: None,
        match_next_hop: None,
        modifications: RouteModifications::default(),
    };
    if rpki {
        statement.match_rpki_validation = Some(rustbgpd_wire::RpkiValidation::Invalid);
    } else {
        statement.match_aspa_validation = Some(rustbgpd_wire::AspaValidation::Invalid);
    }
    statement
}

/// A change that names no table: one that is not in use.
fn changed_vrps(entries: Vec<VrpEntry>) -> ValidationDelta {
    ValidationDelta::Rpki(Some((entries.into(), std::sync::Weak::new())))
}

fn changed_asns(customers: &[u32]) -> ValidationDelta {
    let changed = customers.iter().copied().collect();
    ValidationDelta::Aspa(Some((Arc::new(changed), std::sync::Weak::new())))
}

/// `delta` as the change that leads to `snapshot`.
fn leading_to(snapshot: &ValidationSnapshot, delta: ValidationDelta) -> ValidationDelta {
    match delta {
        ValidationDelta::Rpki(Some((vrps, _))) => {
            let table = snapshot.vrp_table.as_ref().map(Arc::downgrade);
            ValidationDelta::Rpki(Some((vrps, table.unwrap_or_default())))
        }
        ValidationDelta::Aspa(Some((changed, _))) => {
            let table = snapshot.aspa_table.as_ref().map(Arc::downgrade);
            ValidationDelta::Aspa(Some((changed, table.unwrap_or_default())))
        }
        full => full,
    }
}

struct Fixture {
    session: PeerSession,
    rib_rx: mpsc::Receiver<RibUpdate>,
    validation: watch::Sender<ValidationSnapshot>,
    server: TcpStream,
}

async fn fixture(snapshot: ValidationSnapshot, import: PolicyChain) -> Fixture {
    fixture_with(snapshot, import, |_| {}).await
}

async fn fixture_with(
    snapshot: ValidationSnapshot,
    import: PolicyChain,
    configure: impl FnOnce(&mut TransportConfig),
) -> Fixture {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let mut config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    config.local_revalidation = true;
    configure(&mut config);
    let (validation, validation_rx) = watch::channel(snapshot);
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let mut session = PeerSession::new(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx,
        Some(import),
        None,
        None,
        None,
        Some(validation_rx),
        false,
    );
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    read_single_bgp_message(&mut server).await; // OPEN
    read_single_bgp_message(&mut server).await; // KEEPALIVE
    let mut fixture = Fixture {
        session,
        rib_rx,
        validation,
        server,
    };
    fixture.rib_routes();
    fixture
}

fn announce_from(addr: [u8; 4], as_path: Vec<u32>) -> UpdateMessage {
    UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: prefix(addr),
        }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(as_path)],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    )
}

impl Fixture {
    async fn announce(&mut self, addr: [u8; 4]) {
        self.session
            .process_update(announce_from(addr, vec![65002]))
            .await;
    }

    /// Announced and withdrawn prefixes delivered to the RIB since the last call.
    fn rib_routes(&mut self) -> (Vec<Prefix>, Vec<Prefix>) {
        let mut announced = Vec::new();
        let mut withdrawn = Vec::new();
        while let Ok(update) = self.rib_rx.try_recv() {
            if let RibUpdate::RoutesReceived {
                announced: routes,
                withdrawn: gone,
                ..
            } = update
            {
                announced.extend(routes.iter().map(|route| route.prefix));
                withdrawn.extend(gone.iter().map(|(prefix, _)| *prefix));
            }
        }
        (announced, withdrawn)
    }

    fn retained(&self, addr: [u8; 4]) -> Option<bool> {
        self.retained_path(addr, 0)
    }

    fn retained_path(&self, addr: [u8; 4], path_id: u32) -> Option<bool> {
        self.session
            .validation_retention
            .as_ref()
            .unwrap()
            .retained(&(Prefix::V4(prefix(addr)), path_id))
    }

    /// Publish the new snapshot, then run the session's answer and every
    /// queued chunk, as the run loop would.
    async fn revalidate(&mut self, snapshot: ValidationSnapshot, delta: ValidationDelta) {
        let delta = leading_to(&snapshot, delta);
        self.validation.send_replace(snapshot);
        assert_eq!(
            self.session.revalidate_import(&delta),
            ImportRevalidation::Local {
                refresh_families: Vec::new()
            }
        );
        while self.session.revalidation_pending() {
            self.session.advance_revalidation().await;
        }
    }

    /// Nothing at all reached the peer: in particular no ROUTE-REFRESH.
    async fn assert_wire_silent(&mut self) {
        let next = tokio::time::timeout(
            Duration::from_millis(100),
            read_single_bgp_message(&mut self.server),
        )
        .await;
        assert!(next.is_err(), "unexpected message to the peer: {next:?}");
    }
}

#[tokio::test]
async fn rfc_rule_rov_replay_starts_before_staged_prepend() {
    let mut prepend = deny_invalid_statement(true);
    prepend.action = PolicyAction::Permit;
    prepend.match_rpki_validation = None;
    prepend.modifications.as_path_prepend = vec![rustbgpd_policy::AsPathPrepend::asn(65003, 1)];
    let chain = PolicyChain::new(vec![
        Policy {
            entries: vec![prepend],
            default_action: PolicyAction::Deny,
        },
        Policy {
            entries: vec![deny_invalid_statement(true)],
            default_action: PolicyAction::Permit,
        },
    ]);
    let mut f = fixture(vrps(vec![vrp(INVALID, 65099)]), chain).await;
    f.announce(INVALID).await;
    assert_eq!(f.rib_routes(), (vec![], vec![]));
    assert_eq!(f.retained(INVALID), Some(false));

    let added = vrp(INVALID, 65002);
    f.revalidate(
        vrps(vec![vrp(INVALID, 65099), added.clone()]),
        changed_vrps(vec![added]),
    )
    .await;
    let route = next_announced_route(&mut f);
    assert_eq!(route.validation_state, rustbgpd_wire::RpkiValidation::Valid);
    assert_eq!(
        route.validation_as_path().unwrap().to_aspath_string(),
        "65002"
    );
    assert_eq!(route.as_path().unwrap().to_aspath_string(), "65003 65002");
}

#[tokio::test]
async fn vrp_added_admits_previously_invalid_route_without_route_refresh() {
    let mut f = fixture(vrps(vec![vrp(INVALID, 65099)]), deny_invalid(true)).await;
    f.announce(INVALID).await;
    assert_eq!(f.rib_routes(), (vec![], vec![]));
    assert_eq!(
        f.retained(INVALID),
        Some(false),
        "validation reject retained"
    );

    f.revalidate(
        vrps(vec![vrp(INVALID, 65099), vrp(INVALID, 65002)]),
        changed_vrps(vec![vrp(INVALID, 65002)]),
    )
    .await;

    assert_eq!(f.rib_routes(), (vec![Prefix::V4(prefix(INVALID))], vec![]));
    assert_eq!(f.retained(INVALID), Some(true));
    f.assert_wire_silent().await;
}

#[tokio::test]
async fn vrp_removed_withdraws_accepted_route_locally() {
    let mut f = fixture(vrps(vec![vrp(VALID, 65002)]), deny_invalid(true)).await;
    f.announce(VALID).await;
    assert_eq!(f.rib_routes(), (vec![Prefix::V4(prefix(VALID))], vec![]));

    f.revalidate(
        vrps(vec![vrp(VALID, 65099)]),
        changed_vrps(vec![vrp(VALID, 65002), vrp(VALID, 65099)]),
    )
    .await;

    assert_eq!(f.rib_routes(), (vec![], vec![Prefix::V4(prefix(VALID))]));
    assert_eq!(
        f.retained(VALID),
        Some(false),
        "now Invalid, still retained for a later VRP"
    );
    f.assert_wire_silent().await;
}

/// The decoder grows its vectors, and a retained set lives as long as its
/// route, so the store must not keep that spare capacity.
#[tokio::test]
async fn retained_attributes_hold_no_spare_capacity() {
    let capacities = |attrs: &Vec<PathAttribute>| {
        let segments = attrs.iter().find_map(|attr| match attr {
            PathAttribute::AsPath(path) => Some(path.segments.capacity()),
            _ => None,
        });
        (attrs.capacity(), segments.expect("AS_PATH is retained"))
    };
    let mut f = fixture(vrps(vec![vrp(VALID, 65002)]), deny_invalid(true)).await;
    f.announce(VALID).await;
    let retained = f
        .session
        .validation_retention
        .as_ref()
        .unwrap()
        .retained_attrs(&(Prefix::V4(prefix(VALID)), 0))
        .expect("the accepted route is retained");
    assert_eq!(
        capacities(retained),
        capacities(&retained.to_vec()),
        "(attribute, AS_PATH segment) capacity of the retained set and of its clone"
    );
}

#[tokio::test]
async fn external_ebgp_drops_origin_validation_state_with_validation_retention() {
    origin_validation_states_with_validation_retention(false, None).await;
}

#[tokio::test]
async fn accepted_origin_validation_states_are_normalized_with_validation_retention() {
    let greatest = rustbgpd_wire::ExtendedCommunity::ORIGIN_VALIDATION_INVALID;
    origin_validation_states_with_validation_retention(true, Some(greatest)).await;
}

async fn origin_validation_states_with_validation_retention(
    accept: bool,
    kept: Option<rustbgpd_wire::ExtendedCommunity>,
) {
    let mut f = fixture(vrps(vec![vrp(VALID, 65002)]), deny_invalid(true)).await;
    f.session.config.accept_origin_validation_state = accept;
    let rt = rustbgpd_wire::ExtendedCommunity::new(0x0002_FDE8_0000_0064);
    let expected: Vec<_> = kept.into_iter().chain([rt]).collect();
    assert!(f.session.validation_retention.is_some());
    let update = UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: prefix(VALID),
        }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::ExtendedCommunities(vec![
                rustbgpd_wire::ExtendedCommunity::ORIGIN_VALIDATION_VALID,
                rustbgpd_wire::ExtendedCommunity::ORIGIN_VALIDATION_INVALID,
                rt,
            ]),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    f.session.process_update(update).await;
    let RibUpdate::RoutesReceived { announced, .. } =
        f.rib_rx.try_recv().expect("route delivered to the RIB")
    else {
        panic!("expected RoutesReceived");
    };
    let check = |attrs: &[PathAttribute]| {
        let mut communities = attrs.iter().filter_map(PathAttribute::extended_communities);
        assert_eq!(communities.next(), Some(expected.as_slice()));
        assert!(communities.next().is_none());
    };
    check(&announced[0].attributes);
    assert_eq!(f.retained(VALID), Some(true));
    if accept {
        // A later policy replay must see the same normalized input.
        let retained = f
            .session
            .validation_retention
            .as_ref()
            .unwrap()
            .retained_attrs(&(Prefix::V4(prefix(VALID)), 0))
            .unwrap();
        check(retained);
    }
}

#[tokio::test]
async fn unrelated_delta_touches_no_retained_route() {
    let mut f = fixture(
        vrps(vec![vrp(VALID, 65002), vrp(INVALID, 65099)]),
        deny_invalid(true),
    )
    .await;
    f.announce(VALID).await;
    f.announce(INVALID).await;
    f.rib_routes();

    f.validation.send_replace(vrps(vec![
        vrp(VALID, 65002),
        vrp(INVALID, 65099),
        vrp(OTHER, 65002),
    ]));
    let delta = changed_vrps(vec![vrp(OTHER, 65002)]);
    assert!(matches!(
        f.session.revalidate_import(&delta),
        ImportRevalidation::Local { .. }
    ));
    assert!(
        !f.session.revalidation_pending(),
        "a delta covering no retained prefix queues nothing"
    );
    assert_eq!(f.rib_routes(), (vec![], vec![]));
    assert_eq!(f.retained(VALID), Some(true));
    assert_eq!(f.retained(INVALID), Some(false));
}

#[tokio::test]
async fn withdrawn_retained_route_is_not_resurrected() {
    let mut f = fixture(vrps(vec![vrp(INVALID, 65099)]), deny_invalid(true)).await;
    let fixed = || vrps(vec![vrp(INVALID, 65099), vrp(INVALID, 65002)]);
    let delta = || changed_vrps(vec![vrp(INVALID, 65002)]);

    // Withdrawn before the delta.
    f.announce(INVALID).await;
    f.session
        .process_update(ipv4_withdraw(prefix(INVALID), 0, false))
        .await;
    assert_eq!(f.retained(INVALID), None);
    f.rib_routes();
    f.revalidate(fixed(), delta()).await;
    assert_eq!(f.rib_routes(), (vec![], vec![]));

    // Withdrawn after the delta queued it, before its chunk ran.
    f.validation.send_replace(vrps(vec![vrp(INVALID, 65099)]));
    f.announce(INVALID).await;
    f.validation.send_replace(fixed());
    assert!(matches!(
        f.session.revalidate_import(&delta()),
        ImportRevalidation::Local { .. }
    ));
    assert!(f.session.revalidation_pending());
    f.session
        .process_update(ipv4_withdraw(prefix(INVALID), 0, false))
        .await;
    f.rib_routes();
    while f.session.revalidation_pending() {
        f.session.advance_revalidation().await;
    }
    assert_eq!(f.rib_routes(), (vec![], vec![]));
    f.assert_wire_silent().await;
}

#[tokio::test]
async fn non_validation_reject_is_not_retained() {
    // Deny everything from 198.51.100.0/24 regardless of validation state.
    let chain = import_chain(vec![
        PolicyStatement {
            prefix: Some(Prefix::V4(prefix(INVALID))),
            match_rpki_validation: None,
            ..deny_invalid_statement(true)
        },
        deny_invalid_statement(true),
    ]);
    let mut f = fixture(vrps(vec![vrp(INVALID, 65099)]), chain).await;
    f.announce(INVALID).await;
    assert_eq!(f.retained(INVALID), None);
}

#[tokio::test]
async fn reject_bound_overflow_falls_back_to_route_refresh() {
    let mut f = fixture(
        vrps(vec![vrp(VALID, 65099), vrp(INVALID, 65099)]),
        deny_invalid(true),
    )
    .await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    install_test_negotiated_session(&mut f.session, negotiated);
    f.session
        .validation_retention
        .as_mut()
        .unwrap()
        .set_reject_limit(1);
    f.announce(VALID).await;
    assert_eq!(f.retained(VALID), Some(false));

    // Queue work, then overflow before it runs: the queue cannot be honoured
    // locally, so the session asks for the peer's replay at once.
    assert!(matches!(
        f.session
            .revalidate_import(&changed_vrps(vec![vrp(VALID, 65002)])),
        ImportRevalidation::Local { .. }
    ));
    f.announce(INVALID).await;
    assert!(!f.session.revalidation_pending());
    let refresh = tokio::time::timeout(
        Duration::from_secs(1),
        read_single_bgp_message(&mut f.server),
    )
    .await
    .expect("overflow with queued work must request Route Refresh");
    assert!(matches!(
        refresh,
        Message::RouteRefresh(refresh) if refresh.afi() == Some(Afi::Ipv4) && refresh.safi() == Some(Safi::Unicast)
    ));

    // Every later delta is answered Incomplete: the peer manager refreshes.
    assert_eq!(
        f.session.revalidate_import(&ValidationDelta::Rpki(None)),
        ImportRevalidation::Incomplete
    );
}

/// Without `retain_pre_policy` a peer that cannot refresh keeps its session and
/// the last import result when the bound is passed.
#[tokio::test]
async fn reject_bound_overflow_never_resets_the_session() {
    let mut f = fixture(vrps(vec![vrp(INVALID, 65099)]), deny_invalid(true)).await;
    install_test_negotiated_session(&mut f.session, negotiated_session(65002, false));
    f.session
        .validation_retention
        .as_mut()
        .unwrap()
        .set_reject_limit(0);
    f.announce(VALID).await;
    f.session.revalidate_import(&ValidationDelta::Rpki(None));
    assert!(f.session.revalidation_pending());
    f.announce(INVALID).await;
    assert!(!f.session.begin_retention_turn().0);
    assert_eq!(f.session.fsm.state(), SessionState::Established);
}

#[tokio::test]
async fn session_reset_clears_retained_input() {
    let mut f = fixture(vrps(vec![vrp(INVALID, 65099)]), deny_invalid(true)).await;
    f.announce(VALID).await;
    f.announce(INVALID).await;
    assert_eq!(
        f.session.validation_retention.as_ref().unwrap().len(),
        (2, 1)
    );
    f.session
        .drive_fsm(Event::ManualStop { reason: None })
        .await;
    let retention = f.session.validation_retention.as_ref().unwrap();
    assert_eq!(retention.len(), (0, 0));
    assert!(retention.is_complete());
}

#[tokio::test]
async fn enhanced_refresh_window_sweeps_unreplayed_retained_input() {
    let mut f = fixture(vrps(vec![vrp(INVALID, 65099)]), deny_invalid(true)).await;
    f.announce(INVALID).await;
    f.session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    // The peer has not re-sent the route yet: nothing local to replay.
    f.revalidate(
        vrps(vec![vrp(INVALID, 65099), vrp(INVALID, 65002)]),
        changed_vrps(vec![vrp(INVALID, 65002)]),
    )
    .await;
    assert_eq!(f.rib_routes(), (vec![], vec![]));
    // EoRR without a replay: even before reclamation it cannot come back.
    f.session.end_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    f.revalidate(vrps(vec![vrp(INVALID, 65002)]), ValidationDelta::Rpki(None))
        .await;
    assert_eq!(f.rib_routes(), (vec![], vec![]));
    f.session.advance_retention(false).await;
    assert_eq!(f.retained(INVALID), None);
}

/// Max-prefix `Block` withholds a net-new prefix: it never reaches the
/// Adj-RIB-In, so the RFC 9324 store must not hold it either.
#[tokio::test]
async fn max_prefix_block_withheld_route_is_not_retained() {
    let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
        config.max_prefix_action = crate::config::MaxPrefixAction::Block;
        config.max_prefixes_ipv4 = Some(1);
    })
    .await;
    f.announce(VALID).await;
    f.announce(OTHER).await;
    assert_eq!(f.rib_routes(), (vec![Prefix::V4(prefix(VALID))], vec![]));
    assert_eq!(f.retained(VALID), Some(true));
    assert_eq!(f.retained(OTHER), None, "withheld by Block");
    assert_eq!(
        f.session.validation_retention.as_ref().unwrap().len(),
        (1, 0)
    );
}

#[tokio::test]
async fn received_block_keeps_a_denied_route_out_of_validation_replay() {
    let mut f = fixture_with(
        vrps(vec![vrp(INVALID, 65099)]),
        deny_invalid(true),
        |config| {
            config.max_prefix_action = crate::config::MaxPrefixAction::Block;
            config.max_prefixes_received_ipv4 = Some(1);
        },
    )
    .await;
    f.announce(VALID).await;
    f.announce(INVALID).await;
    assert_eq!(f.retained(VALID), Some(true));
    assert_eq!(f.retained(INVALID), None);
}

/// Add-Path receive admission withholds a path beyond
/// `paths_limit_receive_max`; the store is bounded by the same admission.
#[tokio::test]
async fn add_path_receive_bound_withheld_path_is_not_retained() {
    let mut f = fixture_with(vrps(vec![]), deny_invalid(true), |config| {
        config.max_prefix_action = crate::config::MaxPrefixAction::Block;
        config.peer.paths_limit_receive_max = 1;
    })
    .await;
    install_dual_stack_session(&mut f.session, true);
    for path_id in [1, 2] {
        f.session
            .process_update(ipv4_announce(prefix(VALID), path_id, true))
            .await;
    }
    assert_eq!(f.rib_routes(), (vec![Prefix::V4(prefix(VALID))], vec![]));
    assert_eq!(f.retained_path(VALID, 1), Some(true));
    assert_eq!(f.retained_path(VALID, 2), None, "beyond receive_max");
}

/// Retention that starts mid-session cannot see routes already received. An
/// enhanced refresh window, opened after the store exists, re-sends a
/// family's whole table and sweeps the rest; once every negotiated unicast
/// family has had one, the store is complete again.
#[tokio::test]
async fn mid_session_store_completes_after_every_unicast_family_refreshes() {
    let mut f = fixture(vrps(vec![vrp(INVALID, 65099)]), import_chain(vec![])).await;
    install_dual_stack_session(&mut f.session, false);
    f.announce(INVALID).await;
    assert!(f.session.validation_retention.is_none());
    // A window already open when the store starts does not count.
    f.session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    f.session.install_import_policy(Some(deny_invalid(true)));
    f.session.end_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    let incomplete = |f: &mut Fixture| f.session.revalidate_import(&ValidationDelta::Rpki(None));
    assert_eq!(incomplete(&mut f), ImportRevalidation::Incomplete);

    f.session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    f.announce(INVALID).await;
    f.session.end_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    assert_eq!(f.retained(INVALID), Some(false));
    assert_eq!(
        incomplete(&mut f),
        ImportRevalidation::Incomplete,
        "IPv6 unicast has not been refreshed yet"
    );

    f.session.begin_refresh_accounting(Afi::Ipv6, Safi::Unicast);
    f.session.end_refresh_accounting(Afi::Ipv6, Safi::Unicast);
    f.rib_routes();
    f.revalidate(
        vrps(vec![vrp(INVALID, 65099), vrp(INVALID, 65002)]),
        changed_vrps(vec![vrp(INVALID, 65002)]),
    )
    .await;
    assert_eq!(f.rib_routes(), (vec![Prefix::V4(prefix(INVALID))], vec![]));
    f.assert_wire_silent().await;
}

#[expect(
    clippy::too_many_lines,
    reason = "fixture keeps the real handshake, held input, required refresh and ordered revalidation together"
)]
async fn parked_validation_keeps_refresh_delivery(complete: bool) {
    let mut peer = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer.families = vec![(Afi::Ipv4, Safi::Unicast)];
    if complete {
        peer.families.push((Afi::Ipv4, Safi::FlowSpec));
    }
    let mut capabilities = peer
        .families
        .iter()
        .map(|&(afi, safi)| Capability::MultiProtocol { afi, safi })
        .collect::<Vec<_>>();
    capabilities.extend([
        Capability::RouteRefresh,
        Capability::FourOctetAs { asn: 65002 },
    ]);
    let mut config = TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());
    config.local_revalidation = complete;
    let (validation, validation_rx) = watch::channel(vrps(vec![vrp(VALID, 65002)]));
    let (commands, command_rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut session = PeerSession::new(
        config,
        BgpMetrics::new(),
        command_rx,
        rib_tx,
        Some(deny_invalid(true)),
        None,
        None,
        None,
        Some(validation_rx),
        false,
    );
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities,
        }))
        .await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    read_single_bgp_message(&mut server).await;
    read_single_bgp_message(&mut server).await;
    while rib_rx.try_recv().is_ok() {}
    while session
        .rib_tx
        .try_send(placeholder_routes_received())
        .is_ok()
    {}
    let fillers = rib_rx.len();
    session
        .process_update(announce_from(VALID, vec![65002]))
        .await;
    assert_eq!(session.rib_backlog.len(), 1, "the input UPDATE is held");
    assert_eq!(session.validation_retention.is_some(), complete);
    validation.send_replace(vrps(vec![vrp(VALID, 65099)]));
    {
        let run = session.run();
        let requests = async {
            let (reply, response) = oneshot::channel();
            commands
                .send(PeerCommand::RevalidateImport {
                    delta: ValidationDelta::Rpki(None),
                    reply,
                })
                .await
                .unwrap();
            let answer = response.await.expect("the live session must answer");
            let family = if complete {
                assert_eq!(
                    answer,
                    ImportRevalidation::Local {
                        refresh_families: vec![(Afi::Ipv4, Safi::FlowSpec)],
                    }
                );
                (Afi::Ipv4, Safi::FlowSpec)
            } else {
                assert_eq!(answer, ImportRevalidation::Incomplete);
                (Afi::Ipv4, Safi::Unicast)
            };
            let (reply, response) = oneshot::channel();
            commands
                .send(PeerCommand::SendRouteRefresh {
                    afi: family.0,
                    safi: family.1,
                    replay_retained: false,
                    only_if_owed: false,
                    ticket: crate::CommandTicket::default(),
                    reply,
                })
                .await
                .unwrap();
            assert_eq!(response.await.unwrap(), Ok(crate::RefreshAnswer::Requested));
            let Message::RouteRefresh(refresh) = read_single_bgp_message(&mut server).await else {
                panic!("validation's required Route Refresh must reach the wire while parked");
            };
            assert_eq!(
                (refresh.afi(), refresh.safi()),
                (Some(family.0), Some(family.1))
            );
        };
        tokio::select! {
            result = run => panic!("run() ended before the RIB drained: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(5), requests) => {
                result.expect("parked validation and refresh must both answer");
            }
        }
    }
    assert_eq!(rib_rx.len(), fillers, "no RIB slot was released");
    assert_eq!(session.rib_backlog.len(), 1, "refresh adds no RIB work");
    assert_eq!(session.revalidation_pending(), complete);
    for _ in 0..fillers {
        rib_rx.try_recv().unwrap();
    }
    session.flush_rib_backlog().await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("the original input UPDATE is delivered first");
    };
    assert_eq!(announced[0].prefix, Prefix::V4(prefix(VALID)));
    assert!(rib_rx.try_recv().is_err());
    if complete {
        session.advance_revalidation().await;
        assert!(!session.revalidation_pending());
        let RibUpdate::RoutesReceived { withdrawn, .. } = rib_rx.try_recv().unwrap() else {
            panic!("the queued local revalidation must follow the original UPDATE");
        };
        assert_eq!(withdrawn, vec![(Prefix::V4(prefix(VALID)), 0)]);
    }
}

#[tokio::test]
async fn rib_park_incomplete_validation_preserves_required_refresh() {
    parked_validation_keeps_refresh_delivery(false).await;
}

#[tokio::test]
async fn rib_park_local_validation_preserves_flowspec_refresh() {
    parked_validation_keeps_refresh_delivery(true).await;
}

/// The retention probe asks whether another validation outcome would admit a
/// denied route. Those hypothetical evaluations must not reach the policy
/// statistics: the counters match a session without local re-evaluation.
#[tokio::test]
async fn retention_probe_leaves_policy_hit_counters_unchanged() {
    async fn hit_counters(local_revalidation: bool) -> (u64, Vec<rustbgpd_policy::TermHitRow>) {
        let mut f = fixture_with(
            vrps(vec![vrp(INVALID, 65099)]),
            deny_invalid(true),
            |config| {
                config.local_revalidation = local_revalidation;
            },
        )
        .await;
        f.announce(INVALID).await;
        f.announce(VALID).await;
        assert_eq!(f.rib_routes(), (vec![Prefix::V4(prefix(VALID))], vec![]));
        let chain = f.session.import_policy.as_ref().unwrap();
        (chain.hit_counters().evals(), chain.term_hit_rows())
    }
    let local = hit_counters(true).await;
    assert_eq!(local.0, 2, "one evaluation per received route");
    assert_eq!(local, hit_counters(false).await);
}

fn aspa(records: Vec<(u32, u32)>) -> ValidationSnapshot {
    ValidationSnapshot::new(
        None,
        Some(Arc::new(AspaTable::new(
            records
                .into_iter()
                .map(|(customer_asn, provider)| AspaRecord {
                    customer_asn,
                    provider_asns: vec![provider],
                })
                .collect(),
        ))),
    )
}

#[tokio::test]
async fn aspa_change_admits_and_withdraws_locally() {
    // [65002, 65004]: Invalid while 65004 authorizes only 65099.
    let mut f = fixture(
        aspa(vec![(65004, 65099), (65003, 65002)]),
        deny_invalid(false),
    )
    .await;
    f.session
        .process_update(announce_from(INVALID, vec![65002, 65004]))
        .await;
    f.session
        .process_update(announce_from(VALID, vec![65002, 65003]))
        .await;
    assert_eq!(f.rib_routes(), (vec![Prefix::V4(prefix(VALID))], vec![]));
    assert_eq!(f.retained(INVALID), Some(false));

    // An unrelated customer ASN changes: nothing is queued.
    f.validation
        .send_replace(aspa(vec![(65004, 65099), (65003, 65002), (65123, 1)]));
    let unrelated = changed_asns(&[65123]);
    assert!(matches!(
        f.session.revalidate_import(&unrelated),
        ImportRevalidation::Local { .. }
    ));
    assert!(!f.session.revalidation_pending());

    // 65004 now authorizes 65002, 65003 stops doing so.
    f.revalidate(
        aspa(vec![(65004, 65002), (65003, 65099)]),
        changed_asns(&[65003, 65004]),
    )
    .await;
    assert_eq!(
        f.rib_routes(),
        (
            vec![Prefix::V4(prefix(INVALID))],
            vec![Prefix::V4(prefix(VALID))]
        )
    );
    f.assert_wire_silent().await;
}

/// RFC 9324 local ASPA re-evaluation handles IPv6 unicast with Add-Path:
/// flipping the U-SPAS entries admits the previously rejected `path_id` and
/// withdraws the previously accepted `path_id` without Route Refresh.
#[tokio::test]
async fn aspa_change_revalidates_ipv6_and_add_path_locally() {
    let v6 = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32);
    let ipv6_aspa_announce = |path_id: u32, as_path: Vec<u32>| {
        UpdateMessage::build(
            &[],
            &[],
            &[
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(as_path)],
                }),
                PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
                    Afi::Ipv6,
                    "2001:db8::2".parse().unwrap(),
                    vec![NlriEntry {
                        path_id,
                        prefix: Prefix::V6(v6),
                    }],
                ))),
            ],
            true,
            true,
            Ipv4UnicastMode::Body,
        )
    };

    let mut f = fixture(
        aspa(vec![(65003, 65002), (65004, 65099)]),
        deny_invalid(false),
    )
    .await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    negotiated
        .add_path_families
        .insert((Afi::Ipv6, Safi::Unicast), AddPathMode::Both);
    install_test_negotiated_session(&mut f.session, negotiated);

    // path_id 1 ([65002, 65003]) is Valid -> accepted; path_id 2 ([65002, 65004]) is Invalid -> rejected.
    f.session
        .process_update(ipv6_aspa_announce(1, vec![65002, 65003]))
        .await;
    f.session
        .process_update(ipv6_aspa_announce(2, vec![65002, 65004]))
        .await;
    let mut initial_announced = Vec::new();
    while let Ok(update) = f.rib_rx.try_recv() {
        if let RibUpdate::RoutesReceived { announced, .. } = update {
            initial_announced.extend(announced);
        }
    }
    assert_eq!(initial_announced.len(), 1);
    assert_eq!(initial_announced[0].prefix, Prefix::V6(v6));
    assert_eq!(initial_announced[0].path_id, 1);

    // Flip U-SPAS entries: path_id 2 becomes Valid (admitted), path_id 1 becomes Invalid (withdrawn).
    f.revalidate(
        aspa(vec![(65003, 65099), (65004, 65002)]),
        changed_asns(&[65003, 65004]),
    )
    .await;
    let mut announced = Vec::new();
    let mut withdrawn = Vec::new();
    while let Ok(update) = f.rib_rx.try_recv() {
        if let RibUpdate::RoutesReceived {
            announced: routes,
            withdrawn: gone,
            ..
        } = update
        {
            announced.extend(routes);
            withdrawn.extend(gone);
        }
    }
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, Prefix::V6(v6));
    assert_eq!(announced[0].path_id, 2);
    assert_eq!(
        announced[0].next_hop,
        IpAddr::V6("2001:db8::2".parse().unwrap())
    );
    assert_eq!(withdrawn, vec![(Prefix::V6(v6), 1)]);
    f.assert_wire_silent().await;
}

#[tokio::test]
async fn ipv6_mp_reach_input_replays_with_its_next_hop() {
    let v6 = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32);
    let covering = |origin_asn| VrpEntry {
        prefix: IpAddr::V6("2001:db8::".parse().unwrap()),
        prefix_len: 32,
        max_len: 48,
        origin_asn,
    };
    let mut f = fixture(
        ValidationSnapshot::new(Some(Arc::new(VrpTable::new(vec![covering(65099)]))), None),
        deny_invalid(true),
    )
    .await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    install_test_negotiated_session(&mut f.session, negotiated);
    f.session.process_update(ipv6_announce(v6, 0)).await;
    assert_eq!(f.rib_routes(), (vec![], vec![]));

    f.validation.send_replace(ValidationSnapshot::new(
        Some(Arc::new(VrpTable::new(vec![
            covering(65099),
            covering(65002),
        ]))),
        None,
    ));
    let delta = changed_vrps(vec![covering(65002)]);
    assert!(matches!(
        f.session.revalidate_import(&delta),
        ImportRevalidation::Local { .. }
    ));
    while f.session.revalidation_pending() {
        f.session.advance_revalidation().await;
    }
    let mut announced = Vec::new();
    while let Ok(update) = f.rib_rx.try_recv() {
        if let RibUpdate::RoutesReceived {
            announced: routes, ..
        } = update
        {
            announced.extend(routes);
        }
    }
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, Prefix::V6(v6));
    assert_eq!(
        announced[0].next_hop,
        IpAddr::V6("2001:db8::2".parse().unwrap())
    );
}

#[tokio::test]
async fn run_loop_answers_then_replays_queued_work() {
    let mut f = fixture(vrps(vec![vrp(INVALID, 65099)]), deny_invalid(true)).await;
    f.announce(INVALID).await;
    f.rib_routes();
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    f.session.commands = cmd_rx;
    f.validation
        .send_replace(vrps(vec![vrp(INVALID, 65099), vrp(INVALID, 65002)]));
    let Fixture {
        mut session,
        mut rib_rx,
        validation: _validation,
        mut server,
    } = f;
    let actor = tokio::spawn(async move { session.run().await });

    let (reply, answer) = oneshot::channel();
    cmd_tx
        .send(PeerCommand::RevalidateImport {
            delta: changed_vrps(vec![vrp(INVALID, 65002)]),
            reply,
        })
        .await
        .unwrap();
    assert_eq!(
        answer.await.unwrap(),
        ImportRevalidation::Local {
            refresh_families: Vec::new()
        }
    );
    let announced = loop {
        if let RibUpdate::RoutesReceived { announced, .. } =
            tokio::time::timeout(Duration::from_secs(1), rib_rx.recv())
                .await
                .expect("queued re-evaluation reaches the RIB")
                .unwrap()
        {
            break announced;
        }
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, Prefix::V4(prefix(INVALID)));
    let next = tokio::time::timeout(
        Duration::from_millis(100),
        read_single_bgp_message(&mut server),
    )
    .await;
    assert!(next.is_err(), "unexpected message to the peer: {next:?}");
    actor.abort();
}

/// The slot re-evaluates every kept route under the tables in use, and needs
/// neither a command nor a peer that can send its routes again.
#[tokio::test]
async fn an_owed_refresh_re_evaluates_kept_input() {
    let mut f = fixture(vrps(vec![vrp(INVALID, 65099)]), deny_invalid(true)).await;
    f.announce(INVALID).await;
    f.rib_routes();
    f.validation
        .send_replace(vrps(vec![vrp(INVALID, 65099), vrp(INVALID, 65002)]));
    f.session.owed_import_refresh.ask(false);
    let (_commands, command_rx) = mpsc::channel(8);
    f.session.commands = command_rx;
    let announced = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            result = f.session.run() => panic!("run() ended: {result:?}"),
            update = async {
                loop {
                    let update = f.rib_rx.recv().await.unwrap();
                    if let RibUpdate::RoutesReceived { announced, .. } = update.unmetered() {
                        break announced[0].prefix;
                    }
                }
            } => update,
        }
    })
    .await
    .expect("the kept route is evaluated again");
    assert_eq!(announced, Prefix::V4(prefix(INVALID)));
    f.assert_wire_silent().await;
}

/// Every route of a new connection is judged as it arrives, so a refresh owed
/// on the one before it must not ask for them twice.
#[tokio::test]
async fn a_new_connection_drops_an_owed_refresh() {
    let mut f = fixture(vrps(vec![]), deny_invalid(true)).await;
    f.session.owed_import_refresh.ask(false);
    f.session.drive_fsm(Event::TcpConnectionFails).await;
    assert_eq!(f.session.fsm.state(), SessionState::Idle);
    let (client, _server) = connected_stream_pair().await;
    f.session.test_install_stream(client);
    establish_test_session(&mut f.session, 65002).await;
    assert!(f.session.owed_import_refresh.take().is_none());
}

/// Queued re-evaluation sends routes to the RIB, so it waits behind a spent
/// ingest budget as peer input does, and runs once the RIB returns it.
/// Red proof: a run loop that lets re-evaluation run behind the gate
/// delivers the route while the budget is spent.
#[tokio::test]
async fn queued_revalidation_waits_behind_a_spent_ingest_budget() {
    use rustbgpd_rib::ingest_budget::{INGEST_BUDGET_ROUTES, IngestBudget};
    let mut f = fixture(vrps(vec![vrp(INVALID, 65099)]), deny_invalid(true)).await;
    f.announce(INVALID).await;
    f.rib_routes();
    let budget = IngestBudget::new();
    f.session.ingest_budget = Some(Arc::clone(&budget));
    // The RIB still holds a budget's worth of this session's routes.
    let unfinished = budget.charge(INGEST_BUDGET_ROUTES);
    f.announce(VALID).await;
    assert!(f.session.ingest_gate_closed);
    let _accepted = f.rib_rx.try_recv().unwrap();
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    f.session.commands = cmd_rx;
    f.validation
        .send_replace(vrps(vec![vrp(INVALID, 65099), vrp(INVALID, 65002)]));
    let Fixture {
        mut session,
        mut rib_rx,
        validation: _validation,
        server: _server,
    } = f;

    let run = session.run();
    let steps = tokio::time::timeout(Duration::from_secs(10), async {
        let (reply, answer) = oneshot::channel();
        cmd_tx
            .send(PeerCommand::RevalidateImport {
                delta: changed_vrps(vec![vrp(INVALID, 65002)]),
                reply,
            })
            .await
            .unwrap();
        assert_eq!(
            answer.await.unwrap(),
            ImportRevalidation::Local {
                refresh_families: Vec::new()
            }
        );
        // Each turn of the run loop is a chance for re-evaluation to run.
        for _ in 0..64 {
            let (reply, state) = oneshot::channel();
            cmd_tx
                .send(PeerCommand::QueryState { reply })
                .await
                .unwrap();
            state.await.unwrap();
        }
        assert!(
            rib_rx.try_recv().is_err(),
            "re-evaluation waits behind the gate"
        );
        drop(unfinished);
        rib_rx.recv().await.unwrap()
    });
    let update = tokio::select! {
        result = run => panic!("run() ended behind the gate: {result:?}"),
        update = steps => update.expect("returned budget resumes the re-evaluation"),
    };
    let RibUpdate::RoutesReceived { announced, .. } = update.unmetered() else {
        panic!("the re-evaluated route reaches the RIB");
    };
    assert_eq!(announced[0].prefix, Prefix::V4(prefix(INVALID)));
}

/// Replay re-runs attribute normalization on retained input, but the
/// discards were counted once when the UPDATE was received.
#[tokio::test]
async fn replay_normalizes_discarded_attributes_without_recounting_them() {
    let mut f = fixture_with(
        vrps(vec![vrp(INVALID, 65099)]),
        deny_invalid(true),
        |config| {
            config.discard_path_attributes = Arc::from([4]);
        },
    )
    .await;
    let update = UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: prefix(INVALID),
        }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::Med(4),
            // RFC 7606 §7.9: discarded when received from an external peer.
            PathAttribute::OriginatorId(Ipv4Addr::new(192, 0, 2, 9)),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    f.session.process_update(update).await;
    assert_eq!(f.retained(INVALID), Some(false));
    let counted = counter_samples(&f.session.metrics, "bgp_path_attribute_discarded_total");
    assert_eq!(counted.len(), 2, "MED and ORIGINATOR_ID: {counted:?}");

    f.revalidate(
        vrps(vec![vrp(INVALID, 65099), vrp(INVALID, 65002)]),
        changed_vrps(vec![vrp(INVALID, 65002)]),
    )
    .await;

    let Ok(RibUpdate::RoutesReceived { announced, .. }) = f.rib_rx.try_recv() else {
        panic!("the replay admits the route");
    };
    assert_eq!(announced.len(), 1);
    assert!(
        announced[0]
            .attributes
            .iter()
            .all(|attr| !matches!(attr.type_code(), 4 | 9)),
        "the replayed route excludes the discarded attributes"
    );
    assert_eq!(
        counter_samples(&f.session.metrics, "bgp_path_attribute_discarded_total"),
        counted,
        "the replay does not count the received discards again"
    );
}

/// A scoped session without capability 77 accepts BIRD's 32-octet
/// `[::, fe80::x]` next hop and stores the link-local alone. A local replay
/// must validate and normalize that input as the first receipt did, not
/// withdraw it as a bare link-local next hop.
#[tokio::test]
async fn replay_keeps_unspecified_global_link_local_route_without_capability_77() {
    let link_local: Ipv6Addr = "fe80::2".parse().unwrap();
    // With capability 77 a bare 16-octet link-local is stored the same way.
    let bird: &[Ipv6Addr] = &[Ipv6Addr::UNSPECIFIED, link_local];
    for (afi, capability_77, next_hop) in [
        (Afi::Ipv4, false, bird),
        (Afi::Ipv6, false, bird),
        (Afi::Ipv6, true, &[link_local][..]),
    ] {
        let route_prefix = unicast_prefix(afi);
        let (address, length) = match route_prefix {
            Prefix::V4(p) => (IpAddr::V4(p.addr), p.len),
            Prefix::V6(p) => (IpAddr::V6(p.addr), p.len),
        };
        let vrp = |origin_asn| VrpEntry {
            prefix: address,
            prefix_len: length,
            max_len: length,
            origin_asn,
        };
        let mut f = fixture(vrps(vec![vrp(65099)]), deny_invalid(true)).await;
        configure_scoped_link_local_peer(&mut f.session);
        let mut neg = negotiated_session(65002, true);
        neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        neg.link_local_next_hop = capability_77;
        install_test_negotiated_session(&mut f.session, neg);
        f.session
            .process_update(raw_unicast_mp_reach_update(afi, next_hop, 0))
            .await;
        assert_eq!(f.rib_routes(), (vec![], vec![]), "{afi:?}: RPKI invalid");
        assert_eq!(
            f.session
                .validation_retention
                .as_ref()
                .unwrap()
                .retained(&(route_prefix, 0)),
            Some(false)
        );

        f.validation
            .send_replace(vrps(vec![vrp(65099), vrp(65002)]));
        assert!(matches!(
            f.session.revalidate_import(&changed_vrps(vec![vrp(65002)])),
            ImportRevalidation::Local { .. }
        ));
        while f.session.revalidation_pending() {
            f.session.advance_revalidation().await;
        }
        let mut announced = Vec::new();
        while let Ok(update) = f.rib_rx.try_recv() {
            if let RibUpdate::RoutesReceived {
                announced: routes,
                withdrawn,
                ..
            } = update
            {
                assert!(withdrawn.is_empty(), "{afi:?}: replay withdrew the route");
                announced.extend(routes.iter().cloned());
            }
        }
        assert_eq!(
            announced.len(),
            1,
            "{afi:?} capability_77={capability_77}: replay admits the route"
        );
        assert_eq!(announced[0].prefix, route_prefix);
        assert_eq!(announced[0].next_hop, IpAddr::V6(link_local));
        assert_eq!(announced[0].link_local_next_hop, None);
        assert_eq!(announced[0].next_hop_scope.as_ref().unwrap().ifindex, 7);
        assert_single_malformed_disposition(&f.session, "none");
        f.assert_wire_silent().await;
    }
}

fn next_announced_route(f: &mut Fixture) -> rustbgpd_rib::Route {
    let update = f
        .rib_rx
        .try_recv()
        .unwrap_or_else(|error| panic!("expected route update: {error}"));
    let RibUpdate::RoutesReceived { announced, .. } = update else {
        panic!("expected RoutesReceived");
    };
    announced
        .into_iter()
        .next()
        .expect("route update carries an announcement")
}

/// Local validation replay is not a peer advertisement. The route's receive
/// timestamp feeds MRT `originated_time` and the API's
/// `received_at_epoch_seconds`; replay must preserve it instead of resetting
/// the route age to the re-evaluation time.
#[tokio::test]
async fn local_revalidation_preserves_received_at_for_mrt_originated_time() {
    let mut f = fixture(vrps(vec![vrp(VALID, 65002)]), deny_invalid(true)).await;
    f.announce(VALID).await;
    let first = next_announced_route(&mut f);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    f.revalidate(
        vrps(vec![vrp(VALID, 65002), vrp(VALID, 65099)]),
        changed_vrps(vec![vrp(VALID, 65099)]),
    )
    .await;
    let second = next_announced_route(&mut f);
    assert_eq!(first.prefix, second.prefix);
    assert_eq!(
        first.received_at, second.received_at,
        "local validation replay must not change the peer receive timestamp"
    );
}

#[tokio::test]
async fn wire_update_updates_received_at() {
    let mut f = fixture(vrps(vec![vrp(VALID, 65002)]), deny_invalid(true)).await;
    f.announce(VALID).await;
    let first = next_announced_route(&mut f);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    f.announce(VALID).await;
    let second = next_announced_route(&mut f);
    assert_eq!(first.prefix, second.prefix);
    assert!(
        second.received_at > first.received_at,
        "a real peer UPDATE must stamp the new receive time"
    );
}

/// Rules 2 & 3 for `local_asn_mode = "prepend-both"`:
/// - `ValidationRetention` keeps wire attributes (without `local_asn`), so an
///   ASPA delta on `local_asn` queues nothing and `ListPrePolicyRoutes` shows
///   the wire path as received.
/// - `ListRejectedRoutes` shows the path evaluated by import policy (`[local_asn, ...]`).
/// - BMP `rib_in_pre` carries the raw wire UPDATE without `local_asn`.
/// - `local_asn` is added exactly once across ASPA local revalidation, policy
///   reload over kept routes, and soft reset in (re-received wire UPDATE).
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end prepend-both exact-once verification across BMP, pre-policy, rejected, ASPA replay, policy reload, and soft reset"
)]
async fn prepend_both_added_once_across_revalidation_reload_soft_reset_and_views() {
    let mut f = fixture_with(
        aspa(vec![(65004, 65099), (65003, 65002)]),
        deny_invalid(false),
        |config| {
            config.peer = config
                .peer
                .clone()
                .with_local_asn(65100)
                .with_local_asn_mode(rustbgpd_fsm::LocalAsnMode::PrependBoth);
            config.retain_pre_policy = true;
            config.reject_retention_enabled = true;
        },
    )
    .await;
    let (bmp_tx, mut bmp_rx) = mpsc::channel(16);
    f.session.bmp_tx = Some(bmp_tx);

    let drain_routes = |rib_rx: &mut mpsc::Receiver<RibUpdate>| -> (Vec<Route>, Vec<Prefix>) {
        let mut announced = Vec::new();
        let mut withdrawn = Vec::new();
        while let Ok(update) = rib_rx.try_recv() {
            if let RibUpdate::RoutesReceived {
                announced: routes,
                withdrawn: gone,
                ..
            } = update
            {
                announced.extend(routes);
                withdrawn.extend(gone.into_iter().map(|(p, _)| p));
            }
        }
        (announced, withdrawn)
    };

    // Feed real wire frames through `process_read_buffer` so BMP `rib_in_pre`
    // and `process_update` run in production order.
    let invalid_upd = announce_from(INVALID, vec![65002, 65004]);
    let valid_upd = announce_from(VALID, vec![65002, 65003]);
    let encoded_valid =
        rustbgpd_wire::encode_message(&rustbgpd_wire::Message::Update(valid_upd)).unwrap();
    f.session.read_buf.buf.extend_from_slice(&encoded_valid);
    f.session.process_read_buffer().await;
    f.session.process_update(invalid_upd).await;

    let (announced, _) = drain_routes(&mut f.rib_rx);
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, Prefix::V4(prefix(VALID)));
    assert_eq!(
        announced[0].as_path().unwrap().asns().collect::<Vec<_>>(),
        vec![65100, 65002, 65003],
        "stored post-policy route must prepend local_asn once"
    );

    // BMP rib_in_pre carries raw wire path without local_asn.
    let bmp_event = bmp_rx.try_recv().expect("BMP rib_in_pre event");
    let rustbgpd_bmp::BmpEvent::RouteMonitoring { update_pdu, .. } = bmp_event else {
        panic!("expected RouteMonitoring");
    };
    let mut bmp_body = update_pdu.slice(rustbgpd_wire::constants::HEADER_LEN..);
    let bmp_len = bmp_body.len();
    let bmp_parsed = UpdateMessage::decode(&mut bmp_body, bmp_len)
        .unwrap()
        .parse(true, false, &[])
        .unwrap();
    let bmp_path = bmp_parsed
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p.asns().collect::<Vec<_>>()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        bmp_path,
        vec![65002, 65003],
        "BMP rib_in_pre must carry wire path as received without local_asn"
    );

    // API pre-policy view shows wire path without local_asn.
    let (pre_tx, mut pre_rx) = oneshot::channel();
    f.session.answer_pre_policy_routes(None, None, 10, pre_tx);
    let pre_page = pre_rx.try_recv().unwrap();
    assert_eq!(pre_page.routes.len(), 2);
    for entry in &pre_page.routes {
        let asns = entry.route.as_path().unwrap().asns().collect::<Vec<_>>();
        assert!(
            !asns.contains(&65100),
            "ListPrePolicyRoutes must show wire path without added local_asn, got {asns:?}"
        );
    }

    // API rejected-routes view shows the path import policy evaluated ([local_asn, ...]).
    let (rej_tx, mut rej_rx) = oneshot::channel();
    f.session
        .answer_list_rejected_routes(None, Some(10), rej_tx);
    let rej_reply = rej_rx.try_recv().unwrap();
    assert_eq!(rej_reply.entries.len(), 1);
    assert_eq!(rej_reply.entries[0].1.as_path, "65100 65002 65004");

    // Rule 2 (`validation_retention.rs:1162`): ASPA delta for local_asn (65100)
    // must NOT queue any retained route because kept attrs do not contain 65100.
    f.validation
        .send_replace(aspa(vec![(65004, 65099), (65003, 65002), (65100, 65099)]));
    assert!(matches!(
        f.session.revalidate_import(&changed_asns(&[65100])),
        ImportRevalidation::Local { .. }
    ));
    assert!(
        !f.session.revalidation_pending(),
        "ValidationRetention ASPA delta on local_asn must not match wire-kept routes"
    );

    // Flip ASPA: 65004 becomes Valid, 65003 becomes Invalid. Replayed kept route
    // must add local_asn exactly ONCE.
    f.revalidate(
        aspa(vec![(65004, 65002), (65003, 65099)]),
        changed_asns(&[65003, 65004]),
    )
    .await;
    let (announced, withdrawn) = drain_routes(&mut f.rib_rx);
    assert_eq!(withdrawn, vec![Prefix::V4(prefix(VALID))]);
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, Prefix::V4(prefix(INVALID)));
    assert_eq!(
        announced[0].as_path().unwrap().asns().collect::<Vec<_>>(),
        vec![65100, 65002, 65004],
        "ASPA replay over kept routes must add local_asn exactly once"
    );

    // Policy reload over kept routes (permit all) + replay: local_asn added ONCE.
    f.session.install_import_policy(Some(import_chain(vec![])));
    let (rr_tx, rr_rx) = oneshot::channel();
    let _ = f
        .session
        .handle_command(PeerCommand::SendRouteRefresh {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            replay_retained: true,
            only_if_owed: false,
            ticket: crate::CommandTicket::default(),
            reply: rr_tx,
        })
        .await;
    rr_rx.await.unwrap().unwrap();
    while f.session.revalidation_pending() {
        f.session.advance_revalidation().await;
    }
    let (reloaded, _) = drain_routes(&mut f.rib_rx);
    assert_eq!(reloaded.len(), 2);
    for route in &reloaded {
        let asns = route.as_path().unwrap().asns().collect::<Vec<_>>();
        assert_eq!(
            asns.iter().filter(|&&asn| asn == 65100).count(),
            1,
            "policy reload over kept routes must prepend local_asn exactly once, got {asns:?}"
        );
    }

    // Soft reset in (peer resends wire UPDATE): local_asn added ONCE.
    f.session
        .process_update(announce_from(INVALID, vec![65002, 65004]))
        .await;
    let (refreshed, _) = drain_routes(&mut f.rib_rx);
    assert_eq!(refreshed.len(), 1);
    assert_eq!(
        refreshed[0].as_path().unwrap().asns().collect::<Vec<_>>(),
        vec![65100, 65002, 65004],
        "soft reset in must prepend local_asn exactly once"
    );
}
