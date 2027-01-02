//! Per-peer export disposition of a locally injected unicast route
//! (`QueryLocalRouteExport`): committed only for this exact local source,
//! withheld with a bounded reason, or pending, one row per registered peer.

use super::*;
use rustbgpd_rpki::{VrpEntry, VrpTable};

use crate::PeerId;
use crate::test_support::peer_v4;
use crate::update::{
    ExportDestination, LocalRouteExports, PeerRouteExport, RouteExportCursor,
    RouteExportDisposition, RouteExportPage, RouteExportPageError, RouteExportVersion,
};

fn manager() -> (RibManager, mpsc::Sender<RibUpdate>) {
    let (tx, rx) = mpsc::channel(8);
    (
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()),
        tx,
    )
}

fn peer_up(
    manager: &mut RibManager,
    peer: PeerId,
    sendable_families: Vec<(Afi, Safi)>,
    export_policy: Option<rustbgpd_policy::PolicyChain>,
    add_path_send_max: u32,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    peer_up_with(
        manager,
        peer,
        sendable_families,
        export_policy,
        add_path_send_max,
        capacity,
        false,
    )
}

fn peer_up_with(
    manager: &mut RibManager,
    peer: PeerId,
    sendable_families: Vec<(Afi, Safi)>,
    export_policy: Option<rustbgpd_policy::PolicyChain>,
    add_path_send_max: u32,
    capacity: usize,
    per_client_best: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(capacity);
    let add_path_send_families = if add_path_send_max > 0 {
        add_path_limits(sendable_families.clone(), add_path_send_max)
    } else {
        vec![]
    };
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65_010,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy,
        sendable_families,
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best,
        interpret_rfc1997: true,
        add_path_send_families,
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

/// A local route as `AddPath` builds it: next-hop self, empty `AS_PATH`.
fn local_route(prefix: Prefix, path_id: u32) -> Route {
    let mut route = match prefix {
        Prefix::V4(v4) => make_route(v4, Ipv4Addr::UNSPECIFIED),
        Prefix::V6(v6) => make_v6_route(v6, Ipv6Addr::UNSPECIFIED),
    };
    set_peer(&mut route, LOCAL_PEER);
    route.origin_type = crate::route::RouteOrigin::Local;
    route.path_id = path_id;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
    ]);
    route
}

fn inject(manager: &mut RibManager, route: Route) {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    rx.try_recv().unwrap().unwrap();
}

type Resume = Option<(RouteExportCursor, RouteExportVersion)>;

fn query_keys(
    manager: &mut RibManager,
    keys: &[(Prefix, u32)],
    named: Option<Vec<ExportDestination>>,
    resume: Resume,
    page_size: usize,
) -> Result<RouteExportPage, RouteExportPageError> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryLocalRouteExport {
        keys: keys.iter().copied().map(Some).collect(),
        managed: named,
        resume,
        page_size,
        reply,
    });
    rx.try_recv().unwrap()
}

fn query(
    manager: &mut RibManager,
    prefix: Prefix,
    path_id: u32,
    resume: Resume,
    page_size: usize,
) -> Result<RouteExportPage, RouteExportPageError> {
    query_keys(manager, &[(prefix, path_id)], None, resume, page_size)
}

/// Where the walk `page` belongs to resumes.
fn resume_of(page: &RouteExportPage) -> Resume {
    page.next.clone().map(|cursor| (cursor, page.version))
}

/// A page that lists one key and finds no local route for it.
fn not_found(key: usize) -> Vec<LocalRouteExports> {
    vec![LocalRouteExports {
        key,
        found: false,
        peers: vec![],
    }]
}

fn row(page: &RouteExportPage, peer: PeerId) -> &PeerRouteExport {
    page.routes
        .iter()
        .flat_map(|route| &route.peers)
        .find(|row| row.peer == peer.addr())
        .unwrap()
}

fn v4(octet: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet))
}

fn v4_prefix() -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 7), 32))
}

/// The prefixd shape: an IPv6 RTBH route toward an IPv4-transport eBGP
/// session that withheld IPv6 unicast for lack of a next hop, beside a
/// session that exports it.
#[test]
fn withheld_family_is_reported_beside_a_committed_peer() {
    let (mut manager, _tx) = manager();
    let withheld = PeerId::from_addr(v4(1));
    let normal = PeerId::from_addr(v4(2));
    manager.handle_update(RibUpdate::SetPeerWithheldFamilies {
        peer: withheld,
        session_id: 0,
        families: vec![(
            (Afi::Ipv6, Safi::Unicast),
            crate::update::ExactExportErrorCode::MissingIpv6NextHop,
        )],
    });
    let _withheld_rx = peer_up(&mut manager, withheld, ipv4_sendable(), None, 0, 64);
    let _normal_rx = peer_up(&mut manager, normal, dual_stack_sendable(), None, 0, 64);

    let prefix = Prefix::V6(Ipv6Prefix::new("2001:db8::7".parse().unwrap(), 128));
    inject(&mut manager, local_route(prefix, 0));

    let page = query(&mut manager, prefix, 0, None, 10).unwrap();
    assert_eq!(peers_of(&page).len(), 2);
    assert!(page.next.is_none());
    let suppressed = row(&page, withheld);
    assert_eq!(suppressed.disposition, RouteExportDisposition::Withheld);
    assert_eq!(suppressed.reason, "family_suppressed:missing_ipv6_next_hop");
    let committed = row(&page, normal);
    assert_eq!(committed.disposition, RouteExportDisposition::Committed);
    assert_eq!(committed.reason, "");

    // A family the session never negotiated is a different reason.
    let v4_only = PeerId::from_addr(v4(3));
    let _v4_rx = peer_up(&mut manager, v4_only, ipv4_sendable(), None, 0, 64);
    let page = query(&mut manager, prefix, 0, None, 10).unwrap();
    assert_eq!(row(&page, v4_only).reason, "family_not_negotiated");
}

/// Another source winning best path for the same prefix is never this
/// route's export, even though the peer's Adj-RIB-Out holds a route for
/// the prefix that is in sync with the winner.
#[test]
fn another_source_for_the_same_prefix_is_not_committed() {
    let (mut manager, _tx) = manager();
    let target = PeerId::from_addr(v4(2));
    let source = Ipv4Addr::new(10, 0, 0, 9);
    let _target_rx = peer_up(&mut manager, target, ipv4_sendable(), None, 0, 64);
    let _source_rx = peer_up(&mut manager, peer_v4(source), ipv4_sendable(), None, 0, 64);
    let prefix = v4_prefix();
    assert!(manager.grouped_member_of(target).is_some());
    assert!(
        manager.adj_ribs_out[&target]
            .local_export_sources()
            .next()
            .is_none()
    );
    inject(&mut manager, local_route(prefix, 0));
    assert_eq!(
        manager.adj_ribs_out[&target]
            .local_export_source(&prefix, 0)
            .map(|source| source.path_id),
        Some(0),
        "the first local announcement installs provenance"
    );
    let untouched = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 7), 32));
    inject(&mut manager, local_route(untouched, 17));
    let Prefix::V4(v4_prefix) = prefix else {
        unreachable!()
    };
    // An iBGP-learned route with a higher LOCAL_PREF out-selects it.
    let mut better = make_route_with_lp(v4_prefix, source, 200);
    better.origin_type = crate::route::RouteOrigin::Ibgp;
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![better],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    assert_eq!(manager.loc_rib.get(&prefix).unwrap().peer, peer_v4(source));
    assert_eq!(
        manager.adj_ribs_out[&target].local_export_source(&prefix, 0),
        None
    );
    assert_eq!(
        manager.adj_ribs_out[&target]
            .local_export_source(&untouched, 0)
            .map(|source| source.path_id),
        Some(17),
        "a remote replacement preserves unrelated local provenance"
    );
    // The target's advertised state holds the winner, in sync.
    let (reply, mut explained) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer: target,
        prefix,
        rd: None,
        labeled: false,
        source: None,
        reply,
    });
    let winner = explained.try_recv().unwrap().unwrap();
    assert_eq!(winner.route_peer, Some(peer_v4(source)));
    assert!(winner.already_advertised);

    let page = query(&mut manager, prefix, 0, None, 10).unwrap();
    let export = row(&page, target);
    assert_eq!(export.disposition, RouteExportDisposition::Withheld);
    assert_eq!(export.reason, "not_selected");
}

/// The selected sibling's validation deny belongs to that path, not to the
/// `not_selected` row that reports this local route.
#[test]
fn not_selected_row_does_not_copy_the_selected_path_validation_deny() {
    let (mut manager, _tx) = manager();
    let target = PeerId::from_addr(v4(2));
    let source = Ipv4Addr::new(10, 0, 0, 9);
    let prefix = v4_prefix();
    let _target_rx = peer_up(
        &mut manager,
        target,
        ipv4_sendable(),
        Some(deny_prefixes_if_rpki(&[prefix], RpkiValidation::Invalid)),
        0,
        64,
    );
    let _source_rx = peer_up(&mut manager, peer_v4(source), ipv4_sendable(), None, 0, 64);
    inject(&mut manager, local_route(prefix, 0));
    let Prefix::V4(v4_prefix) = prefix else {
        unreachable!()
    };
    let mut better = make_route_with_lp(v4_prefix, source, 200);
    better.origin_type = crate::route::RouteOrigin::Ibgp;
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![better],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    manager.handle_update(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate::new(
            Arc::new(VrpTable::new(vec![VrpEntry {
                prefix: v4_prefix.addr.into(),
                prefix_len: v4_prefix.len,
                max_len: v4_prefix.len,
                origin_asn: 65_002,
            }])),
            None,
        )
        .into(),
        admission: None,
    });
    assert_eq!(manager.loc_rib.get(&prefix).unwrap().peer, peer_v4(source));
    let page = query(&mut manager, prefix, 0, None, 10).unwrap();
    let export = row(&page, target);
    assert_eq!(export.disposition, RouteExportDisposition::Withheld);
    assert_eq!(export.reason, "not_selected");
    assert_eq!(export.explain_code, "policy_denied");
    assert_eq!(export.deny_validation, Vec::<String>::new());
}

/// With a local origin ASN the local path is Valid while the higher
/// `LOCAL_PREF` received path is Invalid. Without validation ranking the
/// received path wins and the local row is `not_selected`; with ranking the
/// local path wins and its export is committed.
#[test]
fn local_route_export_follows_validation_ranking() {
    let prefix = v4_prefix();
    let target = PeerId::from_addr(v4(2));
    let source = Ipv4Addr::new(10, 0, 0, 9);
    for (ranking, local_selected) in [
        (crate::ValidationRanking::Off, false),
        (crate::ValidationRanking::On, true),
    ] {
        let (manager, _tx) = manager();
        let mut manager = manager
            .with_validation_ranking(ranking)
            .with_local_as(65_002);
        let _target_rx = peer_up(
            &mut manager,
            target,
            ipv4_sendable(),
            Some(deny_prefixes_if_rpki(&[prefix], RpkiValidation::Invalid)),
            0,
            64,
        );
        let _source_rx = peer_up(&mut manager, peer_v4(source), ipv4_sendable(), None, 0, 64);
        inject(&mut manager, local_route(prefix, 0));
        let Prefix::V4(v4_prefix) = prefix else {
            unreachable!()
        };
        let mut better = make_route_with_lp(v4_prefix, source, 200);
        better.origin_type = crate::route::RouteOrigin::Ibgp;
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vec![better],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        manager.handle_update(RibUpdate::ValidationTables {
            update: rustbgpd_rpki::RpkiTableUpdate::new(
                Arc::new(VrpTable::new(vec![VrpEntry {
                    prefix: v4_prefix.addr.into(),
                    prefix_len: v4_prefix.len,
                    max_len: v4_prefix.len,
                    origin_asn: 65_002,
                }])),
                None,
            )
            .into(),
            admission: None,
        });
        while manager.advance_validation_walk() {}
        let expected = if local_selected {
            PeerId::LOCAL
        } else {
            peer_v4(source)
        };
        assert_eq!(
            manager.loc_rib.get(&prefix).unwrap().peer,
            expected,
            "{ranking:?}"
        );
        let page = query(&mut manager, prefix, 0, None, 10).unwrap();
        let export = row(&page, target);
        if local_selected {
            assert_eq!(
                export.disposition,
                RouteExportDisposition::Committed,
                "{ranking:?}"
            );
            assert_eq!(export.reason, "", "{ranking:?}");
        } else {
            assert_eq!(
                export.disposition,
                RouteExportDisposition::Withheld,
                "{ranking:?}"
            );
            assert_eq!(export.reason, "not_selected", "{ranking:?}");
            assert_eq!(export.explain_code, "policy_denied", "{ranking:?}");
            assert_eq!(export.deny_validation, Vec::<String>::new(), "{ranking:?}");
        }
    }
}

/// Two local paths for one prefix with identical content: the peer's
/// Adj-RIB-Out entry is byte-identical for either, so only the source
/// identity check tells the selected path from the other one.
#[test]
fn another_local_path_id_is_not_committed() {
    let (mut manager, _tx) = manager();
    let target = PeerId::from_addr(v4(2));
    let _target_rx = peer_up(&mut manager, target, ipv4_sendable(), None, 0, 64);
    let prefix = v4_prefix();
    inject(&mut manager, local_route(prefix, 1));
    inject(&mut manager, local_route(prefix, 2));
    let selected = manager.loc_rib.get(&prefix).unwrap().path_id;
    let other = if selected == 1 { 2 } else { 1 };

    let page = query(&mut manager, prefix, selected, None, 10).unwrap();
    assert_eq!(
        row(&page, target).disposition,
        RouteExportDisposition::Committed
    );
    let page = query(&mut manager, prefix, other, None, 10).unwrap();
    let export = row(&page, target);
    assert_eq!(export.disposition, RouteExportDisposition::Withheld);
    assert_eq!(export.reason, "not_selected");
}

#[test]
fn explain_distinguishes_identical_local_replacements_add_path() {
    check_pending_local_replacement(1);
}

#[test]
fn explain_distinguishes_identical_local_replacements_per_client() {
    check_pending_local_replacement(0);
}

fn check_pending_local_replacement(send_max: u32) {
    let peer = PeerId::from_addr(v4(4));
    let prefix = v4_prefix();
    let (mut manager, _tx) = manager();
    let mut rx = peer_up_with(
        &mut manager,
        peer,
        ipv4_sendable(),
        deferred_unicast_policy(true, false),
        send_max,
        64,
        send_max == 0,
    );
    assert!(manager.grouped_member_of(peer).is_none());
    inject(&mut manager, local_route(prefix, 1));
    let _ = deferred_unicast_drain(&mut rx);
    let writer = manager.outbound_peers[&peer].clone();
    let occupied: Vec<_> = std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
    withdraw(&mut manager, prefix, 1);
    inject(&mut manager, local_route(prefix, 2));
    assert_eq!(
        manager.adj_ribs_out[&peer]
            .local_export_source(&prefix, send_max)
            .unwrap()
            .path_id,
        1
    );

    let explain = |manager: &mut RibManager| {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
            peer,
            prefix,
            rd: None,
            labeled: false,
            source: (send_max != 0).then_some(crate::update::RouteSourceIdentity {
                peer: LOCAL_PEER,
                path_id: 2,
            }),
            reply,
        });
        let result = response.try_recv().unwrap().unwrap();
        assert_eq!(result.route_path_id, Some(2));
        assert_eq!(result.path_id, send_max);
        result
    };
    let pending = explain(&mut manager);
    assert!(!pending.already_advertised, "{pending:?}");
    assert!(
        pending
            .gates
            .iter()
            .any(|step| step.code == "staged_announce")
    );
    drop(occupied);
    manager.resync_dirty_peers_bounded();
    let admitted = explain(&mut manager);
    assert!(admitted.already_advertised, "{admitted:?}");
}

/// An Add-Path send peer is explained for this exact source and reports
/// its outbound rank; export policy is a withheld reason of its own.
#[test]
fn add_path_rank_and_export_policy() {
    let (mut manager, _tx) = manager();
    let add_path = PeerId::from_addr(v4(4));
    let denied = PeerId::from_addr(v4(5));
    let prefix = v4_prefix();
    let _add_path_rx = peer_up(&mut manager, add_path, ipv4_sendable(), None, 2, 64);
    let _denied_rx = peer_up(
        &mut manager,
        denied,
        ipv4_sendable(),
        Some(deny_prefixes_chain(&[prefix])),
        0,
        64,
    );
    inject(&mut manager, local_route(prefix, 0));

    let page = query(&mut manager, prefix, 0, None, 10).unwrap();
    let ranked = row(&page, add_path);
    assert_eq!(ranked.disposition, RouteExportDisposition::Committed);
    assert_eq!(ranked.advertised_path_id, 1);
    let export = row(&page, denied);
    assert_eq!(export.disposition, RouteExportDisposition::Withheld);
    assert_eq!(export.reason, "export_policy");
    assert_eq!(export.explain_code, "policy_denied");
    // A prefix-only deny tests no validation state.
    assert_eq!(export.deny_validation, Vec::<String>::new());
}

/// `deny_prefixes_chain` with the RPKI condition added to each statement.
fn deny_prefixes_if_rpki(prefixes: &[Prefix], state: RpkiValidation) -> PolicyChain {
    let mut chain = deny_prefixes_chain(prefixes);
    for statement in &mut chain.policies[0].policy.entries {
        statement.match_rpki_validation = Some(state);
    }
    PolicyChain::from_named(chain.policies)
}

fn rpol_chain(source: &str, name: &str) -> PolicyChain {
    let compiled = rustbgpd_policy::rpol::RpolFile::parse(source)
        .expect("clean rpol")
        .compile_policy(name, &[], &mut rustbgpd_policy::sets::SetStore::new())
        .expect("policy exists");
    PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        name.to_string(),
        Arc::new(compiled),
    )])
}

/// An ROV deny names the validation state its deciding statement tests,
/// on the single-best and the Add-Path explain arms, whether the policy is
/// TOML (prefix AND RPKI) or rpol.
#[test]
fn rpki_invalid_deny_names_the_validation_state() {
    let (mut manager, _tx) = manager();
    let prefix = v4_prefix();
    let toml = PeerId::from_addr(v4(1));
    let toml_add_path = PeerId::from_addr(v4(2));
    let rpol = PeerId::from_addr(v4(3));
    let rov = || deny_prefixes_if_rpki(&[prefix], RpkiValidation::Invalid);
    let _toml_rx = peer_up(&mut manager, toml, ipv4_sendable(), Some(rov()), 0, 64);
    let _add_path_rx = peer_up(
        &mut manager,
        toml_add_path,
        ipv4_sendable(),
        Some(rov()),
        2,
        64,
    );
    let _rpol_rx = peer_up(
        &mut manager,
        rpol,
        ipv4_sendable(),
        Some(rpol_chain(
            "policy rov { term invalid { if route.rpki == invalid { reject } } \
             term rest { accept } }",
            "rov",
        )),
        0,
        64,
    );
    let mut route = local_route(prefix, 0);
    route.validation_state = RpkiValidation::Invalid;
    inject(&mut manager, route);

    let page = query(&mut manager, prefix, 0, None, 10).unwrap();
    for peer in [toml, toml_add_path, rpol] {
        let export = row(&page, peer);
        assert_eq!(export.disposition, RouteExportDisposition::Withheld);
        assert_eq!(export.reason, "export_policy");
        assert_eq!(export.explain_code, "policy_denied");
        assert_eq!(export.deny_validation, ["rpki_invalid"], "peer {peer}");
    }
}

/// An RPKI-valid route that an earlier RPKI statement permits and a later
/// policy's prefix statement denies: the deciding statement tests no
/// validation state, so the deny is a plain policy deny.
#[test]
fn deny_after_an_rpki_permit_names_no_validation_state() {
    let (mut manager, _tx) = manager();
    let prefix = v4_prefix();
    let target = PeerId::from_addr(v4(1));
    let mut permit_valid = deny_prefixes_if_rpki(&[prefix], RpkiValidation::Valid);
    permit_valid.policies[0].policy.entries[0].action = rustbgpd_policy::PolicyAction::Permit;
    let mut policies = permit_valid.policies;
    policies.extend(deny_prefixes_chain(&[prefix]).policies);
    let _rx = peer_up(
        &mut manager,
        target,
        ipv4_sendable(),
        Some(PolicyChain::from_named(policies)),
        0,
        64,
    );
    let mut route = local_route(prefix, 0);
    route.validation_state = RpkiValidation::Valid;
    inject(&mut manager, route);

    let page = query(&mut manager, prefix, 0, None, 10).unwrap();
    let export = row(&page, target);
    assert_eq!(export.reason, "export_policy");
    assert_eq!(export.explain_code, "policy_denied");
    assert_eq!(export.deny_validation, Vec::<String>::new());
}

#[test]
fn missing_export_policy_blocks_admission_before_candidate_policy() {
    for (send_max, per_client) in [(1, false), (0, false), (0, true)] {
        let (mut manager, _tx) = manager();
        let target = PeerId::from_addr(v4(6));
        let prefix = v4_prefix();
        let _rx = peer_up_with(
            &mut manager,
            target,
            ipv4_sendable(),
            Some(super::export_explain::missing_export_policy()),
            send_max,
            64,
            per_client,
        );
        let mut route = local_route(prefix, 0);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![
                rustbgpd_wire::COMMUNITY_NO_ADVERTISE,
            ]));
        });
        inject(&mut manager, route);
        let explanation =
            super::outbound_prefix_limits::explain_export(&mut manager, target, prefix);
        assert!(
            explanation
                .gates
                .iter()
                .all(|step| step.gate != "export_policy")
        );
        let admission = explanation.prefix_admission.expect("reserved export deny");
        assert_eq!(admission.code, "rfc8212_missing_export_policy");
        assert_eq!(admission.verdict, crate::update::ExportGateVerdict::Stop);
    }
}

/// A per-client-best peer whose export policy denies every candidate,
/// including the lone injected route, reports the policy reason.
#[test]
fn per_client_best_policy_deny_is_export_policy() {
    let (mut manager, _tx) = manager();
    let target = PeerId::from_addr(v4(6));
    let prefix = v4_prefix();
    let _rx = peer_up_with(
        &mut manager,
        target,
        ipv4_sendable(),
        Some(deny_prefixes_chain(&[prefix])),
        0,
        64,
        true,
    );
    inject(&mut manager, local_route(prefix, 0));

    let page = query(&mut manager, prefix, 0, None, 10).unwrap();
    let export = row(&page, target);
    assert_eq!(export.disposition, RouteExportDisposition::Withheld);
    assert_eq!(export.reason, "export_policy");
    assert_eq!(export.explain_code, "policy_denied");

    let Prefix::V4(p) = prefix else {
        unreachable!()
    };
    let source = Ipv4Addr::new(198, 51, 100, 9);
    let _source_rx = peer_up(&mut manager, peer_v4(source), ipv4_sendable(), None, 0, 64);
    let suppress = |mut route: Route| {
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![
                rustbgpd_wire::COMMUNITY_NO_EXPORT,
            ]));
        });
        route
    };
    let announce = |manager: &mut RibManager, sibling: Route| {
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: sibling.peer,
            announced: vec![sibling],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(manager);
    };
    let sibling = make_multipath_route(p, source, vec![65020], 100);
    announce(&mut manager, suppress(sibling.clone()));
    let page = query(&mut manager, prefix, 0, None, 10).unwrap();
    assert_eq!(row(&page, target).reason, "export_policy");

    // Conversely, when the injected route is the suppressed one, a
    // policy denial on its sibling must not be attributed to it.
    inject(&mut manager, suppress(local_route(prefix, 0)));
    announce(&mut manager, sibling);
    let page = query(&mut manager, prefix, 0, None, 10).unwrap();
    assert_eq!(row(&page, target).reason, "export_rule");
}

/// Tag that a condition stops before export policy.
const CONDITION_TAG: u32 = (65_000 << 16) + 100;
/// Tag that export policy permits and marks with `NO_ADVERTISE`.
const NO_ADVERTISE_TAG: u32 = (65_000 << 16) + 300;
/// Tag that export policy permits unchanged.
const PERMIT_TAG: u32 = (65_000 << 16) + 400;

/// An injected route and its optional sibling toward a per-client-best peer.
/// Export policy denies a route without one of the tags above.
fn per_client_stops(
    local: Vec<PathAttribute>,
    sibling: Option<(Vec<PathAttribute>, u32)>,
) -> (RouteExportPage, crate::update::ExplainAdvertisedRoute) {
    use crate::{ConditionalAdvertiseIf, ConditionalAdvertisement, ConditionalAdvertisementSet};
    use rustbgpd_policy::sets::PrefixSetEntry;
    use std::time::Duration;

    let prefix = v4_prefix();
    let Prefix::V4(p) = prefix else {
        unreachable!()
    };
    let target = PeerId::from_addr(v4(6));
    let source = Ipv4Addr::new(198, 51, 100, 9);
    let tagged_policy = || {
        rpol_chain(
            "policy tagged { term t { if route.communities has 65000:100 { accept } } \
             term rest { reject } }",
            "tagged",
        )
    };
    let export_policy = rpol_chain(
        "policy export { \
         term mark { if route.communities has 65000:300 { add community 65535:65282; accept } } \
         term pass { if route.communities has 65000:400 { accept } } \
         term tagged { if route.communities has 65000:100 { accept } } \
         term rest { reject } }",
        "export",
    );
    let with = |mut route: Route, added: Vec<PathAttribute>| {
        AttrSet::edit(&mut route.attributes, |attrs| attrs.extend(added));
        route
    };
    let set = ConditionalAdvertisementSet {
        definitions: vec![ConditionalAdvertisement {
            name: Arc::from("backup"),
            advertise_policy: tagged_policy(),
            advertise_if: ConditionalAdvertiseIf::Present,
            condition_prefixes: vec![PrefixSetEntry::exact(Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::new(198, 51, 100, 1),
                32,
            )))],
            condition_policy: None,
            settle_time: Duration::from_secs(5),
            retiring: false,
        }],
        attachments: [(target.addr().into(), vec![Arc::from("backup")])]
            .into_iter()
            .collect(),
    };
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_conditional_advertisements(set);
    manager.handle_update(RibUpdate::SetPeerExportContext {
        peer: target,
        session_id: 0,
        local_role: Some(rustbgpd_wire::BgpRole::Customer),
    });
    let _target_rx = peer_up_with(
        &mut manager,
        target,
        ipv4_sendable(),
        Some(export_policy),
        0,
        64,
        true,
    );
    let _source_rx = peer_up(&mut manager, peer_v4(source), ipv4_sendable(), None, 0, 64);
    inject(&mut manager, with(local_route(prefix, 0), local));
    let sibling = sibling
        .map(|(added, pref)| with(make_multipath_route(p, source, vec![65020], pref), added));
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: sibling.into_iter().collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    let page = query(&mut manager, prefix, 0, None, 10).unwrap();
    let (reply, mut explained) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer: target,
        prefix,
        rd: None,
        labeled: false,
        source: None,
        reply,
    });
    (page, explained.try_recv().unwrap().unwrap())
}

#[test]
fn per_client_best_conditional_and_policy_keeps_candidate_cause() {
    for (local_tagged, sibling_tagged, sibling_pref) in [
        (true, false, 50),
        (true, false, 200),
        (false, true, 50),
        (false, true, 200),
        (true, true, 100),
        (false, false, 100),
    ] {
        let added = |tagged: bool| {
            tagged
                .then(|| PathAttribute::Communities(vec![CONDITION_TAG]))
                .into_iter()
                .collect::<Vec<_>>()
        };
        let (page, explanation) = per_client_stops(
            added(local_tagged),
            Some((added(sibling_tagged), sibling_pref)),
        );
        let export = row(&page, PeerId::from_addr(v4(6)));
        assert_eq!(export.disposition, RouteExportDisposition::Withheld);
        let conditional = "conditional_advertisement_suppressed";
        let policy = "per_client_all_denied";
        let expected = if local_tagged {
            ("export_rule", conditional)
        } else {
            ("export_policy", "policy_denied")
        };
        assert_eq!((export.reason.as_str(), export.explain_code), expected);
        assert_eq!(explanation.decision, crate::update::ExplainDecision::Deny);
        let has = |gate, code| {
            explanation
                .gates
                .iter()
                .any(|step| step.gate == gate && step.code == code)
        };
        assert_eq!(
            has("conditional_advertisement", conditional),
            local_tagged || sibling_tagged
        );
        assert_eq!(has("best_route", policy), !local_tagged || !sibling_tagged);
    }
}

#[test]
fn per_client_selected_sibling_has_no_stop_on_the_winning_ladder() {
    for pref in [50, 200] {
        let permit = vec![PathAttribute::Communities(vec![PERMIT_TAG])];
        let (page, explained) = per_client_stops(vec![], Some((permit, pref)));
        assert_eq!(
            explained.decision,
            crate::update::ExplainDecision::Advertise
        );
        let export = row(&page, PeerId::from_addr(v4(6)));
        assert_eq!(export.reason, "not_selected");
        assert_eq!(export.explain_code, "");
        assert_eq!(export.deny_validation, Vec::<String>::new());
    }
}

/// Whatever stops the sibling, and at either rank, the injected path keeps
/// the reason it has alone.
#[test]
fn per_client_best_reason_ignores_a_stopped_sibling() {
    let communities = |tag| vec![PathAttribute::Communities(vec![tag])];
    let stops = [
        ("condition", communities(CONDITION_TAG)),
        ("policy", vec![]),
        ("policy NO_ADVERTISE", communities(NO_ADVERTISE_TAG)),
        ("NO_EXPORT", communities(rustbgpd_wire::COMMUNITY_NO_EXPORT)),
        (
            "OTC",
            vec![
                PathAttribute::Communities(vec![PERMIT_TAG]),
                PathAttribute::OnlyToCustomer(64_512),
            ],
        ),
    ];
    let target = PeerId::from_addr(v4(6));
    for (local_stop, local) in &stops {
        let (alone, _) = per_client_stops(local.clone(), None);
        let alone = row(&alone, target);
        assert_eq!(alone.disposition, RouteExportDisposition::Withheld);
        for (sibling_stop, sibling) in &stops {
            for pref in [50, 200] {
                let (page, explained) =
                    per_client_stops(local.clone(), Some((sibling.clone(), pref)));
                assert_eq!(explained.decision, crate::update::ExplainDecision::Deny);
                let both = row(&page, target);
                assert_eq!(
                    (
                        both.disposition,
                        both.reason.as_str(),
                        both.explain_code,
                        both.detail.as_str(),
                    ),
                    (
                        alone.disposition,
                        alone.reason.as_str(),
                        alone.explain_code,
                        alone.detail.as_str(),
                    ),
                    "local {local_stop}, sibling {sibling_stop} at {pref}",
                );
            }
        }
    }
}

/// A family the session did not negotiate stays withheld while that peer
/// resynchronizes another family: no resync can export it.
#[test]
fn unnegotiated_family_is_withheld_not_pending() {
    let (mut manager, _tx) = manager();
    let v4_only = PeerId::from_addr(v4(3));
    let _rx = peer_up(&mut manager, v4_only, ipv4_sendable(), None, 0, 64);
    let prefix = Prefix::V6(Ipv6Prefix::new("2001:db8::7".parse().unwrap(), 128));
    inject(&mut manager, local_route(prefix, 0));
    manager.dirty_peers.insert(v4_only);

    let page = query(&mut manager, prefix, 0, None, 10).unwrap();
    let export = row(&page, v4_only);
    assert_eq!(export.disposition, RouteExportDisposition::Withheld);
    assert_eq!(export.reason, "family_not_negotiated");
}

/// A peer whose outbound delivery failed is pending, not committed or
/// withheld: its wire state is still settling.
#[test]
fn undelivered_peer_is_pending() {
    let (mut manager, _tx) = manager();
    let target = PeerId::from_addr(v4(2));
    // The initial End-of-RIB fills the one slot, so the route's send fails.
    let _full_rx = peer_up(&mut manager, target, ipv4_sendable(), None, 0, 1);
    let prefix = v4_prefix();
    inject(&mut manager, local_route(prefix, 0));
    assert!(manager.dirty_peers.contains(&target));

    let page = query(&mut manager, prefix, 0, None, 10).unwrap();
    let export = row(&page, target);
    assert_eq!(export.disposition, RouteExportDisposition::Pending);
    assert_eq!(export.reason, "outbound_resync");
}

#[test]
fn peers_page_in_address_order_within_the_bound() {
    let (mut manager, _tx) = manager();
    let receivers: Vec<_> = [3, 1, 2]
        .into_iter()
        .map(|octet| {
            peer_up(
                &mut manager,
                PeerId::from_addr(v4(octet)),
                ipv4_sendable(),
                None,
                0,
                64,
            )
        })
        .collect();
    let prefix = v4_prefix();
    inject(&mut manager, local_route(prefix, 0));

    let first = query(&mut manager, prefix, 0, None, 2).unwrap();
    assert_eq!(peers_of(&first), vec![v4(1), v4(2)]);
    assert!(first.next.is_some());
    let rest = query(&mut manager, prefix, 0, resume_of(&first), 2).unwrap();
    assert_eq!(peers_of(&rest), vec![v4(3)]);
    assert!(rest.next.is_none());
    // Zero still returns a row; the cap bounds an oversized request.
    assert_eq!(
        peers_of(&query(&mut manager, prefix, 0, None, 0).unwrap()).len(),
        1
    );
    assert_eq!(
        peers_of(&query(&mut manager, prefix, 0, None, usize::MAX).unwrap()).len(),
        3
    );
    drop(receivers);
}

#[test]
fn unknown_local_route_is_not_found() {
    let (mut manager, _tx) = manager();
    let _rx = peer_up(
        &mut manager,
        PeerId::from_addr(v4(1)),
        ipv4_sendable(),
        None,
        0,
        64,
    );
    let prefix = v4_prefix();
    assert_eq!(
        query(&mut manager, prefix, 0, None, 10).unwrap().routes,
        not_found(0)
    );
    inject(&mut manager, local_route(prefix, 0));
    assert_eq!(
        query(&mut manager, prefix, 3, None, 10).unwrap().routes,
        not_found(0)
    );
}

/// Each row reports its destination's scope from the registered session's
/// accepted context: a scoped neighbor's interface, none for a numbered one.
/// Red proof: building rows with no interface fails the scoped row.
#[test]
fn rows_report_the_destination_scope() {
    let (mut manager, _tx) = manager();
    let scoped = PeerId::from_addr(v4(1));
    let numbered = PeerId::from_addr(v4(2));
    manager.handle_update(RibUpdate::SetPeerSourceContext {
        peer: scoped,
        session_id: 0,
        context: Arc::new(crate::update::PeerSourceContext {
            exact_export_families: Vec::new(),
            dampening_admission: None,
            peer_interface: Some("eth0".into()),
            accepted_dynamic_range: None,
            route_server_client: false,
        }),
    });
    let _scoped_rx = peer_up(&mut manager, scoped, ipv4_sendable(), None, 0, 64);
    let _numbered_rx = peer_up(&mut manager, numbered, ipv4_sendable(), None, 0, 64);
    let prefix = v4_prefix();
    inject(&mut manager, local_route(prefix, 0));

    let page = query(&mut manager, prefix, 0, None, 10).unwrap();
    assert_eq!(row(&page, scoped).peer_interface.as_deref(), Some("eth0"));
    assert_eq!(row(&page, numbered).peer_interface, None);
}

fn peers_of(page: &RouteExportPage) -> Vec<IpAddr> {
    page.routes
        .iter()
        .flat_map(|route| &route.peers)
        .map(|row| row.peer)
        .collect()
}

/// Peers 10.0.0.2..=4 and the local route, with a first page of two peers.
fn walk_started() -> (
    RibManager,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    RouteExportPage,
) {
    walk_started_with(0, |_| {})
}

/// [`walk_started`] with the peers' Add-Path `send_max`, and `setup` run
/// once they are registered, before the route is injected.
fn walk_started_with(
    add_path_send_max: u32,
    setup: impl FnOnce(&mut RibManager),
) -> (
    RibManager,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    RouteExportPage,
) {
    let (mut manager, _tx) = manager();
    let receivers = [2, 3, 4]
        .into_iter()
        .map(|octet| {
            peer_up(
                &mut manager,
                PeerId::from_addr(v4(octet)),
                ipv4_sendable(),
                None,
                add_path_send_max,
                64,
            )
        })
        .collect();
    setup(&mut manager);
    inject(&mut manager, local_route(v4_prefix(), 0));
    let first = query(&mut manager, v4_prefix(), 0, None, 2).unwrap();
    assert_eq!(peers_of(&first), vec![v4(2), v4(3)]);
    assert!(first.next.is_some());
    (manager, receivers, first)
}

fn resume(
    manager: &mut RibManager,
    first: &RouteExportPage,
) -> Result<RouteExportPage, RouteExportPageError> {
    query(manager, v4_prefix(), 0, resume_of(first), 2)
}

fn withdraw(manager: &mut RibManager, prefix: Prefix, path_id: u32) {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix,
        path_id,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    rx.try_recv().unwrap().unwrap();
}

/// A route removed between pages invalidates the resumed walk instead of
/// answering as if the key never existed; a fresh walk then reports no
/// route. Red proof: leaving the routes out of the walk version fails the
/// first assertion.
#[test]
fn route_removed_mid_walk_invalidates_the_resumed_walk() {
    let (mut manager, _receivers, first) = walk_started();
    withdraw(&mut manager, v4_prefix(), 0);
    assert_eq!(
        resume(&mut manager, &first),
        Err(RouteExportPageError::Invalidated)
    );
    assert_eq!(
        query(&mut manager, v4_prefix(), 0, None, 2).unwrap().routes,
        not_found(0)
    );
}

/// Replacing the route under the same key between pages also invalidates
/// the walk: the first page described different route state.
#[test]
fn route_replaced_mid_walk_invalidates_the_resumed_walk() {
    let (mut manager, _receivers, first) = walk_started();
    let mut replacement = local_route(v4_prefix(), 0);
    replacement.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Incomplete),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
    ]);
    inject(&mut manager, replacement);
    assert_eq!(
        resume(&mut manager, &first),
        Err(RouteExportPageError::Invalidated)
    );
}

/// A peer that joins before the cursor between pages would be skipped by
/// an address-ordered resume; the walk is invalidated instead. Red proof:
/// not advancing the roster generation on registration fails this test.
#[test]
fn peer_joining_mid_walk_invalidates_the_resumed_walk() {
    let (mut manager, mut receivers, first) = walk_started();
    receivers.push(peer_up(
        &mut manager,
        PeerId::from_addr(v4(1)),
        ipv4_sendable(),
        None,
        0,
        64,
    ));
    assert_eq!(
        resume(&mut manager, &first),
        Err(RouteExportPageError::Invalidated)
    );
    // A restarted walk lists the new peer.
    let restarted = query(&mut manager, v4_prefix(), 0, None, 10).unwrap();
    assert_eq!(peers_of(&restarted), vec![v4(1), v4(2), v4(3), v4(4)]);
}

/// A listed peer that leaves between pages invalidates the walk, and so does
/// a flap that leaves the roster's membership unchanged: the first page's
/// row described the previous session. Red proof: not advancing the roster
/// generation on deregistration fails both halves.
#[test]
fn peer_leaving_or_flapping_mid_walk_invalidates_the_resumed_walk() {
    let (mut manager, _receivers, first) = walk_started();
    manager.handle_update(RibUpdate::PeerDown {
        peer: PeerId::from_addr(v4(2)),
        session_id: 0,
    });
    assert_eq!(
        resume(&mut manager, &first),
        Err(RouteExportPageError::Invalidated)
    );

    let (mut manager, mut receivers, first) = walk_started();
    manager.handle_update(RibUpdate::PeerDown {
        peer: PeerId::from_addr(v4(2)),
        session_id: 0,
    });
    receivers.push(peer_up(
        &mut manager,
        PeerId::from_addr(v4(2)),
        ipv4_sendable(),
        None,
        0,
        64,
    ));
    assert_eq!(
        resume(&mut manager, &first),
        Err(RouteExportPageError::Invalidated)
    );
}

/// The fence is scoped to this walk: another local route's churn and a
/// stale `PeerDown` for an unregistered address leave the walk resumable,
/// and it completes with the remaining peer. A single-page walk reports no
/// more peers.
#[test]
fn unrelated_changes_leave_the_walk_resumable() {
    let (mut manager, _receivers, first) = walk_started();
    let other = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 8), 32));
    inject(&mut manager, local_route(other, 0));
    withdraw(&mut manager, other, 0);
    manager.handle_update(RibUpdate::PeerDown {
        peer: PeerId::from_addr(v4(9)),
        session_id: 0,
    });
    let rest = resume(&mut manager, &first).unwrap();
    assert_eq!(peers_of(&rest), vec![v4(4)]);
    assert!(rest.next.is_none());
    assert_eq!(rest.version, first.version);

    let single = query(&mut manager, v4_prefix(), 0, None, 10).unwrap();
    assert_eq!(peers_of(&single), vec![v4(2), v4(3), v4(4)]);
    assert!(single.next.is_none());
}

/// The route fence is content, not identity, by design: removing the route
/// and restoring identical content between pages leaves the walk valid,
/// because every disposition is a function of that content.
#[test]
fn identical_route_restored_mid_walk_leaves_the_walk_resumable() {
    let (mut manager, _receivers, first) = walk_started();
    withdraw(&mut manager, v4_prefix(), 0);
    inject(&mut manager, local_route(v4_prefix(), 0));
    let rest = resume(&mut manager, &first).unwrap();
    assert_eq!(peers_of(&rest), vec![v4(4)]);
    assert!(rest.next.is_none());
}

/// Replacing a listed peer's export policy between pages, as a reload does
/// without resetting the session, invalidates the walk. Red proof: leaving
/// the chains' change version out of the policy version fails this test.
#[test]
fn export_policy_replaced_mid_walk_invalidates_the_resumed_walk() {
    let (mut manager, _receivers, first) = walk_started();
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: PeerId::from_addr(v4(2)),
        export_policy: Some(deny_prefixes_chain(&[v4_prefix()])),
        reply,
    });
    rx.try_recv().unwrap().unwrap();
    assert_eq!(
        resume(&mut manager, &first),
        Err(RouteExportPageError::Invalidated)
    );
}

fn allowed_dataset(listed: bool) -> rustbgpd_policy::datasets::DatasetData {
    use rustbgpd_policy::sets::{PrefixSet, PrefixSetEntry};
    rustbgpd_policy::datasets::DatasetData::Prefix(PrefixSet::new(listed.then_some(
        PrefixSetEntry {
            prefix: v4_prefix(),
            ge: None,
            le: None,
        },
    )))
}

/// rpol policy `p` from `policy`, bound to a prefix dataset `allowed` that
/// lists the local route's prefix when `listed`.
pub(super) fn allowed_dataset_chain(
    policy: &str,
    listed: bool,
) -> (PolicyChain, Arc<rustbgpd_policy::datasets::DatasetHandle>) {
    use rustbgpd_policy::datasets::{DatasetBindings, DatasetHandle, DatasetKind};
    use rustbgpd_policy::sets::SetStore;

    let handle = Arc::new(DatasetHandle::new(
        "allowed",
        DatasetKind::Prefix,
        allowed_dataset(listed),
    ));
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(&handle));
    let compiled =
        rustbgpd_policy::rpol::RpolFile::parse(&format!("dataset prefix-set allowed\n{policy}"))
            .unwrap()
            .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
            .unwrap()
            .unwrap();
    let chain = PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        "p".to_string(),
        Arc::new(compiled),
    )]);
    (chain, handle)
}

fn community_dataset(tags: &[u32]) -> rustbgpd_policy::datasets::DatasetData {
    use rustbgpd_policy::CommunityMatch;
    use rustbgpd_policy::sets::CommunitySet;
    rustbgpd_policy::datasets::DatasetData::Community(CommunitySet::new(
        tags.iter()
            .copied()
            .map(|value| CommunityMatch::Standard { value }),
    ))
}

/// rpol policy `p` accepting only routes carrying a community listed in
/// the returned dataset.
fn tagged_dataset_chain(
    tags: &[u32],
) -> (PolicyChain, Arc<rustbgpd_policy::datasets::DatasetHandle>) {
    use rustbgpd_policy::datasets::{DatasetBindings, DatasetHandle, DatasetKind};
    use rustbgpd_policy::sets::SetStore;

    let handle = Arc::new(DatasetHandle::new(
        "tagged",
        DatasetKind::Community,
        community_dataset(tags),
    ));
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(&handle));
    let compiled = rustbgpd_policy::rpol::RpolFile::parse(
        "dataset community-set tagged\n\
         policy p { term tagged { if route.communities in tagged { accept } } term rest { reject } }",
    )
    .unwrap()
    .compile_policy_bound("p", &[], &mut SetStore::new(), &bindings)
    .unwrap()
    .unwrap();
    let chain = PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        "p".to_string(),
        Arc::new(compiled),
    )]);
    (chain, handle)
}

/// Peers 10.0.0.2..=4 whose export chain accepts the local route only while
/// it is listed in the returned dataset, and the route itself.
fn dataset_walk_setup() -> (
    RibManager,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    Arc<rustbgpd_policy::datasets::DatasetHandle>,
) {
    let (chain, handle) = allowed_dataset_chain(
        "policy p { term t { if route.prefix in allowed { accept } reject } }",
        true,
    );
    let (mut manager, _tx) = manager();
    let receivers = [2, 3, 4]
        .into_iter()
        .map(|octet| {
            peer_up(
                &mut manager,
                PeerId::from_addr(v4(octet)),
                ipv4_sendable(),
                Some(chain.clone()),
                0,
                64,
            )
        })
        .collect();
    inject(&mut manager, local_route(v4_prefix(), 0));
    (manager, receivers, handle)
}

/// A dataset swap is visible to the next explain before any RIB message
/// arrives, so a swap of a dataset a listed peer's export chain reads
/// invalidates the walk with no RIB update in between. Red proof: leaving
/// the dataset generations out of the policy version fails this test.
#[test]
fn export_dataset_swapped_mid_walk_invalidates_the_resumed_walk() {
    let (mut manager, _receivers, handle) = dataset_walk_setup();
    let first = query(&mut manager, v4_prefix(), 0, None, 2).unwrap();
    assert!(first.next.is_some());

    handle.refresh(allowed_dataset(false));
    assert_eq!(
        resume(&mut manager, &first),
        Err(RouteExportPageError::Invalidated)
    );
}

/// A dataset refresh runs outside the RIB actor, so it can land after a
/// page's version check while its rows evaluate. The final page has no
/// continuation token, so the page itself is refused; a first page is
/// refused too rather than issuing a token its rows were not read under.
/// The hook lands the refresh in exactly that window. Red proof: removing
/// the post-collection recheck returns both pages.
#[test]
fn export_dataset_swapped_while_a_page_evaluates_invalidates_the_page() {
    use crate::manager::queries::BEFORE_EXPORT_ROWS;

    let (mut manager, _receivers, handle) = dataset_walk_setup();
    let first = query(&mut manager, v4_prefix(), 0, None, 2).unwrap();
    assert!(first.next.is_some());
    let refresh = Arc::clone(&handle);
    BEFORE_EXPORT_ROWS.set(Some(Box::new(move || {
        refresh.refresh(allowed_dataset(false));
    })));
    assert_eq!(
        resume(&mut manager, &first),
        Err(RouteExportPageError::Invalidated)
    );

    let refresh = Arc::clone(&handle);
    BEFORE_EXPORT_ROWS.set(Some(Box::new(move || {
        refresh.refresh(allowed_dataset(true));
    })));
    assert_eq!(
        query(&mut manager, v4_prefix(), 0, None, 2),
        Err(RouteExportPageError::Invalidated)
    );
    // Without a refresh in the window, a restarted walk is served.
    assert!(query(&mut manager, v4_prefix(), 0, None, 2).is_ok());
}

/// A per-client-best explain chooses its candidate and explains it from one
/// dataset pin. The refresh lands right after the walk that chose the
/// candidate. Red proof: a second pin for the ordinary gates denies the
/// route that the same answer calls the first permitted candidate.
#[test]
fn per_client_best_explain_keeps_one_dataset_pin() {
    use crate::manager::distribution::AFTER_EXPORT_EXPLAIN_WALK;

    let (chain, handle) = allowed_dataset_chain(
        "policy p { term listed { if route.prefix in allowed { accept } } term rest { reject } }",
        true,
    );
    let (mut manager, _tx) = manager();
    let peer = PeerId::from_addr(v4(1));
    let _rx = peer_up_with(
        &mut manager,
        peer,
        ipv4_sendable(),
        Some(chain),
        0,
        64,
        true,
    );
    inject(&mut manager, local_route(v4_prefix(), 0));
    let refresh = Arc::clone(&handle);
    AFTER_EXPORT_EXPLAIN_WALK.set(Some(Box::new(move || {
        refresh.refresh(allowed_dataset(false));
    })));
    let (reply, mut explained) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer,
        prefix: v4_prefix(),
        rd: None,
        labeled: false,
        source: None,
        reply,
    });
    let explain = explained.try_recv().unwrap().unwrap();
    assert!(AFTER_EXPORT_EXPLAIN_WALK.take().is_none());
    assert!(
        explain
            .gates
            .iter()
            .any(|step| step.code == "per_client_best")
    );
    assert_eq!(
        explain.decision,
        crate::update::ExplainDecision::Advertise,
        "{:?}",
        explain.reasons
    );
    assert_eq!(explain.statements[0].term_name.as_deref(), Some("listed"));
}

/// An explain's deny label and its deny-validation codes come from the one
/// walk that decided, so a dataset refresh landing after that walk cannot
/// make the label name another term. The RPKI term decides; the hook then
/// lists the prefix, which would make the earlier `listed` term decide a
/// second walk. Both the single-best and the Add-Path explain arms are
/// covered. Red proof: deriving the label from a separate statement-trace
/// walk names `p:listed` beside the `rov` term's `rpki_invalid`.
#[test]
fn explain_deny_label_names_the_deciding_term_across_a_dataset_refresh() {
    use crate::manager::distribution::AFTER_EXPORT_EXPLAIN_WALK;
    use crate::update::ExportGateVerdict;

    let (chain, handle) = allowed_dataset_chain(
        "policy p { term listed { if route.prefix in allowed { reject } } \
         term rov { if route.rpki == invalid { reject } } term rest { accept } }",
        false,
    );
    let (mut manager, _tx) = manager();
    let single_best = PeerId::from_addr(v4(1));
    let add_path = PeerId::from_addr(v4(2));
    let _single_rx = peer_up(
        &mut manager,
        single_best,
        ipv4_sendable(),
        Some(chain.clone()),
        0,
        64,
    );
    let _add_path_rx = peer_up(&mut manager, add_path, ipv4_sendable(), Some(chain), 2, 64);
    let mut route = local_route(v4_prefix(), 0);
    route.validation_state = RpkiValidation::Invalid;
    inject(&mut manager, route);

    for peer in [single_best, add_path] {
        handle.refresh(allowed_dataset(false));
        let refresh = Arc::clone(&handle);
        AFTER_EXPORT_EXPLAIN_WALK.set(Some(Box::new(move || {
            refresh.refresh(allowed_dataset(true));
        })));
        let (reply, mut explained) = oneshot::channel();
        manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
            peer,
            prefix: v4_prefix(),
            rd: None,
            labeled: false,
            source: None,
            reply,
        });
        let explain = explained.try_recv().unwrap().unwrap();
        assert!(
            AFTER_EXPORT_EXPLAIN_WALK.take().is_none(),
            "the refresh must land after the walk for peer {peer}"
        );
        let stop = explain
            .gates
            .iter()
            .find(|step| step.verdict == ExportGateVerdict::Stop)
            .expect("export policy stops the route");
        assert_eq!(
            (stop.code, stop.detail.as_str()),
            ("policy_denied", "export policy \"p:rov\" denied this route"),
            "peer {peer}"
        );
        assert_eq!(explain.deny_validation, ["rpki_invalid"], "peer {peer}");
    }
}

/// A source-scoped Add-Path explain runs its candidate rank walk under the
/// same dataset pin that decided the shared export tail. The refresh denies
/// the source after its permitted walk. An unpinned rank walk would find
/// no rank for the source.
#[test]
fn add_path_source_explain_keeps_one_dataset_pin() {
    use crate::manager::distribution::AFTER_EXPORT_EXPLAIN_WALK;

    let (chain, handle) = allowed_dataset_chain(
        "policy p { term listed { if route.prefix in allowed { accept } } term rest { reject } }",
        true,
    );
    let (mut manager, _tx) = manager();
    let peer = PeerId::from_addr(v4(1));
    let _rx = peer_up(&mut manager, peer, ipv4_sendable(), Some(chain), 1, 64);
    inject(&mut manager, local_route(v4_prefix(), 0));

    let refresh = Arc::clone(&handle);
    AFTER_EXPORT_EXPLAIN_WALK.set(Some(Box::new(move || {
        refresh.refresh(allowed_dataset(false));
    })));
    let (reply, mut explained) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer,
        prefix: v4_prefix(),
        rd: None,
        labeled: false,
        source: Some(crate::update::RouteSourceIdentity {
            peer: LOCAL_PEER,
            path_id: 0,
        }),
        reply,
    });
    let explain = explained.try_recv().unwrap().unwrap();
    assert!(AFTER_EXPORT_EXPLAIN_WALK.take().is_none());
    assert_eq!(
        explain.decision,
        crate::update::ExplainDecision::Advertise,
        "{:?}",
        explain.reasons
    );
    assert_eq!(explain.path_id, 1);
    assert_eq!(explain.route_peer, Some(LOCAL_PEER));
    assert_eq!(explain.route_path_id, Some(0));
    assert_eq!(explain.statements[0].term_name.as_deref(), Some("listed"));
}

const LOCAL_TAG: u32 = 65_000 << 16 | 1;
const PREFERRED_TAG: u32 = 65_000 << 16 | 2;

fn install_tagged_pair(manager: &mut RibManager, source: Ipv4Addr) {
    let prefix = v4_prefix();
    let Prefix::V4(p) = prefix else {
        unreachable!()
    };
    let mut local = local_route(prefix, 0);
    AttrSet::edit(&mut local.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![LOCAL_TAG]));
    });
    inject(manager, local);
    let mut sibling = make_route_with_lp(p, source, 200);
    AttrSet::edit(&mut sibling.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![PREFERRED_TAG]));
    });
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![sibling],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

/// Each version permits just one path. If the rank walk refreshes its
/// snapshot halfway through, the local candidate gets an impossible rank 2.
#[test]
fn best_path_ranks_keep_one_export_dataset_snapshot() {
    use crate::manager::distribution::AFTER_EXPORT_EXPLAIN_WALK;

    let (chain, handle) = tagged_dataset_chain(&[PREFERRED_TAG]);
    let (mut manager, _tx) = manager();
    let peer = PeerId::from_addr(v4(2));
    let source = Ipv4Addr::new(10, 0, 0, 9);
    let _rx = peer_up(&mut manager, peer, ipv4_sendable(), Some(chain), 2, 64);
    let _source_rx = peer_up(&mut manager, peer_v4(source), ipv4_sendable(), None, 0, 64);
    install_tagged_pair(&mut manager, source);
    AFTER_EXPORT_EXPLAIN_WALK.set(Some(Box::new(move || {
        handle.refresh(community_dataset(&[LOCAL_TAG]));
    })));
    let (during, _) = explain_ranks_and_adj_rib_out(&mut manager, peer, v4_prefix());
    assert!(AFTER_EXPORT_EXPLAIN_WALK.take().is_none());
    assert!(
        during.is_empty(),
        "only the best route was permitted: {during:?}"
    );
    let (after, _) = explain_ranks_and_adj_rib_out(&mut manager, peer, v4_prefix());
    assert_eq!(after.get(&LOCAL_PEER), Some(&1));
}

/// The rank walk also keeps the old dataset when the refresh admits a
/// higher-ranked sibling. Under the refreshed dataset the sibling would
/// take the only Add-Path slot and push the source beyond `send_max`.
#[test]
fn add_path_source_rank_keeps_snapshot_when_dataset_admits_a_sibling() {
    use crate::manager::distribution::AFTER_EXPORT_EXPLAIN_WALK;

    let (chain, handle) = tagged_dataset_chain(&[LOCAL_TAG]);
    let (mut manager, _tx) = manager();
    let add_path = PeerId::from_addr(v4(2));
    let source = Ipv4Addr::new(10, 0, 0, 9);
    let _add_path_rx = peer_up(&mut manager, add_path, ipv4_sendable(), Some(chain), 1, 64);
    let _source_rx = peer_up(&mut manager, peer_v4(source), ipv4_sendable(), None, 0, 64);
    let prefix = v4_prefix();
    install_tagged_pair(&mut manager, source);
    assert_eq!(
        manager.adj_ribs_out[&add_path]
            .get(&prefix, 1)
            .map(|route| route.peer),
        Some(LOCAL_PEER),
        "the old snapshot exports only the local source at path 1"
    );

    let refresh = Arc::clone(&handle);
    AFTER_EXPORT_EXPLAIN_WALK.set(Some(Box::new(move || {
        refresh.refresh(community_dataset(&[LOCAL_TAG, PREFERRED_TAG]));
    })));
    let (reply, mut explained) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer: add_path,
        prefix,
        rd: None,
        labeled: false,
        source: Some(crate::update::RouteSourceIdentity {
            peer: LOCAL_PEER,
            path_id: 0,
        }),
        reply,
    });
    let explain = explained.try_recv().unwrap().unwrap();
    assert!(AFTER_EXPORT_EXPLAIN_WALK.take().is_none());
    assert_eq!(
        explain.decision,
        crate::update::ExplainDecision::Advertise,
        "{:?}",
        explain.gates
    );
    assert_eq!(explain.path_id, 1);
    assert_eq!(explain.route_peer, Some(LOCAL_PEER));
    assert_eq!(explain.route_path_id, Some(0));
    assert!(
        explain
            .gates
            .iter()
            .all(|step| step.code != "beyond_send_max"),
        "{:?}",
        explain.gates
    );
}

fn prefix_at(octet: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, octet), 32))
}

/// Per key on a page: its index, whether it was found and its row peers.
fn listed(page: &RouteExportPage) -> Vec<(usize, bool, Vec<IpAddr>)> {
    page.routes
        .iter()
        .map(|route| {
            (
                route.key,
                route.found,
                route.peers.iter().map(|row| row.peer).collect(),
            )
        })
        .collect()
}

/// Peers 10.0.0.1..=3 and local routes for keys 0 and 2 of [`batch_keys`];
/// key 1 never exists.
fn batch_setup() -> (RibManager, Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
    let (mut manager, _tx) = manager();
    let receivers = [1, 2, 3]
        .into_iter()
        .map(|octet| {
            peer_up(
                &mut manager,
                PeerId::from_addr(v4(octet)),
                ipv4_sendable(),
                None,
                0,
                64,
            )
        })
        .collect();
    inject(&mut manager, local_route(prefix_at(1), 0));
    inject(&mut manager, local_route(prefix_at(3), 0));
    (manager, receivers)
}

fn batch_keys() -> Vec<(Prefix, u32)> {
    vec![(prefix_at(1), 0), (prefix_at(2), 0), (prefix_at(3), 0)]
}

/// A batch lists keys in query order, each with every peer, and a key with
/// no local route as one not-found entry rather than failing the call.
#[test]
fn batch_lists_keys_in_order_with_a_not_found_entry() {
    let (mut manager, _receivers) = batch_setup();
    let page = query_keys(&mut manager, &batch_keys(), None, None, 100).unwrap();
    let all = vec![v4(1), v4(2), v4(3)];
    assert_eq!(
        listed(&page),
        vec![(0, true, all.clone()), (1, false, vec![]), (2, true, all)]
    );
    assert!(page.next.is_none());
    assert_eq!(
        row(&page, PeerId::from_addr(v4(1))).disposition,
        RouteExportDisposition::Committed
    );
}

/// The page size bounds entries across keys: a row is one, and so is a key
/// listed with no rows. A key split across pages continues with its
/// remaining peers and no empty continuation entry. Red proof: charging
/// nothing for a not-found key lists key 2's first row on the first page.
#[test]
fn batch_pages_split_keys_and_resume_where_they_stopped() {
    let (mut manager, _receivers) = batch_setup();
    let keys = batch_keys();
    let first = query_keys(&mut manager, &keys, None, None, 4).unwrap();
    assert_eq!(
        listed(&first),
        vec![(0, true, vec![v4(1), v4(2), v4(3)]), (1, false, vec![])]
    );
    assert_eq!(
        first.next,
        Some(RouteExportCursor {
            key: 2,
            after: None
        })
    );
    let rest = query_keys(&mut manager, &keys, None, resume_of(&first), 4).unwrap();
    assert_eq!(listed(&rest), vec![(2, true, vec![v4(1), v4(2), v4(3)])]);
    assert!(rest.next.is_none());

    // Two rows per page: key 0 splits after its second peer.
    let first = query_keys(&mut manager, &keys, None, None, 2).unwrap();
    assert_eq!(listed(&first), vec![(0, true, vec![v4(1), v4(2)])]);
    let second = query_keys(&mut manager, &keys, None, resume_of(&first), 2).unwrap();
    assert_eq!(
        listed(&second),
        vec![(0, true, vec![v4(3)]), (1, false, vec![])]
    );
    let third = query_keys(&mut manager, &keys, None, resume_of(&second), 2).unwrap();
    assert_eq!(listed(&third), vec![(2, true, vec![v4(1), v4(2)])]);
    let last = query_keys(&mut manager, &keys, None, resume_of(&third), 2).unwrap();
    assert_eq!(listed(&last), vec![(2, true, vec![v4(3)])]);
    assert!(last.next.is_none());
}

/// With no peers at all, each found key is still one entry, so a walk over
/// many keys pages instead of returning them all at once.
#[test]
fn batch_found_key_without_peers_is_one_entry() {
    let (mut manager, _tx) = manager();
    inject(&mut manager, local_route(prefix_at(1), 0));
    inject(&mut manager, local_route(prefix_at(3), 0));
    let keys = batch_keys();
    let first = query_keys(&mut manager, &keys, None, None, 2).unwrap();
    assert_eq!(listed(&first), vec![(0, true, vec![]), (1, false, vec![])]);
    let rest = query_keys(&mut manager, &keys, None, resume_of(&first), 2).unwrap();
    assert_eq!(listed(&rest), vec![(2, true, vec![])]);
    assert!(rest.next.is_none());
}

/// The route fence covers every key of the batch, not only the one being
/// listed: a key not yet reached that is removed, or a not-found key that
/// appears, invalidates the walk. Red proof: fingerprinting only the first
/// key's route fails this test.
#[test]
fn batch_walk_aborts_when_any_key_changes() {
    let (mut manager, _receivers) = batch_setup();
    let keys = batch_keys();
    let first = query_keys(&mut manager, &keys, None, None, 2).unwrap();
    withdraw(&mut manager, prefix_at(3), 0);
    assert_eq!(
        query_keys(&mut manager, &keys, None, resume_of(&first), 2),
        Err(RouteExportPageError::Invalidated)
    );

    let (mut manager, _receivers) = batch_setup();
    let first = query_keys(&mut manager, &keys, None, None, 2).unwrap();
    inject(&mut manager, local_route(prefix_at(2), 0));
    assert_eq!(
        query_keys(&mut manager, &keys, None, resume_of(&first), 2),
        Err(RouteExportPageError::Invalidated)
    );
}

fn numbered(peers: &[IpAddr]) -> Vec<ExportDestination> {
    peers.iter().map(|&peer| (peer, None)).collect()
}

/// Named managed peers without a registered session are listed as not
/// Established, in destination order beside the registered ones, with no
/// explain behind them; without names, only registered peers are listed.
#[test]
fn managed_peers_without_a_session_are_listed_only_when_named() {
    let (mut manager, _tx) = manager();
    let _rx = peer_up(
        &mut manager,
        PeerId::from_addr(v4(2)),
        ipv4_sendable(),
        None,
        0,
        64,
    );
    inject(&mut manager, local_route(v4_prefix(), 0));

    let page = query_keys(
        &mut manager,
        &[(v4_prefix(), 0)],
        Some(numbered(&[
            (PeerId::from_addr(v4(1))).addr(),
            (PeerId::from_addr(v4(2))).addr(),
            (PeerId::from_addr(v4(3))).addr(),
        ])),
        None,
        10,
    )
    .unwrap();
    assert_eq!(peers_of(&page), vec![v4(1), v4(2), v4(3)]);
    assert_eq!(
        row(&page, PeerId::from_addr(v4(2))).disposition,
        RouteExportDisposition::Committed
    );
    for peer in [v4(1), v4(3)] {
        let row = row(&page, PeerId::from_addr(peer));
        assert_eq!(row.disposition, RouteExportDisposition::NotEstablished);
        assert_eq!(row.reason, "not_established");
        assert_eq!(row.explain_code, "");
    }

    let page = query(&mut manager, v4_prefix(), 0, None, 10).unwrap();
    assert_eq!(peers_of(&page), vec![v4(2)]);
}

/// A managed link-local peer matches a registered session only on the same
/// interface. This pins the matching rule for the roster the RIB is handed;
/// it is not a supported configuration, since the daemon refuses one
/// link-local address on two interfaces. A same-address entry on another
/// interface stays a separate, not-Established destination, and a walk pages
/// between the two by scope.
#[test]
fn managed_peers_match_registered_sessions_by_scope() {
    let (mut manager, _tx) = manager();
    let link_local = PeerId::from_addr("fe80::1".parse().unwrap());
    manager.handle_update(RibUpdate::SetPeerSourceContext {
        peer: link_local,
        session_id: 0,
        context: Arc::new(crate::update::PeerSourceContext {
            exact_export_families: Vec::new(),
            dampening_admission: None,
            peer_interface: Some("eth0".into()),
            accepted_dynamic_range: None,
            route_server_client: false,
        }),
    });
    let _rx = peer_up(&mut manager, link_local, ipv4_sendable(), None, 0, 64);
    inject(&mut manager, local_route(v4_prefix(), 0));
    let named = Some(vec![
        (link_local.addr(), Some(Arc::from("eth0"))),
        (link_local.addr(), Some(Arc::from("eth1"))),
    ]);
    let keys = [(v4_prefix(), 0)];

    let first = query_keys(&mut manager, &keys, named.clone(), None, 1).unwrap();
    let rows = &first.routes[0].peers;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].peer_interface.as_deref(), Some("eth0"));
    assert_eq!(rows[0].disposition, RouteExportDisposition::Committed);
    assert_eq!(
        first.next.as_ref().and_then(|cursor| cursor.after.clone()),
        Some((link_local.addr(), Some(Arc::from("eth0"))))
    );

    let rest = query_keys(&mut manager, &keys, named, resume_of(&first), 1).unwrap();
    let rows = &rest.routes[0].peers;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].peer_interface.as_deref(), Some("eth1"));
    assert_eq!(rows[0].disposition, RouteExportDisposition::NotEstablished);
    assert!(rest.next.is_none());
}

/// A managed peer that becomes Established between pages moves from a
/// not-Established row to a registered one, so the walk is invalidated
/// rather than listing it twice or with a stale disposition. Registration
/// moves both the roster generation and the export chains' version. Red
/// proof: dropping both fails this test; dropping either alone does not.
#[test]
fn managed_peer_becoming_established_mid_walk_invalidates_the_walk() {
    let (mut manager, _tx) = manager();
    let _rx = peer_up(
        &mut manager,
        PeerId::from_addr(v4(2)),
        ipv4_sendable(),
        None,
        0,
        64,
    );
    inject(&mut manager, local_route(v4_prefix(), 0));
    let named = Some(numbered(&[
        (PeerId::from_addr(v4(1))).addr(),
        (PeerId::from_addr(v4(2))).addr(),
        (PeerId::from_addr(v4(3))).addr(),
    ]));
    let keys = [(v4_prefix(), 0)];
    let first = query_keys(&mut manager, &keys, named.clone(), None, 1).unwrap();
    assert_eq!(peers_of(&first), vec![v4(1)]);

    let _joined = peer_up(
        &mut manager,
        PeerId::from_addr(v4(3)),
        ipv4_sendable(),
        None,
        0,
        64,
    );
    assert_eq!(
        query_keys(&mut manager, &keys, named, resume_of(&first), 1),
        Err(RouteExportPageError::Invalidated)
    );
}

/// A change to the managed peer set between pages, such as a neighbor added
/// by a reload, invalidates the walk even though no session registered.
/// Red proof: leaving the managed peers out of the version fails this test.
#[test]
fn managed_peer_set_change_mid_walk_invalidates_the_walk() {
    let (mut manager, _tx) = manager();
    inject(&mut manager, local_route(v4_prefix(), 0));
    let keys = [(v4_prefix(), 0)];
    let first = query_keys(
        &mut manager,
        &keys,
        Some(numbered(&[
            (PeerId::from_addr(v4(1))).addr(),
            (PeerId::from_addr(v4(3))).addr(),
        ])),
        None,
        1,
    )
    .unwrap();
    assert_eq!(peers_of(&first), vec![v4(1)]);
    assert_eq!(
        query_keys(
            &mut manager,
            &keys,
            Some(numbered(&[
                (PeerId::from_addr(v4(1))).addr(),
                (PeerId::from_addr(v4(2))).addr(),
                (PeerId::from_addr(v4(3))).addr()
            ])),
            resume_of(&first),
            1
        ),
        Err(RouteExportPageError::Invalidated)
    );
    // The same set resumes.
    let rest = query_keys(
        &mut manager,
        &keys,
        Some(numbered(&[
            (PeerId::from_addr(v4(1))).addr(),
            (PeerId::from_addr(v4(3))).addr(),
        ])),
        resume_of(&first),
        1,
    )
    .unwrap();
    assert_eq!(peers_of(&rest), vec![v4(3)]);
}

/// A page selects destinations with a bounded heap: it never holds more than
/// `page_size + 1` of them, however many peers are registered or named, and
/// the walk still lists every destination once, in order, across pages and
/// keys. Red proof: collecting and sorting every destination per page fails
/// the bound.
#[test]
fn page_selection_holds_at_most_page_size_plus_one_destinations() {
    use crate::manager::queries::EXPORT_SELECTION_HIGH_WATER;

    let (mut manager, _tx) = manager();
    let _receivers: Vec<_> = (1..=40)
        .map(|octet| {
            peer_up(
                &mut manager,
                PeerId::from_addr(v4(octet)),
                ipv4_sendable(),
                None,
                0,
                64,
            )
        })
        .collect();
    inject(&mut manager, local_route(prefix_at(1), 0));
    inject(&mut manager, local_route(prefix_at(3), 0));
    let named = Some(numbered(&(1..=80).map(v4).collect::<Vec<_>>()));
    let keys = batch_keys();
    let expected: Vec<IpAddr> = (1..=80).map(v4).collect();

    for page_size in [1, 2, 7] {
        let mut listed_rows: Vec<(usize, IpAddr)> = Vec::new();
        let mut resume = None;
        loop {
            EXPORT_SELECTION_HIGH_WATER.set(0);
            let page = query_keys(&mut manager, &keys, named.clone(), resume, page_size).unwrap();
            assert!(
                EXPORT_SELECTION_HIGH_WATER.get() <= page_size + 1,
                "page_size {page_size} held {}",
                EXPORT_SELECTION_HIGH_WATER.get()
            );
            for route in &page.routes {
                listed_rows.extend(route.peers.iter().map(|row| (route.key, row.peer)));
            }
            resume = resume_of(&page);
            if resume.is_none() {
                break;
            }
        }
        for key in [0, 2] {
            let peers: Vec<IpAddr> = listed_rows
                .iter()
                .filter(|(listed, _)| *listed == key)
                .map(|(_, peer)| *peer)
                .collect();
            assert_eq!(peers, expected, "page_size {page_size}, key {key}");
        }
    }
}

// --- FlowSpec (`QueryLocalFlowSpecExport`) --------------------------------

/// A local rule as `AddFlowSpec` builds it, with `communities`.
fn local_rule(communities: &[u32]) -> FlowSpecRoute {
    let mut rule = crate::test_support::make_flowspec_route(Ipv4Addr::UNSPECIFIED);
    rule.peer = LOCAL_PEER;
    rule.origin_type = crate::route::RouteOrigin::Local;
    rule.peer_router_id = Ipv4Addr::UNSPECIFIED;
    rule.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
    ]);
    if !communities.is_empty() {
        AttrSet::edit(&mut rule.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(communities.to_vec()));
        });
    }
    rule
}

fn inject_rule(manager: &mut RibManager, rule: FlowSpecRoute) {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectFlowSpec { route: rule, reply });
    rx.try_recv().unwrap().unwrap();
}

fn query_rule(
    manager: &mut RibManager,
    key: &crate::route::FlowSpecKey,
    named: Option<Vec<ExportDestination>>,
    resume: Resume,
    page_size: usize,
) -> Result<RouteExportPage, RouteExportPageError> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryLocalFlowSpecExport {
        keys: vec![Some(key.clone())],
        managed: named,
        resume,
        page_size,
        reply,
    });
    rx.try_recv().unwrap()
}

#[test]
fn export_pages_keep_the_destination_across_a_rebind() {
    use crate::PeerEndpoint;

    let (mut manager, _tx) = manager();
    let original = "fe80::1".parse().unwrap();
    let moved = "fe80::2".parse().unwrap();
    let peer = PeerId::allocate_interface_only(PeerEndpoint::new(original, Some("eth0"), None));
    let mut families = ipv4_sendable();
    families.extend(ipv4_flowspec_sendable());
    let _rx = peer_up(&mut manager, peer, families, None, 0, 64);
    let prefix = v4_prefix();
    inject(&mut manager, local_route(prefix, 0));
    let rule = local_rule(&[]);
    let key = rule.selection_key();
    inject_rule(&mut manager, rule);
    let unicast = query(&mut manager, prefix, 0, None, 10).unwrap();
    let flowspec = query_rule(&mut manager, &key, None, None, 10).unwrap();

    assert!(peer.rebind(PeerEndpoint::new(moved, Some("eth0"), None)));
    for page in [unicast, flowspec] {
        assert_eq!(peers_of(&page), [original]);
    }
    let current = query(&mut manager, prefix, 0, None, 10).unwrap();
    assert_eq!(peers_of(&current), [moved]);
    assert!(peer.release());
}

/// The `FlowSpec` rule's destination prefix, for a prefix deny.
fn rule_prefix() -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24))
}

/// One row per registered peer, each with the reason its own export gate
/// gives: committed, family not negotiated, export policy, and a
/// pre-policy community gate.
#[test]
fn flowspec_dispositions_name_each_peers_gate() {
    let (mut manager, _tx) = manager();
    let committed = v4(1);
    let unicast_only = v4(2);
    let denied = v4(3);
    let _committed_rx = peer_up(
        &mut manager,
        PeerId::from_addr(committed),
        ipv4_flowspec_sendable(),
        None,
        0,
        64,
    );
    let _unicast_rx = peer_up(
        &mut manager,
        PeerId::from_addr(unicast_only),
        ipv4_sendable(),
        None,
        0,
        64,
    );
    let _denied_rx = peer_up(
        &mut manager,
        PeerId::from_addr(denied),
        ipv4_flowspec_sendable(),
        Some(deny_prefixes_chain(&[rule_prefix()])),
        0,
        64,
    );
    let rule = local_rule(&[]);
    let key = rule.selection_key();
    inject_rule(&mut manager, rule);

    let page = query_rule(&mut manager, &key, None, None, 10).unwrap();
    assert_eq!(peers_of(&page), vec![committed, unicast_only, denied]);
    assert!(page.next.is_none());
    let export = row(&page, PeerId::from_addr(committed));
    assert_eq!(export.disposition, RouteExportDisposition::Committed);
    assert_eq!(export.reason, "");
    let export = row(&page, PeerId::from_addr(unicast_only));
    assert_eq!(export.disposition, RouteExportDisposition::Withheld);
    assert_eq!(export.reason, "family_not_negotiated");
    assert_eq!(export.explain_code, "family_not_sendable");
    let export = row(&page, PeerId::from_addr(denied));
    assert_eq!(export.disposition, RouteExportDisposition::Withheld);
    assert_eq!(export.reason, "export_policy");
    assert_eq!(export.explain_code, "policy_denied");
    assert_eq!(export.deny_validation, Vec::<String>::new());

    // NO_ADVERTISE stops the rule before policy, for every peer.
    inject_rule(
        &mut manager,
        local_rule(&[rustbgpd_wire::COMMUNITY_NO_ADVERTISE]),
    );
    let page = query_rule(&mut manager, &key, None, None, 10).unwrap();
    for peer in [committed, denied] {
        let export = row(&page, PeerId::from_addr(peer));
        assert_eq!(export.disposition, RouteExportDisposition::Withheld);
        assert_eq!(export.reason, "export_rule");
        assert_eq!(export.explain_code, "no_advertise_suppressed");
    }
}

/// A received rule with the same key that out-selects the local one is
/// never this rule's export, although the peer's Adj-RIB-Out holds the key.
/// Red proof: dropping the source check reports it committed.
#[test]
fn received_flowspec_rule_out_selecting_the_local_one_is_not_selected() {
    let (mut manager, _tx) = manager();
    let target = v4(2);
    let source = Ipv4Addr::new(10, 0, 0, 9);
    let _target_rx = peer_up(
        &mut manager,
        PeerId::from_addr(target),
        ipv4_flowspec_sendable(),
        None,
        0,
        64,
    );
    let _source_rx = peer_up(
        &mut manager,
        peer_v4(source),
        ipv4_flowspec_sendable(),
        None,
        0,
        64,
    );
    let rule = local_rule(&[]);
    let key = rule.selection_key();
    inject_rule(&mut manager, rule);
    let mut received = crate::test_support::make_flowspec_route(source);
    received.origin_type = crate::route::RouteOrigin::Ibgp;
    AttrSet::edit(&mut received.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(200));
    });
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![received],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    assert_eq!(
        manager.loc_rib.get_flowspec(&key).unwrap().peer,
        peer_v4(source)
    );
    assert!(
        manager
            .adj_ribs_out
            .get(&PeerId::from_addr(target))
            .and_then(|out| out.get_flowspec(&key))
            .is_some()
    );

    let page = query_rule(&mut manager, &key, None, None, 10).unwrap();
    let export = row(&page, PeerId::from_addr(target));
    assert_eq!(export.disposition, RouteExportDisposition::Withheld);
    assert_eq!(export.reason, "not_selected");
}

/// Selection flag of each candidate in `peer`'s Adj-RIB-In, by key.
fn received_flowspec_selected(
    manager: &mut RibManager,
    peer: PeerId,
) -> HashMap<crate::route::FlowSpecKey, bool> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryReceivedFlowSpecRoutes {
        peer,
        filter: None,
        reply,
    });
    rx.try_recv()
        .unwrap()
        .routes
        .into_iter()
        .map(|row| (row.route.selection_key(), row.selected))
        .collect()
}

/// ADR-0141 amendment (2026-10-26): after a planned restart, a static GR
/// waiter that never comes up holds RFC 4724 selection deferral. An injected
/// `FlowSpec` rule is still selected and committed to an Established peer at
/// once. Received rules wait, including one with the injected rule's key
/// that out-selects it only at release; our `FlowSpec` `EoR` waits for the
/// release; injected RTBH unicast has its own exemption. Red proof:
/// dropping the injected-rule exemption from `FlowSpec` selection leaves the rule
/// unselected and its export pending.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one restart transcript pins the window and its release in order"
)]
fn injected_flowspec_is_exported_during_selection_deferral() {
    const FLOWSPEC: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpec);
    const UNICAST: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: std::time::Duration::from_mins(2),
            waiters: vec![crate::SelectionDeferralWaiterConfig {
                peer: peer_v4(Ipv4Addr::new(192, 0, 2, 1)).into(),
                families: vec![FLOWSPEC, UNICAST],
            }],
        });
    arm_selection_waiter(
        &mut manager,
        peer_v4(Ipv4Addr::new(192, 0, 2, 1)),
        &[FLOWSPEC, UNICAST],
    );
    let target = PeerId::from_addr(v4(2));
    let source_addr = Ipv4Addr::new(10, 0, 0, 9);
    let source = peer_v4(source_addr);
    let mut target_rx = peer_up(&mut manager, target, vec![FLOWSPEC, UNICAST], None, 0, 64);
    let _source_rx = peer_up(&mut manager, source, ipv4_flowspec_sendable(), None, 0, 64);

    let rule = local_rule(&[]);
    let key = rule.selection_key();
    inject_rule(&mut manager, rule);
    let unicast = v4_prefix();
    inject(&mut manager, local_route(unicast, 0));
    // A received rule with the injected key that wins best path, and one
    // with a key of its own.
    let mut same = crate::test_support::make_flowspec_route(source_addr);
    same.origin_type = crate::route::RouteOrigin::Ibgp;
    AttrSet::edit(&mut same.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(200));
    });
    let mut other = crate::test_support::make_flowspec_route(source_addr);
    other.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
        rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
    )];
    let other_key = other.selection_key();
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 0,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![same, other],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    // The window: the injected rule is selected and committed.
    assert!(manager.selection_deferred(FLOWSPEC));
    assert_eq!(
        received_flowspec_selected(&mut manager, LOCAL_PEER),
        HashMap::from([(key.clone(), true)])
    );
    assert_eq!(
        received_flowspec_selected(&mut manager, source),
        HashMap::from([(key.clone(), false), (other_key.clone(), false)])
    );
    let page = query_rule(&mut manager, &key, None, None, 10).unwrap();
    let export = row(&page, target);
    assert_eq!(export.disposition, RouteExportDisposition::Committed);
    assert_eq!(export.reason, "");
    let window: Vec<_> = std::iter::from_fn(|| target_rx.try_recv().ok()).collect();
    let announced: Vec<_> = window
        .iter()
        .flat_map(|update| &update.flowspec_announce)
        .map(|route| (route.selection_key(), route.peer))
        .collect();
    assert_eq!(announced, vec![(key.clone(), LOCAL_PEER)]);
    assert_eq!(
        window
            .iter()
            .flat_map(|update| update.announce.iter())
            .map(|route| (route.prefix, route.peer))
            .collect::<Vec<_>>(),
        vec![(unicast, LOCAL_PEER)]
    );
    assert!(
        window.iter().all(|update| update.end_of_rib.is_empty()),
        "no EoR may leave before release"
    );
    // A peer established inside the window gets the rule in its initial
    // table, and a dirty resync re-sends it; neither withdraws it or sends
    // our FlowSpec EoR. Each path is drained and checked on its own.
    let late = PeerId::from_addr(v4(3));
    let mut late_rx = peer_up(&mut manager, late, ipv4_flowspec_sendable(), None, 0, 64);
    let assert_window_sends_rule = |late_rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
                                    path: &str| {
        let sent: Vec<_> = std::iter::from_fn(|| late_rx.try_recv().ok()).collect();
        let announced: Vec<_> = sent
            .iter()
            .flat_map(|update| &update.flowspec_announce)
            .map(|route| (route.selection_key(), route.peer))
            .collect();
        assert_eq!(
            announced,
            vec![(key.clone(), LOCAL_PEER)],
            "{path} must send the injected rule"
        );
        assert!(
            sent.iter().all(|update| update.flowspec_withdraw.is_empty()
                && !update.end_of_rib.contains(&FLOWSPEC)),
            "{path}: no withdrawal and no FlowSpec EoR inside the window"
        );
    };
    assert_window_sends_rule(&mut late_rx, "the initial table");
    manager.mark_outbound_dirty(late);
    manager.distribute_resync_request();
    assert_window_sends_rule(&mut late_rx, "the dirty resync");
    let page = query_rule(&mut manager, &key, None, None, 10).unwrap();
    assert_eq!(
        row(&page, late).disposition,
        RouteExportDisposition::Committed
    );
    // The local-unicast exemption shares the held End-of-RIB boundary.
    let page = query(&mut manager, unicast, 0, None, 10).unwrap();
    let export = row(&page, target);
    assert_eq!(export.disposition, RouteExportDisposition::Committed);
    assert_eq!(export.reason, "");

    // Each family's release must keep the other family's marker held until
    // that family's own selection has been sent.
    manager.expire_selection_deferral();
    drain_resync_ticks(&mut manager);
    assert!(!manager.selection_deferred(FLOWSPEC));
    assert_eq!(
        received_flowspec_selected(&mut manager, source),
        HashMap::from([(key.clone(), true), (other_key.clone(), true)])
    );
    let page = query_rule(&mut manager, &key, None, None, 10).unwrap();
    assert_eq!(row(&page, target).reason, "not_selected");
    let page = query(&mut manager, unicast, 0, None, 10).unwrap();
    assert_eq!(
        row(&page, target).disposition,
        RouteExportDisposition::Committed
    );
    let release: Vec<_> = std::iter::from_fn(|| target_rx.try_recv().ok()).collect();
    let mut announced = HashSet::new();
    let mut eor = Vec::new();
    for update in &release {
        for route in &update.flowspec_announce {
            assert!(
                !eor.contains(&FLOWSPEC),
                "a FlowSpec announce followed the FlowSpec EoR"
            );
            announced.insert((route.selection_key(), route.peer));
        }
        eor.extend(update.end_of_rib.iter().copied());
    }
    assert_eq!(
        announced,
        HashSet::from([(key, source), (other_key, source)])
    );
    assert_eq!(eor.len(), 2, "one EoR per family: {eor:?}");
    assert_eq!(
        eor.into_iter().collect::<HashSet<_>>(),
        HashSet::from([UNICAST, FLOWSPEC])
    );
    let release: Vec<_> = std::iter::from_fn(|| late_rx.try_recv().ok()).collect();
    let eor_at = release
        .iter()
        .position(|update| update.end_of_rib.contains(&FLOWSPEC))
        .expect("the late peer gets its FlowSpec EoR at release");
    assert!(
        release[eor_at..]
            .iter()
            .all(|update| update.flowspec_announce.is_empty()),
        "a FlowSpec announce followed the late peer's FlowSpec EoR"
    );
}

#[derive(Clone, Copy, Debug)]
enum DeferredUnicastMode {
    Single,
    AddPath,
    Orr,
    GroupedPerClient,
    PrivatePerClient,
}

const DEFERRED_UNICAST_MODES: [DeferredUnicastMode; 5] = [
    DeferredUnicastMode::Single,
    DeferredUnicastMode::AddPath,
    DeferredUnicastMode::Orr,
    DeferredUnicastMode::GroupedPerClient,
    DeferredUnicastMode::PrivatePerClient,
];
const DEFERRED_BLACKHOLE: u32 = 0xffff_029a;

fn deferred_unicast_families() -> Vec<(Afi, Safi)> {
    vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]
}

fn deferred_unicast_hosts() -> [Prefix; 2] {
    [
        v4_prefix(),
        Prefix::V6(Ipv6Prefix::new("2001:db8::7".parse().unwrap(), 128)),
    ]
}

fn deferred_unicast_manager() -> RibManager {
    restart_unicast_manager(true)
}

fn restart_unicast_manager(armed: bool) -> RibManager {
    let (_tx, rx) = mpsc::channel(8);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_mins(2),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: peer_v4(Ipv4Addr::new(192, 0, 2, 1)).into(),
            families: deferred_unicast_families(),
        }],
    })
    .with_eor_grace(crate::EorGraceConfig {
        peers: [2, 3]
            .map(|octet| crate::EorGracePeerConfig {
                peer: PeerId::from_addr(v4(octet)).into(),
                deadline,
                families: deferred_unicast_families(),
            })
            .into(),
        replay_owners: vec!["deferral-test".to_string()],
    });
    if armed {
        arm_selection_waiter(
            &mut manager,
            peer_v4(Ipv4Addr::new(192, 0, 2, 1)),
            &deferred_unicast_families(),
        );
    }
    let source = Ipv4Addr::new(198, 51, 100, 250);
    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::BgpLsRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: crate::orr::fixtures::square_topology(source),
        withdrawn: vec![],
    });
    manager
}

fn deferred_unicast_policy(private: bool, deny_local: bool) -> Option<PolicyChain> {
    if !private && !deny_local {
        return None;
    }
    let mut chain = deny_prefixes_chain(&[v4_prefix()]);
    let mut statement = chain.policies[0].policy.entries[0].clone();
    statement.prefix = None;
    let mut entries = Vec::new();
    if deny_local {
        let mut deny = statement.clone();
        deny.match_community = vec![rustbgpd_policy::CommunityMatch::Standard {
            value: DEFERRED_BLACKHOLE,
        }];
        entries.push(deny);
    }
    if private {
        // A real peer-context criterion disqualifies grouping without changing
        // this fixture's export decisions.
        statement.match_neighbor_set = Some(
            rustbgpd_policy::NeighborSetMatch {
                addresses: vec![],
                remote_asns: vec![u32::MAX],
                peer_groups: vec![],
            }
            .into(),
        );
        entries.push(statement);
    }
    chain.policies[0].policy.entries = entries;
    Some(PolicyChain::from_named(chain.policies))
}

fn deferred_unicast_peer(
    manager: &mut RibManager,
    peer: PeerId,
    mode: DeferredUnicastMode,
    deny_local: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    let add_path = matches!(mode, DeferredUnicastMode::AddPath);
    let orr = matches!(mode, DeferredUnicastMode::Orr);
    let per_client = matches!(
        mode,
        DeferredUnicastMode::GroupedPerClient | DeferredUnicastMode::PrivatePerClient
    );
    let vantage = IpAddr::V4(Ipv4Addr::new(
        10,
        0,
        crate::orr::fixtures::B,
        crate::orr::fixtures::X,
    ));
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id: 0,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: vec![],
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65_010,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: deferred_unicast_policy(
            matches!(mode, DeferredUnicastMode::PrivatePerClient),
            deny_local,
        ),
        sendable_families: deferred_unicast_families(),
        is_ebgp: !orr,
        route_reflector_client: orr,
        sole_neighbor: false,
        orr_vantage: orr.then_some(vantage),
        per_client_best: per_client,
        interpret_rfc1997: true,
        add_path_send_families: if add_path {
            add_path_limits(deferred_unicast_families(), 4)
        } else {
            vec![]
        },
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    if orr {
        assert!(
            manager.orr.spf.contains_key(&vantage),
            "exercise resolved ORR"
        );
    }
    if per_client {
        assert_eq!(
            manager.grouped_member_of(peer).is_some(),
            matches!(mode, DeferredUnicastMode::GroupedPerClient),
            "exercise the requested per-client path"
        );
    }
    outbound_rx
}

fn deferred_unicast_local(prefix: Prefix, path_id: u32, preference: u32) -> Route {
    let mut route = local_route(prefix, path_id);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(preference));
        attrs.push(PathAttribute::Communities(vec![DEFERRED_BLACKHOLE]));
    });
    route
}

fn deferred_unicast_lease(
    manager: &mut RibManager,
    route: Route,
) -> crate::injection_lease::LeaseGeneration {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectLeasedRoute {
        route,
        owner: "deferral-test".to_string(),
        lease_seconds: 5,
        reply,
    });
    response.try_recv().unwrap().unwrap().1
}

fn deferred_unicast_received(manager: &mut RibManager, prefixes: &[Prefix]) -> PeerId {
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 9));
    manager.handle_update(registering_peer_up(source, 0));
    let announced = prefixes
        .iter()
        .map(|prefix| {
            let mut route = local_route(*prefix, 91);
            set_peer(&mut route, source);
            route.origin_type = crate::route::RouteOrigin::Ebgp;
            route.next_hop = match prefix {
                Prefix::V4(_) => IpAddr::V4(Ipv4Addr::new(
                    10,
                    0,
                    crate::orr::fixtures::Y,
                    crate::orr::fixtures::A,
                )),
                Prefix::V6(_) => IpAddr::V6("2001:db8::9".parse().unwrap()),
            };
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.retain(|attr| !matches!(attr, PathAttribute::AsPath(_)));
                attrs.push(PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65_009])],
                }));
                attrs.push(PathAttribute::LocalPref(300));
            });
            route
        })
        .collect();

    register_test_peer(manager, source, 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 0,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
    source
}

fn deferred_unicast_drain(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> Vec<OutboundRouteUpdate> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

#[track_caller]
fn assert_deferred_unicast_replay(
    updates: &[OutboundRouteUpdate],
    mode: DeferredUnicastMode,
    prefixes: &[Prefix],
    multiple: bool,
) {
    assert!(updates.iter().all(|update| update.end_of_rib.is_empty()));
    assert!(
        updates
            .iter()
            .all(|update| update.unicast_withdrawals().next().is_none())
    );
    let announced: BTreeSet<_> = updates
        .iter()
        .flat_map(|update| update.announce.iter())
        .map(|route| {
            assert_eq!(route.peer, LOCAL_PEER, "{mode:?}: received route escaped");
            assert!(route.next_hop.is_unspecified(), "keep next-hop self");
            (route.prefix, route.path_id)
        })
        .collect();
    let expected: BTreeSet<_> = prefixes
        .iter()
        .flat_map(|prefix| {
            let ids = if matches!(mode, DeferredUnicastMode::AddPath) {
                if multiple { vec![1, 2] } else { vec![1] }
            } else {
                vec![0]
            };
            ids.into_iter().map(|path_id| (*prefix, path_id))
        })
        .collect();
    assert_eq!(announced, expected, "{mode:?}: exact local replay");
    assert_eq!(
        updates
            .iter()
            .map(|update| update.announce.len())
            .sum::<usize>(),
        announced.len(),
        "a path must not be announced twice in one replay"
    );
}

fn deferred_unicast_explain(
    manager: &mut RibManager,
    target: PeerId,
    prefix: Prefix,
    mode: DeferredUnicastMode,
    source: (PeerId, u32),
) -> crate::update::ExplainAdvertisedRoute {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer: target,
        prefix,
        rd: None,
        labeled: false,
        source: matches!(mode, DeferredUnicastMode::AddPath).then_some(
            crate::update::RouteSourceIdentity {
                peer: source.0,
                path_id: source.1,
            },
        ),
        reply,
    });
    response.try_recv().unwrap().unwrap()
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one restart transcript checks every selection mode and each export phase"
)]
fn injected_unicast_is_exported_during_selection_deferral() {
    for mode in DEFERRED_UNICAST_MODES {
        let mut manager = deferred_unicast_manager();
        let target = PeerId::from_addr(v4(2));
        let mut target_rx = deferred_unicast_peer(&mut manager, target, mode, false);
        assert!(deferred_unicast_drain(&mut target_rx).is_empty());
        // The session sends each export as it comes, as a live one does.
        let mut exported = Vec::new();
        let mut send = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
            exported.extend(deferred_unicast_drain(rx).into_iter().map(delivered));
        };
        let hosts = deferred_unicast_hosts();
        inject(&mut manager, deferred_unicast_local(hosts[0], 17, 150));
        send(&mut target_rx);
        let generation =
            deferred_unicast_lease(&mut manager, deferred_unicast_local(hosts[1], 17, 150));
        send(&mut target_rx);
        for prefix in hosts {
            inject(&mut manager, deferred_unicast_local(prefix, 23, 100));
            send(&mut target_rx);
        }
        let source = deferred_unicast_received(&mut manager, &hosts);
        send(&mut target_rx);
        for prefix in hosts {
            let best = manager.loc_rib.get(&prefix).expect("local path selected");
            assert_eq!((best.peer, best.path_id), (LOCAL_PEER, 17), "{mode:?}");
            assert!(best.communities().contains(&DEFERRED_BLACKHOLE));
            let page = query(&mut manager, prefix, 17, None, 10).unwrap();
            assert_eq!(
                row(&page, target).disposition,
                RouteExportDisposition::Committed
            );
            let explanation =
                deferred_unicast_explain(&mut manager, target, prefix, mode, (LOCAL_PEER, 17));
            assert_eq!(
                explanation.decision,
                crate::update::ExplainDecision::Advertise
            );
            assert!(explanation.already_advertised);
            assert_eq!(
                (explanation.route_peer, explanation.route_path_id),
                (Some(LOCAL_PEER), Some(17))
            );
            assert!(
                explanation
                    .orr_candidates
                    .iter()
                    .all(|route| route.peer == LOCAL_PEER)
            );
            let page = query(&mut manager, prefix, 23, None, 10).unwrap();
            let export = row(&page, target);
            assert_eq!(
                export.disposition,
                if matches!(mode, DeferredUnicastMode::AddPath) {
                    RouteExportDisposition::Committed
                } else {
                    RouteExportDisposition::Withheld
                }
            );
            if matches!(mode, DeferredUnicastMode::AddPath) {
                assert_eq!(export.advertised_path_id, 2);
                let held =
                    deferred_unicast_explain(&mut manager, target, prefix, mode, (source, 91));
                assert_eq!(held.decision, crate::update::ExplainDecision::NoBestRoute);
                assert!(!held.already_advertised);
                assert!(
                    held.reasons
                        .iter()
                        .any(|reason| reason.code == "no_best_route")
                );
            } else {
                assert_eq!(export.reason, "not_selected");
            }
        }
        let retained = manager.ribs.get(&source).unwrap();
        assert_eq!(retained.len(), 2);
        assert!(
            retained
                .iter()
                .all(|route| !route.is_stale && !route.status.is_llgr_stale())
        );
        assert_eq!(
            manager
                .injection_leases()
                .live_generation("deferral-test")
                .0,
            Some(generation)
        );
        send(&mut target_rx);
        assert_deferred_unicast_replay(&exported, mode, &hosts, true);

        let late = PeerId::from_addr(v4(3));
        let mut late_rx = deferred_unicast_peer(&mut manager, late, mode, false);
        assert_deferred_unicast_replay(&deferred_unicast_drain(&mut late_rx), mode, &hosts, true);
        // Hold every channel permit so a real local replacement waits for
        // admission. The retry must deliver that change, not just inspect an
        // already-current private Adj-RIB-Out and legitimately emit nothing.
        let mut permits = Vec::new();
        while let Ok(permit) = manager.outbound_peers[&late].clone().try_reserve_owned() {
            permits.push(permit);
        }
        assert!(!permits.is_empty());
        let mut changed_local = deferred_unicast_local(hosts[0], 17, 150);
        AttrSet::edit(&mut changed_local.attributes, |attrs| {
            attrs.push(PathAttribute::Med(99));
        });
        inject(&mut manager, changed_local);
        assert_deferred_unicast_replay(
            &deferred_unicast_drain(&mut target_rx),
            mode,
            &[hosts[0]],
            false,
        );
        let grouped = manager.grouped_member_of(late).is_some();
        assert_eq!(manager.dirty_peers.contains(&late), grouped);
        assert_eq!(manager.owing(late).is_some(), !grouped);
        assert_eq!(
            row(&query(&mut manager, hosts[0], 17, None, 10).unwrap(), late).reason,
            if grouped {
                "outbound_resync"
            } else {
                "not_yet_committed"
            }
        );
        assert!(deferred_unicast_drain(&mut late_rx).is_empty());
        drop(permits);
        manager.resync_dirty_peers_bounded();
        let resync = deferred_unicast_drain(&mut late_rx);
        let replayed = if manager.grouped_member_of(late).is_some() {
            hosts.as_slice()
        } else {
            &hosts[..1]
        };
        assert_deferred_unicast_replay(&resync, mode, replayed, false);
        assert!(
            resync
                .iter()
                .flat_map(|update| update.announce.iter())
                .any(|route| route.prefix == hosts[0] && route.med_attr() == Some(99))
        );
        for prefix in hosts {
            assert_eq!(
                row(&query(&mut manager, prefix, 17, None, 10).unwrap(), late).disposition,
                RouteExportDisposition::Committed
            );
        }

        // Removing the preferred local path promotes the other local path,
        // even though the retained received competitor has higher LOCAL_PREF.
        withdraw(&mut manager, hosts[0], 17);
        assert_eq!(manager.loc_rib.get(&hosts[0]).unwrap().path_id, 23);
        let page = query(&mut manager, hosts[0], 23, None, 10).unwrap();
        assert_eq!(
            row(&page, target).disposition,
            RouteExportDisposition::Committed
        );
        for rx in [&mut target_rx, &mut late_rx] {
            let updates = deferred_unicast_drain(rx);
            assert!(updates.iter().all(|update| update.end_of_rib.is_empty()));
            let announced: Vec<_> = updates
                .iter()
                .flat_map(|update| update.announce.iter())
                .collect();
            let withdrawn: Vec<_> = updates
                .iter()
                .flat_map(|update| update.unicast_withdrawals().copied())
                .collect();
            if matches!(mode, DeferredUnicastMode::AddPath) {
                // During the hold path 23 keeps its key: only the removed
                // path's key leaves, and nothing moves.
                assert!(announced.is_empty(), "{mode:?}");
                assert_eq!(withdrawn, [(hosts[0], 1)], "{mode:?}");
            } else {
                assert_eq!(announced.len(), 1);
                assert_eq!(
                    (announced[0].prefix, announced[0].peer),
                    (hosts[0], LOCAL_PEER)
                );
                assert_eq!(announced[0].local_pref(), 100);
                assert_eq!(withdrawn, []);
            }
        }

        // An ordinary untagged aggregate waits alongside received routes.
        let plain = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24));
        inject(&mut manager, local_route(plain, 71));
        assert!(manager.loc_rib.get(&plain).is_none());
        assert!(deferred_unicast_drain(&mut target_rx).is_empty());
        assert!(deferred_unicast_drain(&mut late_rx).is_empty());
        assert_eq!(
            row(&query(&mut manager, plain, 71, None, 10).unwrap(), target).reason,
            "selection_deferred"
        );

        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::MarkReplayComplete {
            owner: "deferral-test".to_string(),
            incarnation: manager.injection_leases().incarnation(),
            reply,
        });
        assert_eq!(
            response.try_recv().unwrap().unwrap(),
            super::super::ReplayComplete::Released
        );
        for family in deferred_unicast_families() {
            assert!(manager.selection_deferred(family));
        }
        assert!(deferred_unicast_drain(&mut target_rx).is_empty());
        assert!(deferred_unicast_drain(&mut late_rx).is_empty());

        manager.expire_selection_deferral();
        // A private receiver is owed both families. The drain sends one
        // family per step, and a receiver's next step waits for its session
        // to write the one before.
        let mut released = [Vec::new(), Vec::new()];
        for _ in 0..8 {
            manager.resync_dirty_peers_bounded();
            for (rx, sent) in [&mut target_rx, &mut late_rx]
                .into_iter()
                .zip(&mut released)
            {
                sent.extend(deferred_unicast_drain(rx).into_iter().map(delivered));
            }
        }
        assert!(!manager.resync_tick_pending());
        for prefix in hosts {
            assert_eq!(
                manager.loc_rib.get(&prefix).unwrap().peer,
                source,
                "received index survives the window"
            );
        }
        for updates in released {
            for family in deferred_unicast_families() {
                let mut terminal = false;
                let mut count = 0;
                let mut announced = false;
                for update in &updates {
                    for route in update
                        .announce
                        .iter()
                        .filter(|route| prefix_family(&route.prefix) == family)
                    {
                        assert!(!terminal, "{mode:?}: release data follows EoR");
                        announced |= route.peer == source;
                    }
                    if update.end_of_rib.contains(&family) {
                        terminal = true;
                        count += 1;
                    }
                }
                assert!(announced, "{mode:?}: released received path is exported");
                assert_eq!(count, 1, "{mode:?}: exactly one EoR per family");
            }
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one dual-stack transcript pins the RTBH boundary across every export mode"
)]
fn unicast_deferral_exempts_only_local_rtbh_candidates() {
    let defaults = [
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)),
        Prefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0)),
    ];
    let aggregates = [
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24)),
        Prefix::V6(Ipv6Prefix::new("2001:db8:10::".parse().unwrap(), 64)),
    ];
    for mode in DEFERRED_UNICAST_MODES {
        let mut manager = deferred_unicast_manager();
        let target = PeerId::from_addr(v4(2));
        let mut rx = deferred_unicast_peer(&mut manager, target, mode, false);
        assert!(deferred_unicast_drain(&mut rx).is_empty());
        let hosts = deferred_unicast_hosts();
        for prefix in defaults.into_iter().chain(aggregates) {
            inject(&mut manager, local_route(prefix, 23));
            assert!(
                manager.loc_rib.get(&prefix).is_none(),
                "{mode:?}: non-RTBH held"
            );
            let page = query(&mut manager, prefix, 23, None, 10).unwrap();
            assert_eq!(
                row(&page, target).disposition,
                RouteExportDisposition::Pending
            );
            assert_eq!(row(&page, target).reason, "selection_deferred");
            let explain =
                deferred_unicast_explain(&mut manager, target, prefix, mode, (LOCAL_PEER, 23));
            assert_eq!(
                explain.decision,
                crate::update::ExplainDecision::NoBestRoute
            );
        }
        assert!(deferred_unicast_drain(&mut rx).is_empty());
        // Host shape is sufficient without BLACKHOLE; the leased API follows
        // the same rule as the unleased API and preserves arbitrary path IDs.
        inject(&mut manager, local_route(hosts[0], 17));
        deferred_unicast_lease(&mut manager, local_route(hosts[1], 17));
        for prefix in aggregates {
            // The same prefix has an untagged local path with a lower path ID.
            // Eligibility is per candidate, not a prefix-wide exemption.
            inject(&mut manager, deferred_unicast_local(prefix, 71, 50));
            assert_eq!(manager.loc_rib.get(&prefix).unwrap().path_id, 71);
            assert_eq!(
                row(&query(&mut manager, prefix, 23, None, 10).unwrap(), target).reason,
                "selection_deferred"
            );
        }
        let immediate: Vec<_> = hosts.into_iter().chain(aggregates).collect();
        assert_deferred_unicast_replay(&deferred_unicast_drain(&mut rx), mode, &immediate, false);
        let all: Vec<_> = immediate.iter().copied().chain(defaults).collect();
        let source = deferred_unicast_received(&mut manager, &all);
        assert!(deferred_unicast_drain(&mut rx).is_empty());
        assert_eq!(manager.ribs[&source].len(), 6);
        assert!(
            manager.ribs[&source]
                .iter()
                .all(|route| !route.is_stale && !route.status.is_llgr_stale())
        );
        for prefix in &immediate {
            let selected = manager.loc_rib.get(prefix).unwrap();
            assert_eq!(
                selected.peer, LOCAL_PEER,
                "{mode:?}: received candidate held"
            );
            let id = if hosts.contains(prefix) { 17 } else { 71 };
            assert_eq!(selected.path_id, id);
            assert_eq!(
                row(&query(&mut manager, *prefix, id, None, 10).unwrap(), target).disposition,
                RouteExportDisposition::Committed
            );
        }
        let late = PeerId::from_addr(v4(3));
        let mut late_rx = deferred_unicast_peer(&mut manager, late, mode, false);
        assert_deferred_unicast_replay(
            &deferred_unicast_drain(&mut late_rx),
            mode,
            &immediate,
            false,
        );
        // A full writer makes the retry restage the exact tagged aggregate,
        // including when its untagged sibling has a better rank.
        let mut permits = Vec::new();
        while let Ok(permit) = manager.outbound_peers[&late].clone().try_reserve_owned() {
            permits.push(permit);
        }
        let mut changed = deferred_unicast_local(aggregates[0], 71, 50);
        AttrSet::edit(&mut changed.attributes, |attrs| {
            attrs.push(PathAttribute::Med(99));
        });
        inject(&mut manager, changed);
        let grouped = manager.grouped_member_of(late).is_some();
        assert_eq!(manager.dirty_peers.contains(&late), grouped);
        assert_eq!(manager.owing(late).is_some(), !grouped);
        assert!(deferred_unicast_drain(&mut late_rx).is_empty());
        let _ = deferred_unicast_drain(&mut rx);
        drop(permits);
        manager.resync_dirty_peers_bounded();
        let recovery = deferred_unicast_drain(&mut late_rx);
        assert!(
            recovery
                .iter()
                .flat_map(|update| update.announce.iter())
                .any(|route| route.prefix == aggregates[0] && route.med_attr() == Some(99))
        );
        assert!(
            recovery
                .iter()
                .flat_map(|update| update.announce.iter())
                .all(|route| immediate.contains(&route.prefix) && route.peer == LOCAL_PEER)
        );
        for prefix in hosts.into_iter().chain(aggregates) {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::WithdrawInjected {
                prefix,
                path_id: if hosts.contains(&prefix) { 17 } else { 71 },
                allow_missing: false,
                owner: if prefix == hosts[1] {
                    "deferral-test"
                } else {
                    ""
                }
                .to_string(),
                override_owner: false,
                reply,
            });
            response.try_recv().unwrap().unwrap();
            assert!(
                manager.loc_rib.get(&prefix).is_none(),
                "{mode:?}: fallback still held"
            );
        }
        for outbound in [&mut rx, &mut late_rx] {
            let updates = deferred_unicast_drain(outbound);
            assert!(
                updates
                    .iter()
                    .all(|update| update.announce.is_empty() && update.end_of_rib.is_empty())
            );
            assert_eq!(
                updates
                    .iter()
                    .map(|update| update.unicast_withdrawals().count())
                    .sum::<usize>(),
                4
            );
        }
        // After release the retained received fallback wins all six prefixes,
        // including the defaults and aggregates that never bypassed deferral.
        manager.expire_selection_deferral();
        for prefix in all {
            assert_eq!(
                manager.loc_rib.get(&prefix).unwrap().peer,
                source,
                "{mode:?}: received fallback"
            );
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one startup transcript checks late joins and completion ordering in every export mode"
)]
fn dormant_selection_arming_replays_frozen_routes_to_late_joiners() {
    fn check_advertised(manager: &mut RibManager, peer: PeerId, expected: &BTreeSet<Prefix>) {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryRoutesPage {
            accept_releasing: false,
            live: false,
            scope: crate::update::RouteQueryScope::Advertised { peer },
            filter: None,
            after: None,
            expected_version: None,
            page_size: 64,
            reply,
        });
        let page = response.try_recv().unwrap().unwrap();
        assert_eq!(page.total, u64::try_from(expected.len()).unwrap());
        assert!(!page.has_more);
        assert_eq!(
            page.routes
                .iter()
                .map(|route| route.prefix)
                .collect::<BTreeSet<_>>(),
            *expected
        );
        let (reply, mut count) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryAdvertisedCount { peer, reply });
        assert_eq!(count.try_recv().unwrap(), expected.len());
    }
    let defaults = [
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)),
        Prefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0)),
    ];
    let received = [
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24)),
        Prefix::V6(Ipv6Prefix::new("2001:db8:10::".parse().unwrap(), 64)),
    ];
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    for mode in DEFERRED_UNICAST_MODES {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(10, 255, 0, 1)),
            BgpMetrics::new(),
        )
        .with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![crate::SelectionDeferralWaiterConfig {
                peer: waiter.into(),
                families: deferred_unicast_families(),
            }],
        });
        let topology_source = Ipv4Addr::new(198, 51, 100, 250);

        register_test_peer(&mut manager, peer_v4(topology_source), 0);
        manager.handle_update(RibUpdate::BgpLsRoutesReceived {
            peer: peer_v4(topology_source),
            session_id: 0,
            announced: crate::orr::fixtures::square_topology(topology_source),
            withdrawn: vec![],
        });
        let observer = PeerId::from_addr(v4(4));
        let mut observer_rx = deferred_unicast_peer(&mut manager, observer, mode, false);
        let initial = deferred_unicast_drain(&mut observer_rx);
        assert_eq!(
            initial
                .iter()
                .map(|update| update.end_of_rib.len())
                .sum::<usize>(),
            2
        );
        for prefix in defaults {
            inject(&mut manager, local_route(prefix, 17));
        }
        let source = deferred_unicast_received(&mut manager, &received);
        let all: BTreeSet<_> = defaults.into_iter().chain(received).collect();
        assert_eq!(
            deferred_unicast_drain(&mut observer_rx)
                .iter()
                .flat_map(|update| update.announce.iter().map(|route| route.prefix))
                .collect::<BTreeSet<_>>(),
            all
        );
        assert!(
            deferred_unicast_families()
                .iter()
                .all(|family| !manager.selection_deferred(*family))
        );

        // The real stamped PeerUp arms the dormant gate over existing state.
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: waiter,
            session_id: 77,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved(deferred_unicast_families()),
            peer_enhanced_refresh: false,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        let (outbound_tx, mut waiter_rx) = mpsc::channel(64);
        let mut up = super::lifecycle::test_peer_up(waiter, 77, outbound_tx);
        if let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        {
            *sendable_families = deferred_unicast_families();
        }
        manager.handle_update(up);
        assert!(
            deferred_unicast_families()
                .iter()
                .all(|family| manager.selection_deferred(*family))
        );
        assert!(deferred_unicast_drain(&mut waiter_rx).is_empty());
        let late = PeerId::from_addr(v4(5));
        let mut late_rx = deferred_unicast_peer(&mut manager, late, mode, false);
        assert!(deferred_unicast_drain(&mut late_rx).is_empty());
        check_advertised(&mut manager, late, &BTreeSet::new());
        // A source-less Add-Path explain previously read the frozen Loc-RIB
        // row even though its candidate staging correctly exported nothing.
        for prefix in defaults.into_iter().chain(received) {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
                peer: late,
                prefix,
                rd: None,
                labeled: false,
                source: None,
                reply,
            });
            let explanation = response.try_recv().unwrap().unwrap();
            assert_eq!(
                explanation.decision,
                crate::update::ExplainDecision::NoBestRoute,
                "{mode:?}"
            );
            assert!(!explanation.already_advertised);
        }
        let mut released = HashSet::new();
        let mut replay = Vec::new();
        for (afi, safi) in deferred_unicast_families() {
            manager.handle_update(RibUpdate::EndOfRib {
                peer: waiter,
                session_id: 77,
                afi,
                safi,
            });
            released.insert((afi, safi));
            for _ in 0..4 {
                manager.resync_dirty_peers_bounded();
                replay.extend(
                    deferred_unicast_drain(&mut late_rx)
                        .into_iter()
                        .map(delivered),
                );
            }
            let expected = all
                .iter()
                .copied()
                .filter(|prefix| released.contains(&prefix_family(prefix)))
                .collect();
            check_advertised(&mut manager, late, &expected);
        }
        // The session sends what it got; a credit-refused replay is
        // completed by the resync ticks.
        replay.extend(
            deferred_unicast_drain(&mut late_rx)
                .into_iter()
                .map(delivered),
        );
        for _ in 0..4 {
            manager.resync_dirty_peers_bounded();
            replay.extend(
                deferred_unicast_drain(&mut late_rx)
                    .into_iter()
                    .map(delivered),
            );
        }
        assert_eq!(
            replay
                .iter()
                .map(|update| update.announce.len())
                .sum::<usize>(),
            4,
            "{mode:?}: each missing initial slot is replayed exactly once"
        );
        assert!(
            !manager.pending_group_admitted.contains_record(late),
            "{mode:?}: completed initial replay retires its admitted proof"
        );
        assert_eq!(
            replay
                .iter()
                .flat_map(|update| update.announce.iter().map(|route| route.prefix))
                .collect::<BTreeSet<_>>(),
            all,
            "{mode:?}: unchanged group rows reach the joining member"
        );
        for family in deferred_unicast_families() {
            let mut terminal = false;
            let mut markers = 0;
            let mut prefixes = BTreeSet::new();
            for update in &replay {
                for route in update
                    .announce
                    .iter()
                    .filter(|route| prefix_family(&route.prefix) == family)
                {
                    assert!(!terminal, "{mode:?}: replay data followed the initial EoR");
                    prefixes.insert(route.prefix);
                    assert_eq!(
                        route.peer,
                        if defaults.contains(&route.prefix) {
                            LOCAL_PEER
                        } else {
                            source
                        }
                    );
                }
                if update.end_of_rib.contains(&family) {
                    terminal = true;
                    markers += 1;
                }
            }
            assert_eq!(
                prefixes.len(),
                2,
                "{mode:?}: both frozen routes precede completion"
            );
            assert_eq!(markers, 1, "{mode:?}: exactly one initial EoR");
        }
        assert!(
            deferred_unicast_drain(&mut observer_rx)
                .iter()
                .all(|update| update.end_of_rib.is_empty()),
            "{mode:?}: dormant observer already received its initial EoR"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "a real startup transition checks local candidate reclassification in every export mode"
)]
fn arming_selection_promotes_rtbh_over_a_preselected_ordinary_local_path() {
    let prefixes = [
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24)),
        Prefix::V6(Ipv6Prefix::new("2001:db8:10::".parse().unwrap(), 64)),
    ];
    for mode in DEFERRED_UNICAST_MODES {
        let mut manager = restart_unicast_manager(false);
        let observer = PeerId::from_addr(v4(4));
        let mut observer_rx = deferred_unicast_peer(&mut manager, observer, mode, false);
        let _ = deferred_unicast_drain(&mut observer_rx);
        for prefix in prefixes {
            inject(&mut manager, deferred_unicast_local(prefix, 71, 50));
            let mut ordinary = local_route(prefix, 23);
            AttrSet::edit(&mut ordinary.attributes, |attrs| {
                attrs.push(PathAttribute::LocalPref(300));
            });
            inject(&mut manager, ordinary);
            assert_eq!(manager.loc_rib.get(&prefix).unwrap().path_id, 23);
        }
        let _ = deferred_unicast_drain(&mut observer_rx);
        let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: waiter,
            session_id: 77,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved(deferred_unicast_families()),
            peer_enhanced_refresh: false,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        let (outbound_tx, mut waiter_rx) = mpsc::channel(64);
        let mut up = super::lifecycle::test_peer_up(waiter, 77, outbound_tx);
        if let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        {
            *sendable_families = deferred_unicast_families();
        }
        manager.handle_update(up);
        let _ = deferred_unicast_drain(&mut waiter_rx);
        for prefix in prefixes {
            assert!(manager.selection_deferred(prefix_family(&prefix)));
            assert_eq!(
                manager.loc_rib.get(&prefix).unwrap().path_id,
                71,
                "{mode:?}: a newly armed hold must reclassify existing local paths"
            );
            // Add-Path keeps the ordinary row frozen at its admitted key 2
            // beside the RTBH path, which kept key 1 from its own
            // announcement; single-best replaces it with the RTBH.
            let ordinary = row(
                &query(&mut manager, prefix, 23, None, 10).unwrap(),
                observer,
            )
            .clone();
            if matches!(mode, DeferredUnicastMode::AddPath) {
                assert_eq!(
                    (ordinary.disposition, ordinary.advertised_path_id),
                    (RouteExportDisposition::Committed, 2),
                    "{mode:?}"
                );
            } else {
                assert_eq!(ordinary.reason, "selection_deferred", "{mode:?}");
            }
            assert_eq!(
                row(
                    &query(&mut manager, prefix, 71, None, 10).unwrap(),
                    observer
                )
                .disposition,
                RouteExportDisposition::Committed
            );
        }
        let late = PeerId::from_addr(v4(5));
        let mut late_rx = deferred_unicast_peer(&mut manager, late, mode, false);
        assert_deferred_unicast_replay(
            &deferred_unicast_drain(&mut late_rx),
            mode,
            &prefixes,
            false,
        );
        let _ = deferred_unicast_drain(&mut observer_rx);
        for prefix in prefixes {
            withdraw(&mut manager, prefix, 71);
            assert!(
                manager.loc_rib.get(&prefix).is_none(),
                "{mode:?}: deleting RTBH must not expose the held local sibling"
            );
            assert!(manager.ribs[&LOCAL_PEER].get(&prefix, 23).is_some());
        }
        for rx in [&mut observer_rx, &mut late_rx] {
            assert!(
                deferred_unicast_drain(rx)
                    .iter()
                    .all(|update| update.announce.is_empty())
            );
        }
        for (afi, safi) in deferred_unicast_families() {
            manager.handle_update(RibUpdate::EndOfRib {
                peer: waiter,
                session_id: 77,
                afi,
                safi,
            });
        }
        for prefix in prefixes {
            assert_eq!(
                manager.loc_rib.get(&prefix).unwrap().path_id,
                23,
                "{mode:?}: the ordinary local candidate returns after release"
            );
        }
    }
}

#[test]
fn tagged_aggregate_keeps_deferral_exemption_after_export_policy_removes_blackhole() {
    for mode in [DeferredUnicastMode::Single, DeferredUnicastMode::AddPath] {
        let mut manager = deferred_unicast_manager();
        let target = PeerId::from_addr(v4(2));
        let mut rx = deferred_unicast_peer(&mut manager, target, mode, false);
        let mut policy = deny_prefixes_chain(&[v4_prefix()]);
        let entry = &mut policy.policies[0].policy.entries[0];
        entry.prefix = None;
        entry.action = rustbgpd_policy::PolicyAction::Permit;
        entry.modifications.communities_remove = vec![DEFERRED_BLACKHOLE];
        let policy = PolicyChain::from_named(policy.policies);
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer: target,
            export_policy: Some(policy),
            reply,
        });
        response.try_recv().unwrap().unwrap();
        let _ = deferred_unicast_drain(&mut rx);
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24));
        inject(&mut manager, deferred_unicast_local(prefix, 71, 50));
        let updates = deferred_unicast_drain(&mut rx);
        let announced: Vec<_> = updates
            .iter()
            .flat_map(|update| update.announce.iter())
            .collect();
        assert_eq!(
            announced.len(),
            1,
            "{mode:?}: source tag determines eligibility"
        );
        assert_eq!(announced[0].communities(), [] as [u32; 0]);
        assert_eq!(
            row(&query(&mut manager, prefix, 71, None, 10).unwrap(), target).disposition,
            RouteExportDisposition::Committed
        );
        let late = PeerId::from_addr(v4(3));
        let export_policy = manager.export_chains.for_peer(target).cloned();
        let mut late_rx = peer_up(
            &mut manager,
            late,
            deferred_unicast_families(),
            export_policy,
            0,
            64,
        );
        assert_eq!(
            deferred_unicast_drain(&mut late_rx)
                .iter()
                .map(|update| update.announce.len())
                .sum::<usize>(),
            1
        );
    }
}

#[test]
fn injected_unicast_replaces_frozen_received_selection_without_fallback() {
    for mode in DEFERRED_UNICAST_MODES {
        let mut manager = deferred_unicast_manager();
        let gate = manager.selection_deferral.take();
        let hosts = deferred_unicast_hosts();
        let source = deferred_unicast_received(&mut manager, &hosts);
        assert_eq!(manager.loc_rib.len(), 2);
        manager.selection_deferral = gate;

        let target = PeerId::from_addr(v4(2));
        let mut rx = deferred_unicast_peer(&mut manager, target, mode, false);
        assert!(
            deferred_unicast_drain(&mut rx).is_empty(),
            "{mode:?}: restored received selections remain withheld"
        );
        inject(&mut manager, deferred_unicast_local(hosts[0], 17, 150));
        assert_eq!(manager.loc_rib.get(&hosts[0]).unwrap().peer, LOCAL_PEER);
        assert_eq!(manager.loc_rib.get(&hosts[1]).unwrap().peer, source);
        assert_deferred_unicast_replay(&deferred_unicast_drain(&mut rx), mode, &hosts[..1], false);
        assert_eq!(
            row(
                &query(&mut manager, hosts[0], 17, None, 10).unwrap(),
                target
            )
            .disposition,
            RouteExportDisposition::Committed,
            "a frozen received prefix must not block an unrelated local commit"
        );

        withdraw(&mut manager, hosts[0], 17);
        assert!(manager.loc_rib.get(&hosts[0]).is_none());
        assert_eq!(manager.loc_rib.get(&hosts[1]).unwrap().peer, source);
        let withdrawn = deferred_unicast_drain(&mut rx);
        assert!(
            withdrawn
                .iter()
                .all(|update| update.announce.is_empty() && update.end_of_rib.is_empty())
        );
        assert_eq!(
            withdrawn
                .iter()
                .flat_map(|update| update.unicast_withdrawals().map(|(prefix, _)| *prefix))
                .collect::<Vec<_>>(),
            vec![hosts[0]],
            "{mode:?}: last-local removal must not fall back to the frozen source"
        );

        manager.expire_selection_deferral();
        for prefix in hosts {
            assert_eq!(manager.loc_rib.get(&prefix).unwrap().peer, source);
        }
        // One family's table per tick; the session writes it before the next.
        let mut released: Vec<_> = deferred_unicast_drain(&mut rx)
            .into_iter()
            .map(delivered)
            .collect();
        for _ in 0..4 {
            manager.resync_dirty_peers_bounded();
            released.extend(deferred_unicast_drain(&mut rx).into_iter().map(delivered));
        }
        assert_eq!(
            released
                .iter()
                .flat_map(|update| update.announce.iter().map(|route| route.prefix))
                .collect::<HashSet<_>>(),
            HashSet::from(hosts)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn injected_unicast_delete_and_expiry_withdraw_during_selection_deferral() {
    for mode in DEFERRED_UNICAST_MODES {
        let mut manager = deferred_unicast_manager();
        let target = PeerId::from_addr(v4(2));
        let mut rx = deferred_unicast_peer(&mut manager, target, mode, false);
        let hosts = deferred_unicast_hosts();
        inject(&mut manager, deferred_unicast_local(hosts[0], 17, 150));
        let generation =
            deferred_unicast_lease(&mut manager, deferred_unicast_local(hosts[1], 23, 150));
        let source = deferred_unicast_received(&mut manager, &hosts);
        assert_deferred_unicast_replay(&deferred_unicast_drain(&mut rx), mode, &hosts, false);
        withdraw(&mut manager, hosts[0], 17);
        let updates = deferred_unicast_drain(&mut rx);
        assert!(
            updates
                .iter()
                .all(|update| update.announce.is_empty() && update.end_of_rib.is_empty())
        );
        assert_eq!(
            updates
                .iter()
                .flat_map(|update| update.unicast_withdrawals().copied())
                .collect::<Vec<_>>(),
            vec![(
                hosts[0],
                u32::from(matches!(mode, DeferredUnicastMode::AddPath))
            )]
        );
        assert!(manager.loc_rib.get(&hosts[0]).is_none());
        assert_eq!(manager.ribs.get(&source).unwrap().len(), 2);

        tokio::time::advance(Duration::from_secs(5)).await;
        let (expired, _) = manager.injection_leases().take_expired();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].generation, generation);
        manager.handle_update(RibUpdate::ExpireInjectionLeases { leases: expired });
        let updates = deferred_unicast_drain(&mut rx);
        assert!(
            updates
                .iter()
                .all(|update| update.announce.is_empty() && update.end_of_rib.is_empty())
        );
        assert_eq!(
            updates
                .iter()
                .flat_map(|update| update.unicast_withdrawals().copied())
                .collect::<Vec<_>>(),
            vec![(
                hosts[1],
                u32::from(matches!(mode, DeferredUnicastMode::AddPath))
            )]
        );
        assert!(manager.loc_rib.get(&hosts[1]).is_none());
        assert_eq!(manager.ribs.get(&source).unwrap().len(), 2);
        assert!(
            manager
                .injection_leases()
                .live_generation("deferral-test")
                .0
                .is_none()
        );
        for family in deferred_unicast_families() {
            assert!(manager.selection_deferred(family));
        }
    }
}

#[test]
fn injected_unicast_policy_deny_does_not_reveal_received_during_deferral() {
    for mode in DEFERRED_UNICAST_MODES {
        let mut manager = deferred_unicast_manager();
        let target = PeerId::from_addr(v4(2));
        let mut rx = deferred_unicast_peer(&mut manager, target, mode, true);
        let hosts = deferred_unicast_hosts();
        for prefix in hosts {
            inject(&mut manager, deferred_unicast_local(prefix, 17, 150));
        }
        let source = deferred_unicast_received(&mut manager, &hosts);
        for prefix in hosts {
            assert_eq!(manager.loc_rib.get(&prefix).unwrap().peer, LOCAL_PEER);
            let page = query(&mut manager, prefix, 17, None, 10).unwrap();
            assert_eq!(
                row(&page, target).disposition,
                RouteExportDisposition::Withheld
            );
            assert_eq!(row(&page, target).reason, "export_policy");
            let explanation =
                deferred_unicast_explain(&mut manager, target, prefix, mode, (LOCAL_PEER, 17));
            assert_eq!(explanation.decision, crate::update::ExplainDecision::Deny);
            assert!(!explanation.already_advertised);
        }
        assert_eq!(manager.ribs.get(&source).unwrap().len(), 2);
        assert!(deferred_unicast_drain(&mut rx).is_empty());
        let late = PeerId::from_addr(v4(3));
        let mut late_rx = deferred_unicast_peer(&mut manager, late, mode, true);
        assert!(deferred_unicast_drain(&mut late_rx).is_empty());
        manager.mark_outbound_dirty(late);
        manager.distribute_resync_request();
        assert!(deferred_unicast_drain(&mut late_rx).is_empty());
    }
}

/// A dirty outbound peer is pending, not committed or withheld; a key with
/// no local rule is listed as not found, with no rows.
#[test]
fn flowspec_pending_resync_and_missing_rule() {
    let (mut manager, _tx) = manager();
    let peer = v4(1);
    let _rx = peer_up(
        &mut manager,
        PeerId::from_addr(peer),
        ipv4_flowspec_sendable(),
        None,
        0,
        64,
    );
    let rule = local_rule(&[]);
    let key = rule.selection_key();

    let page = query_rule(&mut manager, &key, None, None, 10).unwrap();
    assert_eq!(page.routes, not_found(0));

    inject_rule(&mut manager, rule);
    manager.dirty_peers.insert(PeerId::from_addr(peer));
    let page = query_rule(&mut manager, &key, None, None, 10).unwrap();
    let export = row(&page, PeerId::from_addr(peer));
    assert_eq!(export.disposition, RouteExportDisposition::Pending);
    assert_eq!(export.reason, "outbound_resync");
}

/// The `FlowSpec` walk pages, lists named managed peers without a session as
/// not Established, and is fenced like the unicast walk: replacing the rule
/// between pages invalidates the resumed walk.
#[test]
fn flowspec_walk_pages_and_aborts_on_a_replaced_rule() {
    let (mut manager, _tx) = manager();
    let _receivers: Vec<_> = [2, 3]
        .into_iter()
        .map(|octet| {
            peer_up(
                &mut manager,
                PeerId::from_addr(v4(octet)),
                ipv4_flowspec_sendable(),
                None,
                0,
                64,
            )
        })
        .collect();
    let rule = local_rule(&[]);
    let key = rule.selection_key();
    inject_rule(&mut manager, rule);
    let named = Some(vec![(v4(1), None), (v4(2), None)]);

    let first = query_rule(&mut manager, &key, named.clone(), None, 2).unwrap();
    assert_eq!(peers_of(&first), vec![v4(1), v4(2)]);
    assert_eq!(
        row(&first, PeerId::from_addr(v4(1))).disposition,
        RouteExportDisposition::NotEstablished
    );
    let last = query_rule(&mut manager, &key, named.clone(), resume_of(&first), 2).unwrap();
    assert_eq!(peers_of(&last), vec![v4(3)]);
    assert!(last.next.is_none());

    inject_rule(&mut manager, local_rule(&[65_000 << 16 | 1]));
    assert_eq!(
        query_rule(&mut manager, &key, named, resume_of(&first), 2),
        Err(RouteExportPageError::Invalidated)
    );
}

// --- export settings a reload changes without resetting the session ---

/// The second page of a [`walk_started`] walk is refused.
fn assert_walk_invalidated(manager: &mut RibManager, first: &RouteExportPage) {
    assert_eq!(
        resume(manager, first),
        Err(RouteExportPageError::Invalidated)
    );
}

/// The second page of a [`walk_started`] walk is served under the first
/// page's version and completes the walk.
fn assert_walk_resumes(manager: &mut RibManager, first: &RouteExportPage) {
    let rest = resume(manager, first).unwrap();
    assert_eq!(peers_of(&rest), vec![v4(4)]);
    assert!(rest.next.is_none());
    assert_eq!(rest.version, first.version);
}

pub(super) fn install_prefix_limits(manager: &mut RibManager, txn: u64, peer: PeerId, ipv4: u32) {
    let config = crate::update::OutboundPrefixLimitConfig {
        neighbors: [(
            peer.addr().into(),
            crate::update::OutboundPrefixLimitPair {
                ipv4: std::num::NonZeroU32::new(ipv4),
                ipv6: None,
            },
        )]
        .into_iter()
        .collect(),
        interfaces: HashMap::new(),
        groups: HashMap::new(),
    };
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::PrepareOutboundPrefixLimits { txn, config, reply });
    rx.try_recv().unwrap().unwrap();
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ApplyOutboundPrefixLimits {
        txn,
        activate: true,
        reply,
    });
    rx.try_recv().unwrap().unwrap();
}

fn set_peer_group(manager: &mut RibManager, peer: PeerId, group: &str) {
    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 0,
        peer_group: Some(group.to_string()),
    });
}

const CONDITIONAL: &str = "backup";

/// A conditional advertisement controlling the walked route, present while
/// some route for `condition` passes `condition_policy`, with no debounce.
fn conditional_set(
    condition: Prefix,
    condition_policy: Option<PolicyChain>,
    attached: &[PeerId],
) -> crate::ConditionalAdvertisementSet {
    crate::ConditionalAdvertisementSet {
        definitions: vec![crate::ConditionalAdvertisement {
            name: Arc::from(CONDITIONAL),
            advertise_policy: rpol_chain(
                "policy ctl { term t { if route.prefix == 203.0.113.7/32 { accept } } term rest { reject } }",
                "ctl",
            ),
            advertise_if: crate::ConditionalAdvertiseIf::Present,
            condition_prefixes: vec![rustbgpd_policy::sets::PrefixSetEntry::exact(condition)],
            condition_policy,
            settle_time: std::time::Duration::ZERO,
            retiring: false,
        }],
        attachments: attached
            .iter()
            .map(|peer| (peer.addr().into(), vec![Arc::from(CONDITIONAL)]))
            .collect(),
    }
}

fn install_conditional(
    manager: &mut RibManager,
    set: crate::ConditionalAdvertisementSet,
) -> crate::ConditionalAdvertisementCapture {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::InstallConditionalAdvertisements {
        set,
        prior_gates: std::collections::BTreeMap::new(),
        swapping_datasets: vec![],
        reply,
    });
    rx.try_recv().unwrap()
}

fn other_prefix() -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32))
}

/// A reload that sets a listed peer's outbound prefix limit invalidates the
/// walk. Red proof: not advancing the export-settings generation in
/// `install_outbound_limit` fails this test.
#[test]
fn outbound_prefix_limit_changed_mid_walk_invalidates_the_resumed_walk() {
    let (mut manager, _receivers, first) = walk_started();
    install_prefix_limits(&mut manager, 1, PeerId::from_addr(v4(2)), 10);
    assert_walk_invalidated(&mut manager, &first);
}

/// A reload that moves a listed peer into a peer group invalidates the walk.
/// Red proof: not advancing the export-settings generation in
/// `set_peer_group` fails this test.
#[test]
fn peer_group_changed_mid_walk_invalidates_the_resumed_walk() {
    let (mut manager, _receivers, first) = walk_started();
    set_peer_group(&mut manager, PeerId::from_addr(v4(2)), "rs-clients");
    assert_walk_invalidated(&mut manager, &first);
}

/// A listed Add-Path peer's withheld family becoming sendable, with its own
/// send limit, changes what that peer is sent, so it invalidates the walk.
/// An Add-Path peer is in no update group, so no regroup moves the walk's
/// version. The unlock advances the export-settings generation.
#[test]
fn add_path_family_unlocked_mid_walk_invalidates_the_resumed_walk() {
    let (mut manager, _receivers, first) = walk_started_with(1, |_| {});
    let peer = PeerId::from_addr(v4(2));
    let family = (Afi::Ipv6, Safi::Unicast);
    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer,
        session_id: 0,
        family,
        add_path_send_limit: Some(2),
    });
    assert_eq!(manager.peer_add_path_send_limits[&peer][&family], 2);
    assert_walk_invalidated(&mut manager, &first);
}

/// Attaching a conditional advertisement to a listed peer gates its export,
/// so the install invalidates the walk. Red proof: not advancing the
/// export-settings generation in `settle_conditional_advertisement_change`
/// fails this test.
#[test]
fn conditional_advertisement_installed_mid_walk_invalidates_the_resumed_walk() {
    let (mut manager, _receivers, first) = walk_started();
    install_conditional(
        &mut manager,
        conditional_set(other_prefix(), None, &[PeerId::from_addr(v4(2))]),
    );
    assert_walk_invalidated(&mut manager, &first);
}

/// A paired install defers the peer's resync to the closing install, but the
/// explain reads the new gate at once, so it invalidates the walk too.
#[test]
fn paired_conditional_advertisement_mid_walk_invalidates_the_resumed_walk() {
    let listed = PeerId::from_addr(v4(2));
    let old = conditional_set(other_prefix(), None, &[listed]);
    let (mut manager, _receivers, first) = walk_started_with(0, |manager| {
        install_conditional(manager, old.clone());
    });
    let mut next = conditional_set(v4_prefix(), None, &[listed]);
    let mut prior = old.definitions[0].clone();
    prior.name = Arc::from("prior");
    prior.retiring = true;
    for names in next.attachments.values_mut() {
        names.push(Arc::clone(&prior.name));
    }
    let prior_gates = [(Arc::from(CONDITIONAL), Arc::clone(&prior.name))].into();
    next.definitions.push(prior);
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::InstallConditionalAdvertisements {
        set: next,
        prior_gates,
        swapping_datasets: vec![],
        reply,
    });
    rx.try_recv().unwrap();
    assert!(
        !manager.dirty_peers.contains(&listed),
        "the resync waits for the closing install"
    );
    assert_walk_invalidated(&mut manager, &first);
}

/// Compensating an install restores the prior gate, which invalidates a
/// walk begun under the installed one. The peer stays attached throughout,
/// so it never changes update group. Red proof as for the install.
#[test]
fn conditional_advertisement_restored_mid_walk_invalidates_the_resumed_walk() {
    let listed = PeerId::from_addr(v4(2));
    let mut capture = None;
    let (mut manager, _receivers, first) = walk_started_with(0, |manager| {
        install_conditional(manager, conditional_set(other_prefix(), None, &[listed]));
        capture = Some(install_conditional(
            manager,
            conditional_set(v4_prefix(), None, &[listed]),
        ));
    });
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::RestoreConditionalAdvertisements {
        capture: capture.unwrap(),
        reply,
    });
    rx.try_recv().unwrap();
    assert_walk_invalidated(&mut manager, &first);
}

/// Re-observing a conditional advertisement after its condition dataset
/// is swapped flips the gate of the attached listed peer, which invalidates
/// the walk even though no export chain reads that dataset. Red proof: not
/// advancing the export-settings generation in
/// `mark_conditional_advertisement_peers_dirty` fails this test.
#[test]
fn conditional_advertisement_reobserved_mid_walk_invalidates_the_resumed_walk() {
    let (condition_policy, handle) = allowed_dataset_chain(
        "policy p { term t { if route.prefix in allowed { accept } reject } }",
        true,
    );
    let (mut manager, _receivers, first) = walk_started_with(0, |manager| {
        install_conditional(
            manager,
            conditional_set(
                v4_prefix(),
                Some(condition_policy),
                &[PeerId::from_addr(v4(2))],
            ),
        );
    });
    assert_eq!(
        row(&first, PeerId::from_addr(v4(2))).disposition,
        RouteExportDisposition::Committed
    );
    handle.refresh(allowed_dataset(false));
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReobserveConditionalAdvertisements {
        datasets: vec!["allowed".to_string()],
        changed: vec![],
        reply,
    });
    rx.try_recv().unwrap();
    assert_walk_invalidated(&mut manager, &first);
}

/// A family the session withheld becoming sendable after a reload (for
/// example one that supplies `local_ipv6_nexthop`) invalidates the walk.
/// Red proof: not advancing the export-settings generation in
/// `handle_peer_family_sendable` fails this test.
#[test]
fn family_becoming_sendable_mid_walk_invalidates_the_resumed_walk() {
    let (mut manager, _tx) = manager();
    let withheld = PeerId::from_addr(v4(2));
    manager.handle_update(RibUpdate::SetPeerWithheldFamilies {
        peer: withheld,
        session_id: 0,
        families: vec![(
            (Afi::Ipv6, Safi::Unicast),
            crate::update::ExactExportErrorCode::MissingIpv6NextHop,
        )],
    });
    // ORF keeps the peer out of update groups, so no regroup reinstalls
    // its export chain and only the export-settings generation can move.
    let _withheld_rx = orf_peer_up(&mut manager, 2, ipv4_sendable(), true);
    let _receivers: Vec<_> = [3, 4]
        .into_iter()
        .map(|octet| {
            peer_up(
                &mut manager,
                PeerId::from_addr(v4(octet)),
                dual_stack_sendable(),
                None,
                0,
                64,
            )
        })
        .collect();
    let prefix = Prefix::V6(Ipv6Prefix::new("2001:db8::7".parse().unwrap(), 128));
    inject(&mut manager, local_route(prefix, 0));
    let first = query(&mut manager, prefix, 0, None, 2).unwrap();
    assert_eq!(
        row(&first, withheld).reason,
        "family_suppressed:missing_ipv6_next_hop"
    );

    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer: withheld,
        session_id: 0,
        family: (Afi::Ipv6, Safi::Unicast),
        add_path_send_limit: None,
    });
    assert_eq!(
        query(&mut manager, prefix, 0, resume_of(&first), 2),
        Err(RouteExportPageError::Invalidated)
    );
}

/// Register peer `10.0.0.<octet>`, negotiating Address-Prefix ORF for
/// IPv4 unicast when `orf`, which also keeps it out of update groups.
fn orf_peer_up(
    manager: &mut RibManager,
    octet: u8,
    sendable_families: Vec<(Afi, Safi)>,
    orf: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: PeerId::from_addr(v4(octet)),
        session_id: 0,
        peer_asn: 65_010,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families,
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: if orf { ipv4_sendable() } else { vec![] },
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

/// [`walk_started`] where peer 10.0.0.2 negotiated Address-Prefix ORF for
/// IPv4 unicast, so its export starts behind the RFC 5291 §6 gate.
fn orf_walk_started(
    setup: impl FnOnce(&mut RibManager),
) -> (
    RibManager,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    RouteExportPage,
) {
    let (mut manager, _tx) = manager();
    let receivers = [2, 3, 4]
        .into_iter()
        .map(|octet| orf_peer_up(&mut manager, octet, ipv4_sendable(), octet == 2))
        .collect();
    setup(&mut manager);
    inject(&mut manager, local_route(v4_prefix(), 0));
    let first = query(&mut manager, v4_prefix(), 0, None, 2).unwrap();
    assert_eq!(peers_of(&first), vec![v4(2), v4(3)]);
    (manager, receivers, first)
}

fn push_orf(manager: &mut RibManager, entries: Vec<AddressPrefixOrf>) {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::PeerOrfUpdate {
        peer: PeerId::from_addr(v4(2)),
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        when: WhenToRefresh::Defer,
        groups: vec![entries],
        reply,
    });
    rx.try_recv().unwrap().unwrap();
}

fn orf_entry(sequence: u32, match_: OrfMatch, prefix: Prefix) -> AddressPrefixOrf {
    AddressPrefixOrf {
        action: OrfAction::Add,
        match_,
        sequence,
        min_len: 32,
        max_len: 32,
        prefix: Some(prefix),
    }
}

/// REMOVE-ALL followed by the identical installed entry in one message
/// leaves the filter unchanged, so, like a plain resend, it must not
/// invalidate a paged walk.
#[test]
fn orf_remove_all_then_identical_readd_keeps_the_walk() {
    let permit = orf_entry(10, OrfMatch::Permit, v4_prefix());
    let (mut manager, _receivers, first) =
        orf_walk_started(move |manager| push_orf(manager, vec![permit]));
    let remove_all = AddressPrefixOrf {
        action: OrfAction::RemoveAll,
        match_: OrfMatch::Permit,
        sequence: 0,
        min_len: 0,
        max_len: 0,
        prefix: None,
    };
    push_orf(&mut manager, vec![remove_all, permit]);
    assert_walk_resumes(&mut manager, &first);
}

/// The peer's ROUTE-REFRESH lifting the initial ORF gate changes its row
/// from `orf_pending`, so it invalidates the walk. Red proof: not advancing
/// the export-settings generation in `lift_orf_gate` fails this test.
#[test]
fn orf_gate_lifted_mid_walk_invalidates_the_resumed_walk() {
    let (mut manager, _receivers, first) = orf_walk_started(|_| {});
    assert_eq!(row(&first, PeerId::from_addr(v4(2))).reason, "orf_pending");
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer: PeerId::from_addr(v4(2)),
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    assert_walk_invalidated(&mut manager, &first);
}

/// A change to the peer's installed ORF filter invalidates the walk, while
/// resending the installed entries does not. Red proof: not advancing the
/// export-settings generation when `handle_peer_orf_update` changes the
/// filter fails this test.
#[test]
fn orf_filter_changed_mid_walk_invalidates_the_resumed_walk() {
    let permit = orf_entry(10, OrfMatch::Permit, v4_prefix());
    let installed = permit;
    let (mut manager, _receivers, first) =
        orf_walk_started(move |manager| push_orf(manager, vec![installed]));
    push_orf(&mut manager, vec![permit]);
    assert_walk_resumes(&mut manager, &first);

    push_orf(
        &mut manager,
        vec![orf_entry(20, OrfMatch::Deny, other_prefix())],
    );
    assert_walk_invalidated(&mut manager, &first);
}

/// A session's exact export encoder can change profile without a reset,
/// for example when a reload changes `local_ipv6_nexthop`, and the RIB
/// hears of it only on the next probe; the walk reads the encoders'
/// generations directly. Red proof: leaving the encoder generations out of
/// the policy version fails this test.
#[test]
fn export_encoder_profile_changed_mid_walk_invalidates_the_resumed_walk() {
    use super::exportability::MockExactExportEncoder;

    let (mut manager, _tx) = manager();
    let encoders: Vec<_> = [2, 3, 4]
        .into_iter()
        .map(|octet| {
            let encoder = MockExactExportEncoder::accepting(1);
            manager.handle_update(RibUpdate::SetPeerExportEncoder {
                peer: PeerId::from_addr(v4(octet)),
                session_id: 0,
                encoder: Arc::clone(&encoder) as Arc<dyn crate::update::ExactExportEncoder>,
            });
            let rx = peer_up(
                &mut manager,
                PeerId::from_addr(v4(octet)),
                ipv4_sendable(),
                None,
                0,
                64,
            );
            (encoder, rx)
        })
        .collect();
    inject(&mut manager, local_route(v4_prefix(), 0));
    let first = query(&mut manager, v4_prefix(), 0, None, 2).unwrap();
    assert!(first.next.is_some());

    encoders[0].0.set_profile(2, []);
    assert_walk_invalidated(&mut manager, &first);
}

/// A reload that leaves every listed peer's export settings as they were
/// leaves the walk resumable: the same peer group and outbound prefix
/// limit, an identical conditional-advertisement install, and an
/// attachment for a peer with no session.
#[test]
fn unchanged_export_settings_leave_the_walk_resumable() {
    let listed = PeerId::from_addr(v4(2));
    let (mut manager, _receivers, first) = walk_started_with(0, |manager| {
        set_peer_group(manager, listed, "rs-clients");
        install_prefix_limits(manager, 1, listed, 10);
        install_conditional(manager, conditional_set(other_prefix(), None, &[listed]));
    });
    set_peer_group(&mut manager, listed, "rs-clients");
    install_prefix_limits(&mut manager, 2, listed, 10);
    install_conditional(
        &mut manager,
        conditional_set(other_prefix(), None, &[listed]),
    );
    let mut unrelated = conditional_set(other_prefix(), None, &[listed]);
    unrelated
        .attachments
        .insert(v4(9).into(), vec![Arc::from(CONDITIONAL)]);
    install_conditional(&mut manager, unrelated);
    assert_walk_resumes(&mut manager, &first);
}

/// [`walk_started`] where peer 10.0.0.2 has a conditional advertisement
/// attached whose condition is absent, so the gate suppresses whatever its
/// `advertise_policy` selects: the local route while the returned dataset,
/// which no export chain reads, lists it.
fn advertise_policy_dataset_walk_started() -> (
    RibManager,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    RouteExportPage,
    Arc<rustbgpd_policy::datasets::DatasetHandle>,
) {
    let (advertise_policy, handle) = allowed_dataset_chain(
        "policy p { term t { if route.prefix in allowed { accept } reject } }",
        true,
    );
    let mut set = conditional_set(other_prefix(), None, &[PeerId::from_addr(v4(2))]);
    set.definitions[0].advertise_policy = advertise_policy;
    let (manager, receivers, first) = walk_started_with(0, |manager| {
        install_conditional(manager, set);
    });
    assert_eq!(row(&first, PeerId::from_addr(v4(2))).reason, "export_rule");
    (manager, receivers, first, handle)
}

/// A suppressing gate evaluates its `advertise_policy` live, so refreshing a
/// dataset only that policy reads changes the attached peer's row with no
/// change to the definition, its applied state or any export chain; the
/// walk is invalidated. Red proof: leaving the attached `advertise_policy`
/// chains out of the policy version's dataset generations fails this test.
#[test]
fn advertise_policy_dataset_swapped_mid_walk_invalidates_the_resumed_walk() {
    let (mut manager, _receivers, first, handle) = advertise_policy_dataset_walk_started();
    handle.refresh(allowed_dataset(false));
    assert_walk_invalidated(&mut manager, &first);
}

/// The same refresh landing while a page's rows evaluate refuses that page.
/// Red proof as above.
#[test]
fn advertise_policy_dataset_swapped_while_a_page_evaluates_invalidates_the_page() {
    use crate::manager::queries::BEFORE_EXPORT_ROWS;

    let (mut manager, _receivers, first, handle) = advertise_policy_dataset_walk_started();
    BEFORE_EXPORT_ROWS.set(Some(Box::new(move || {
        handle.refresh(allowed_dataset(false));
    })));
    assert_walk_invalidated(&mut manager, &first);
    // Without a refresh in the window, a restarted walk is served.
    assert!(query(&mut manager, v4_prefix(), 0, None, 2).is_ok());
}

/// A frozen row the hold keeps although export would now change it:
/// `selection_deferred` is the one deciding stop and the last step, and no
/// denial detail is reported as the decision.
#[track_caller]
fn assert_deferred_explain(explanation: &crate::update::ExplainAdvertisedRoute, label: &str) {
    use crate::update::ExportGateVerdict::Stop;
    assert_eq!(
        (explanation.decision, explanation.already_advertised),
        (crate::update::ExplainDecision::NoBestRoute, false),
        "{label}: {explanation:?}"
    );
    let stops: Vec<_> = explanation
        .gates
        .iter()
        .filter(|step| step.verdict == Stop)
        .map(|step| step.code)
        .collect();
    assert_eq!(stops, ["selection_deferred"], "{label}: {explanation:?}");
    assert_eq!(
        explanation.gates.last().map(|step| step.code),
        Some("selection_deferred"),
        "{label}: nothing follows the deciding stop"
    );
    assert_eq!(
        explanation.reasons.first().map(|reason| reason.code),
        Some("selection_deferred"),
        "{label}: {explanation:?}"
    );
    assert!(explanation.deny_validation.is_empty(), "{label}");
    // A displaced stop is named only in the deciding stop's detail, never
    // as a current reason.
    let detail = &explanation.gates.last().expect("deciding stop").detail;
    assert!(
        explanation
            .reasons
            .iter()
            .skip(1)
            .all(|reason| !detail.contains(&format!("({}:", reason.code))),
        "{label}: {explanation:?}"
    );
}

fn source_less_explain(
    manager: &mut RibManager,
    peer: PeerId,
    prefix: Prefix,
) -> crate::update::ExplainAdvertisedRoute {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer,
        prefix,
        rd: None,
        labeled: false,
        source: None,
        reply,
    });
    response.try_recv().unwrap().unwrap()
}

fn connect_restart_waiter(manager: &mut RibManager) -> mpsc::Receiver<OutboundRouteUpdate> {
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: waiter,
        session_id: 77,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved(deferred_unicast_families()),
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (outbound_tx, waiter_rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(waiter, 77, outbound_tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = deferred_unicast_families();
    }
    manager.handle_update(up);
    waiter_rx
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one restart transcript checks frozen, late, new and replaced ordinary rows in every export mode"
)]
fn frozen_ordinary_injection_reads_back_committed_during_selection_deferral() {
    let prefixes = [
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
        Prefix::V6(Ipv6Prefix::new("2001:db8:10::".parse().unwrap(), 64)),
    ];
    for mode in DEFERRED_UNICAST_MODES {
        let add_path = matches!(mode, DeferredUnicastMode::AddPath);
        let outbound_path_id = u32::from(add_path);
        let mut manager = restart_unicast_manager(false);
        let observer = PeerId::from_addr(v4(4));
        let mut observer_rx = deferred_unicast_peer(&mut manager, observer, mode, false);
        let _ = deferred_unicast_drain(&mut observer_rx);
        for prefix in prefixes {
            inject(&mut manager, local_route(prefix, 23));
        }
        let advertised: BTreeSet<_> = deferred_unicast_drain(&mut observer_rx)
            .iter()
            .flat_map(|update| update.announce.iter())
            .map(|route| (route.prefix, route.path_id))
            .collect();
        assert_eq!(
            advertised,
            prefixes
                .iter()
                .map(|prefix| (*prefix, outbound_path_id))
                .collect(),
            "{mode:?}: advertised before the hold"
        );
        let _waiter_rx = connect_restart_waiter(&mut manager);
        assert!(
            deferred_unicast_drain(&mut observer_rx)
                .iter()
                .all(|update| update.unicast_withdrawals().next().is_none()),
            "{mode:?}: arming the hold keeps the admitted row"
        );
        let late = PeerId::from_addr(v4(5));
        let mut late_rx = deferred_unicast_peer(&mut manager, late, mode, false);
        assert!(
            deferred_unicast_drain(&mut late_rx)
                .iter()
                .all(|update| update.announce.is_empty()),
            "{mode:?}: a late session gets no ordinary row during the hold"
        );
        for prefix in prefixes {
            assert!(manager.selection_deferred(prefix_family(&prefix)));
            let page = query(&mut manager, prefix, 23, None, 10).unwrap();
            let frozen = row(&page, observer);
            assert_eq!(
                (frozen.disposition, frozen.advertised_path_id),
                (RouteExportDisposition::Committed, outbound_path_id),
                "{mode:?}: the frozen row is still in the Adj-RIB-Out: {frozen:?}"
            );
            let pending = row(&page, late);
            assert_eq!(
                (pending.disposition, pending.reason.as_str()),
                (RouteExportDisposition::Pending, "selection_deferred"),
                "{mode:?}: never admitted to the late session"
            );
            // Every mode explains the frozen row at its admitted path ID,
            // with and without a source (Add-Path takes one).
            let mut explanations = vec![source_less_explain(&mut manager, observer, prefix)];
            if add_path {
                let source_explain = deferred_unicast_explain(
                    &mut manager,
                    observer,
                    prefix,
                    mode,
                    (LOCAL_PEER, 23),
                );
                assert!(
                    source_explain
                        .gates
                        .iter()
                        .any(|step| step.code == "selection_deferred_frozen"),
                    "{mode:?}: frozen source explain names the frozen gate: {source_explain:?}"
                );
                explanations.push(source_explain);
            }
            for explanation in explanations {
                assert_eq!(
                    (
                        explanation.decision,
                        explanation.already_advertised,
                        explanation.route_peer,
                        explanation.route_path_id,
                        explanation.path_id,
                    ),
                    (
                        crate::update::ExplainDecision::Advertise,
                        true,
                        Some(LOCAL_PEER),
                        Some(23),
                        outbound_path_id,
                    ),
                    "{mode:?}: explain shows the frozen row: {explanation:?}"
                );
            }
        }

        // An ORF that denies the unchanged frozen row, installed during the
        // hold, cannot withdraw it before release either.
        let orf_family = (Afi::Ipv4, Safi::Unicast);
        manager
            .peer_orf_filters
            .entry(observer)
            .or_default()
            .entry(orf_family)
            .or_default()
            .apply(&[rustbgpd_wire::AddressPrefixOrf {
                action: rustbgpd_wire::OrfAction::Add,
                match_: rustbgpd_wire::OrfMatch::Deny,
                sequence: 10,
                min_len: 0,
                max_len: 0,
                prefix: Some(prefixes[0]),
            }])
            .unwrap();
        let explanation = source_less_explain(&mut manager, observer, prefixes[0]);
        assert_deferred_explain(&explanation, &format!("{mode:?} ORF"));
        let page = query(&mut manager, prefixes[0], 23, None, 10).unwrap();
        assert_eq!(
            (
                row(&page, observer).disposition,
                row(&page, observer).reason.as_str()
            ),
            (RouteExportDisposition::Pending, "selection_deferred"),
            "{mode:?}: an ORF change waits for release"
        );
        manager.peer_orf_filters.remove(&observer);

        // A new ordinary injection during the hold is not yet advertised.
        let held = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 101, 0), 24));
        inject(&mut manager, local_route(held, 23));
        let page = query(&mut manager, held, 23, None, 10).unwrap();
        assert_eq!(
            (
                row(&page, observer).disposition,
                row(&page, observer).reason.as_str()
            ),
            (RouteExportDisposition::Pending, "selection_deferred"),
            "{mode:?}"
        );

        // Replacing the frozen source changes what export would send, here
        // a new MED or a NO_ADVERTISE that makes it export-ineligible. Either
        // change waits for release while the peer keeps the admitted row.
        for (prefix, attribute) in [
            (prefixes[0], PathAttribute::Med(7)),
            (
                prefixes[1],
                PathAttribute::Communities(vec![rustbgpd_wire::COMMUNITY_NO_ADVERTISE]),
            ),
        ] {
            let mut replacement = local_route(prefix, 23);
            AttrSet::edit(&mut replacement.attributes, |attrs| attrs.push(attribute));
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::InjectRoute {
                route: replacement,
                reply,
            });
            assert_eq!(
                response.try_recv().unwrap().unwrap(),
                crate::update::InjectOutcome::Replaced
            );
            let page = query(&mut manager, prefix, 23, None, 10).unwrap();
            assert_eq!(
                (
                    row(&page, observer).disposition,
                    row(&page, observer).reason.as_str()
                ),
                (RouteExportDisposition::Pending, "selection_deferred"),
                "{mode:?} {prefix}: replaced attributes are not committed"
            );
            let explanation = source_less_explain(&mut manager, observer, prefix);
            assert_deferred_explain(&explanation, &format!("{mode:?} {prefix}"));
            assert!(
                explanation
                    .gates
                    .iter()
                    .all(|step| step.code != "staged_announce"),
                "{mode:?} {prefix}: {explanation:?}"
            );
        }
        assert!(
            deferred_unicast_drain(&mut observer_rx)
                .iter()
                .all(|update| update.announce.is_empty()
                    && update.unicast_withdrawals().next().is_none()),
            "{mode:?}: the hold keeps the wire unchanged"
        );
    }
}

/// Deferral eligibility is per injected path, not per prefix: an RTBH path
/// beside a frozen ordinary path on the same prefix must not carry the
/// ordinary path into a session that joins during the hold.
#[test]
fn late_session_gets_only_the_rtbh_path_beside_a_frozen_ordinary_path() {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    // Add-Path can send both paths. A grouped member whose policy denies
    // BLACKHOLE has the frozen ordinary row as its only candidate.
    for (mode, deny_local) in [
        (DeferredUnicastMode::AddPath, false),
        (DeferredUnicastMode::Single, true),
        (DeferredUnicastMode::GroupedPerClient, true),
        (DeferredUnicastMode::PrivatePerClient, true),
    ] {
        let mut manager = restart_unicast_manager(false);
        let observer = PeerId::from_addr(v4(4));
        let mut observer_rx = deferred_unicast_peer(&mut manager, observer, mode, deny_local);
        let _ = deferred_unicast_drain(&mut observer_rx);
        inject(&mut manager, local_route(prefix, 23));
        let advertised = deferred_unicast_drain(&mut observer_rx);
        assert_eq!(
            advertised
                .iter()
                .map(|update| update.announce.len())
                .sum::<usize>(),
            1,
            "{mode:?}: ordinary path advertised before the hold"
        );
        let _waiter_rx = connect_restart_waiter(&mut manager);
        inject(&mut manager, deferred_unicast_local(prefix, 71, 50));
        assert!(
            deferred_unicast_drain(&mut observer_rx)
                .iter()
                .all(|update| update.unicast_withdrawals().next().is_none()),
            "{mode:?}: the observer keeps its admitted row on the wire"
        );
        let late = PeerId::from_addr(v4(5));
        let mut late_rx = deferred_unicast_peer(&mut manager, late, mode, deny_local);
        let announced: Vec<_> = deferred_unicast_drain(&mut late_rx)
            .iter()
            .flat_map(|update| update.announce.iter().cloned())
            .collect();
        assert!(
            announced
                .iter()
                .all(|route| route.communities().contains(&DEFERRED_BLACKHOLE)),
            "{mode:?}: only the RTBH path may reach a late session: {announced:?}"
        );
        assert_eq!(
            announced.len(),
            usize::from(!deny_local),
            "{mode:?}: {announced:?}"
        );
        let page = query(&mut manager, prefix, 23, None, 10).unwrap();
        assert_eq!(
            (
                row(&page, late).disposition,
                row(&page, late).reason.as_str()
            ),
            (RouteExportDisposition::Pending, "selection_deferred"),
            "{mode:?}"
        );
        if !deny_local {
            continue;
        }
        // The RTBH sibling wins selection but this receiver's policy denies
        // it, so the ordinary row stays frozen on the observer's wire.
        let frozen = row(&page, observer);
        if let Some(group) = manager.grouped_member_of(observer) {
            assert_eq!(manager.grouped_member_of(late), Some(group));
            assert!(
                manager.group_ribs[&group].table.get(&prefix, 0).is_none(),
                "{mode:?}: the group has withdrawn its ordinary row"
            );
        }
        assert_eq!(
            frozen.disposition,
            RouteExportDisposition::Committed,
            "{mode:?}"
        );
        let explanation = source_less_explain(&mut manager, observer, prefix);
        assert_eq!(
            (
                explanation.decision,
                explanation.already_advertised,
                explanation.route_peer,
                explanation.route_path_id,
            ),
            (
                crate::update::ExplainDecision::Advertise,
                true,
                Some(LOCAL_PEER),
                Some(23)
            ),
            "{mode:?}: explain the frozen row, not the denied RTBH: {explanation:?}"
        );

        assert_changed_ordinary_path_across_release(&mut manager, mode, prefix, observer, late);
    }
}

fn assert_changed_ordinary_path_across_release(
    manager: &mut RibManager,
    mode: DeferredUnicastMode,
    prefix: Prefix,
    observer: PeerId,
    late: PeerId,
) {
    let mut replacement = local_route(prefix, 23);
    AttrSet::edit(&mut replacement.attributes, |attrs| {
        attrs.push(PathAttribute::Med(71));
    });
    inject(manager, replacement);
    let changed = query(manager, prefix, 23, None, 10).unwrap();
    assert_eq!(
        (
            row(&changed, observer).disposition,
            row(&changed, observer).reason.as_str()
        ),
        (RouteExportDisposition::Pending, "selection_deferred"),
        "{mode:?}"
    );
    assert_deferred_explain(
        &source_less_explain(manager, observer, prefix),
        &format!("{mode:?} MED"),
    );

    withdraw(manager, prefix, 71);
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    for (afi, safi) in deferred_unicast_families() {
        manager.handle_update(RibUpdate::EndOfRib {
            peer: waiter,
            session_id: 77,
            afi,
            safi,
        });
    }
    drain_unicast_release(manager);
    drain_resync_ticks(manager);
    assert!(!manager.selection_deferred(prefix_family(&prefix)));
    assert!(!manager.has_frozen_group_locals(observer));
    assert!(manager.deferred_selection_keys.is_cleared());
    let released = query(manager, prefix, 23, None, 10).unwrap();
    for peer in [observer, late] {
        assert_eq!(
            row(&released, peer).disposition,
            RouteExportDisposition::Committed,
            "{mode:?}: released peer {peer}"
        );
        let explanation = source_less_explain(manager, peer, prefix);
        assert_eq!(
            (
                explanation.decision,
                explanation.already_advertised,
                explanation.route_path_id
            ),
            (crate::update::ExplainDecision::Advertise, true, Some(23)),
            "{mode:?}: released peer {peer}"
        );
    }
}

#[test]
fn frozen_group_local_capture_shares_prefix_visits_across_members() {
    for k in [8_u8, 32] {
        let mut manager = restart_unicast_manager(false);
        let limit = 37;
        manager.set_frozen_local_visit_limit(limit);
        let peers: Vec<_> = (4..4 + k).map(|n| PeerId::from_addr(v4(n))).collect();
        let mut receivers: Vec<_> = peers
            .iter()
            .map(|&peer| {
                deferred_unicast_peer(&mut manager, peer, DeferredUnicastMode::Single, false)
            })
            .collect();
        for n in 0..k {
            let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, n), 32));
            let v6 = Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(n)),
                128,
            ));
            for prefix in [v4, v6] {
                inject(&mut manager, local_route(prefix, 23));
            }
            for rx in &mut receivers {
                let _ = deferred_unicast_drain(rx);
            }
        }
        for peer in &peers {
            assert!(manager.grouped_member_of(*peer).is_some());
            assert_eq!(
                manager.adj_ribs_out[peer].local_export_sources().len(),
                2 * usize::from(k)
            );
        }
        let _waiter = connect_restart_waiter(&mut manager);
        assert_eq!(
            manager.frozen_local_visits(),
            [limit; 2],
            "K={k}: all admitted host routes reject frozen capture"
        );
        assert!(
            peers
                .iter()
                .all(|peer| !manager.has_frozen_group_locals(*peer))
        );
    }
}

#[test]
fn frozen_group_local_budget_refusal_keeps_wire_and_recovery_proof() {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    let observer = PeerId::from_addr(v4(4));
    let mut manager = restart_unicast_manager(false);
    manager.set_frozen_local_byte_limit(1);
    let mut output =
        deferred_unicast_peer(&mut manager, observer, DeferredUnicastMode::Single, true);
    inject(&mut manager, local_route(prefix, 23));
    assert!(
        deferred_unicast_drain(&mut output)
            .iter()
            .any(|batch| !batch.announce.is_empty())
    );
    let _waiter = connect_restart_waiter(&mut manager);
    inject(&mut manager, deferred_unicast_local(prefix, 71, 50));
    let late = PeerId::from_addr(v4(5));
    let _late = deferred_unicast_peer(&mut manager, late, DeferredUnicastMode::Single, true);
    assert!(manager
        .pending_group_admitted
        .get(&observer)
        .is_some_and(|proof| proof.contains(&crate::update::ExactExportKey::Unicast(prefix, 0))));
    assert!(manager.frozen_group_local_row(observer, &prefix).is_none());
    assert!(
        deferred_unicast_drain(&mut output)
            .iter()
            .all(|batch| batch.unicast_withdrawals().next().is_none())
    );
    let page = query(&mut manager, prefix, 23, None, 10).unwrap();
    assert_eq!(
        (
            row(&page, observer).disposition,
            row(&page, observer).reason.as_str()
        ),
        (RouteExportDisposition::Pending, "selection_deferred")
    );
}

#[test]
fn frozen_group_local_desired_replacement_is_not_an_admitted_body() {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    let observer = PeerId::from_addr(v4(4));
    let sibling = PeerId::from_addr(v4(5));
    let mut manager = restart_unicast_manager(false);
    let mut output =
        deferred_unicast_peer(&mut manager, observer, DeferredUnicastMode::Single, false);
    let mut other =
        deferred_unicast_peer(&mut manager, sibling, DeferredUnicastMode::Single, false);
    inject(&mut manager, local_route(prefix, 23));
    let _ = deferred_unicast_drain(&mut output);
    let _ = deferred_unicast_drain(&mut other);
    let sender = &manager.outbound_peers[&observer];
    let permits: Vec<_> = (0..sender.capacity())
        .map(|_| sender.clone().try_reserve_owned().unwrap())
        .collect();
    let mut changed = local_route(prefix, 23);
    AttrSet::edit(&mut changed.attributes, |attrs| {
        attrs.push(PathAttribute::Med(71));
    });
    inject(&mut manager, changed);
    assert!(manager.dirty_peers.contains(&observer));
    assert!(
        deferred_unicast_drain(&mut other)
            .iter()
            .any(|packet| !packet.announce.is_empty())
    );
    let _waiter = connect_restart_waiter(&mut manager);
    drop(permits);
    manager.distribute_resync_request();
    assert!(manager.selection_partial_caught_up(observer));
    assert!(manager.frozen_group_local_row(observer, &prefix).is_none());
    assert!(
        deferred_unicast_drain(&mut output)
            .iter()
            .all(|packet| packet.announce.is_empty()
                && packet.unicast_withdrawals().next().is_none())
    );
    let group = &manager.group_ribs[&manager.grouped_member_of(observer).unwrap()];
    assert_eq!(
        group.table.local_export_source(&prefix, 0).unwrap().path_id,
        23
    );
    assert!(
        group
            .table
            .get(&prefix, 0)
            .unwrap()
            .attributes
            .iter()
            .any(|attr| matches!(attr, PathAttribute::Med(71)))
    );
    let page = query(&mut manager, prefix, 23, None, 10).unwrap();
    assert_eq!(
        (
            row(&page, observer).disposition,
            row(&page, observer).reason.as_str()
        ),
        (RouteExportDisposition::Pending, "selection_deferred")
    );
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer: observer,
        prefix,
        rd: None,
        labeled: false,
        source: None,
        reply,
    });
    assert!(matches!(
        response.try_recv().unwrap(),
        Err(crate::update::ExplainAdvertisedRouteError::FailedPrecondition(_))
    ));
}

#[test]
fn frozen_group_local_witness_ends_on_actual_replacement() {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    let observer = PeerId::from_addr(v4(4));
    let mut manager = restart_unicast_manager(false);
    let mut output =
        deferred_unicast_peer(&mut manager, observer, DeferredUnicastMode::Single, false);
    inject(&mut manager, local_route(prefix, 23));
    let _ = deferred_unicast_drain(&mut output);
    let _waiter = connect_restart_waiter(&mut manager);
    assert!(manager.frozen_group_local_row(observer, &prefix).is_some());
    inject(&mut manager, deferred_unicast_local(prefix, 71, 50));
    assert!(
        deferred_unicast_drain(&mut output)
            .iter()
            .flat_map(|batch| batch.announce.iter())
            .any(|route| route.communities().contains(&DEFERRED_BLACKHOLE))
    );
    assert!(!manager.has_frozen_group_locals(observer));
    withdraw(&mut manager, prefix, 71);
    let page = query(&mut manager, prefix, 23, None, 10).unwrap();
    assert_eq!(
        (
            row(&page, observer).disposition,
            row(&page, observer).reason.as_str()
        ),
        (RouteExportDisposition::Pending, "selection_deferred")
    );
}

/// A member regrouped during the hold has no captured row, and its new group
/// table never held the ordinary route. Its regroup baseline is the admitted
/// row, so readback and explain use it rather than the new group's view.
#[test]
fn regrouped_member_reads_back_its_baseline_row_during_the_hold() {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    let observer = PeerId::from_addr(v4(4));
    let mut manager = restart_unicast_manager(false);
    let mut output =
        deferred_unicast_peer(&mut manager, observer, DeferredUnicastMode::Single, false);
    inject(&mut manager, local_route(prefix, 23));
    assert!(
        deferred_unicast_drain(&mut output)
            .iter()
            .any(|batch| !batch.announce.is_empty())
    );
    let _waiter = connect_restart_waiter(&mut manager);
    let before = manager.grouped_member_of(observer).unwrap();
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: observer,
        export_policy: deferred_unicast_policy(false, true),
        reply,
    });
    response.try_recv().unwrap().unwrap();
    // The RTBH sibling wins selection; the destination policy denies it.
    inject(&mut manager, deferred_unicast_local(prefix, 71, 50));
    manager.distribute_resync_request();
    let after = manager.grouped_member_of(observer).unwrap();
    assert_ne!(after, before, "the member moved to another group");
    assert!(
        manager.group_ribs[&after].table.get(&prefix, 0).is_none(),
        "the destination group never held the ordinary row"
    );
    assert!(!manager.has_frozen_group_locals(observer));
    assert!(manager.dirty_peers.contains(&observer));
    assert!(manager.selection_partial_caught_up(observer));
    assert!(
        manager.pending_regroup_baseline[&observer]
            .unicast
            .contains_key(&(prefix, 0))
    );
    assert!(
        deferred_unicast_drain(&mut output)
            .iter()
            .all(|batch| batch.unicast_withdrawals().next().is_none()),
        "the member keeps its admitted row on the wire"
    );

    let page = query(&mut manager, prefix, 23, None, 10).unwrap();
    assert_eq!(
        row(&page, observer).disposition,
        RouteExportDisposition::Committed
    );
    let explanation = source_less_explain(&mut manager, observer, prefix);
    assert_eq!(
        (
            explanation.decision,
            explanation.already_advertised,
            explanation.route_peer,
            explanation.route_path_id,
        ),
        (
            crate::update::ExplainDecision::Advertise,
            true,
            Some(LOCAL_PEER),
            Some(23)
        ),
        "{explanation:?}"
    );

    let mut changed = local_route(prefix, 23);
    AttrSet::edit(&mut changed.attributes, |attrs| {
        attrs.push(PathAttribute::Med(71));
    });
    inject(&mut manager, changed);
    let page = query(&mut manager, prefix, 23, None, 10).unwrap();
    assert_eq!(
        (
            row(&page, observer).disposition,
            row(&page, observer).reason.as_str()
        ),
        (RouteExportDisposition::Pending, "selection_deferred")
    );
}

/// A route-server client's wire row is the selected row after its own
/// control-community scrub, so readback and explain compare in that form:
/// grouped single-best and per-client-best members, and a private
/// per-client-best peer.
#[test]
fn grouped_rs_client_reads_back_its_post_control_row() {
    const RS_AS: u32 = 65_000;
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    // RS:0:65099 suppresses only toward AS 65099; this member gets the
    // route with the control community scrubbed.
    let control = rustbgpd_wire::LargeCommunity {
        global_admin: RS_AS,
        local_data1: 0,
        local_data2: 65_099,
    };
    let tagged = |med: Option<u32>| {
        let mut route = local_route(prefix, 23);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::LargeCommunities(vec![control]));
            attrs.extend(med.map(PathAttribute::Med));
        });
        route
    };
    for mode in [
        DeferredUnicastMode::Single,
        DeferredUnicastMode::GroupedPerClient,
        DeferredUnicastMode::PrivatePerClient,
    ] {
        let mut manager = restart_unicast_manager(false);
        let observer = PeerId::from_addr(v4(4));
        manager.handle_update(RibUpdate::SetPeerRsControl {
            peer: observer,
            session_id: 0,
            rs_control_asn: Some(RS_AS),
        });
        let mut rx = deferred_unicast_peer(&mut manager, observer, mode, false);
        assert_eq!(
            manager.grouped_member_of(observer).is_some(),
            !matches!(mode, DeferredUnicastMode::PrivatePerClient),
            "{mode:?}"
        );
        let _ = deferred_unicast_drain(&mut rx);
        inject(&mut manager, tagged(None));
        let announced: Vec<_> = deferred_unicast_drain(&mut rx)
            .iter()
            .flat_map(|update| update.announce.iter().cloned())
            .collect();
        assert_eq!(announced.len(), 1);
        assert!(
            announced[0].large_communities().is_empty(),
            "the member's wire form is scrubbed"
        );
        let committed = |manager: &mut RibManager| {
            let page = query(manager, prefix, 23, None, 10).unwrap();
            let export = row(&page, observer);
            (export.disposition, export.reason.clone())
        };
        assert_eq!(
            committed(&mut manager),
            (RouteExportDisposition::Committed, String::new()),
            "{mode:?}: before the hold"
        );
        let explanation = source_less_explain(&mut manager, observer, prefix);
        assert_eq!(
            (explanation.decision, explanation.already_advertised),
            (crate::update::ExplainDecision::Advertise, true),
            "{mode:?}: before the hold: {explanation:?}"
        );

        let _waiter_rx = connect_restart_waiter(&mut manager);
        assert!(manager.selection_deferred(prefix_family(&prefix)));
        assert_eq!(
            committed(&mut manager),
            (RouteExportDisposition::Committed, String::new()),
            "{mode:?}: the unchanged frozen row during the hold"
        );
        let explanation = source_less_explain(&mut manager, observer, prefix);
        assert_eq!(
            (explanation.decision, explanation.already_advertised),
            (crate::update::ExplainDecision::Advertise, true),
            "{mode:?}: {explanation:?}"
        );

        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectRoute {
            route: tagged(Some(7)),
            reply,
        });
        response.try_recv().unwrap().unwrap();
        assert_eq!(
            committed(&mut manager),
            (
                RouteExportDisposition::Pending,
                "selection_deferred".to_string()
            ),
            "{mode:?}: a changed injection waits for release"
        );
        assert_deferred_explain(
            &source_less_explain(&mut manager, observer, prefix),
            &format!("{mode:?}: changed rs-control injection"),
        );
    }
}

/// An RTBH row admitted before the hold is not frozen: once its injection
/// turns ordinary, the hold lets its withdrawal go out. While that
/// withdrawal waits behind a full writer, explain must not claim the row
/// stays until release, even when an ORF would also deny it.
#[test]
fn exempt_admitted_row_awaiting_withdrawal_is_not_reported_frozen() {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    for mode in [
        DeferredUnicastMode::PrivatePerClient,
        DeferredUnicastMode::AddPath,
    ] {
        let mut manager = restart_unicast_manager(false);
        let observer = PeerId::from_addr(v4(4));
        let mut rx = deferred_unicast_peer(&mut manager, observer, mode, false);
        let _ = deferred_unicast_drain(&mut rx);
        inject(&mut manager, deferred_unicast_local(prefix, 71, 50));
        assert_eq!(
            deferred_unicast_drain(&mut rx)
                .iter()
                .map(|update| update.announce.len())
                .sum::<usize>(),
            1,
            "{mode:?}: the RTBH row is admitted before the hold"
        );
        let _waiter_rx = connect_restart_waiter(&mut manager);
        assert!(manager.selection_deferred(prefix_family(&prefix)));

        // Removing BLACKHOLE from the aggregate makes the injection
        // ordinary; its withdrawal waits behind a full writer.
        let writer = manager.outbound_peers[&observer].clone();
        let occupied: Vec<_> =
            std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
        inject(&mut manager, local_route(prefix, 71));
        manager
            .peer_orf_filters
            .entry(observer)
            .or_default()
            .entry((Afi::Ipv4, Safi::Unicast))
            .or_default()
            .apply(&[rustbgpd_wire::AddressPrefixOrf {
                action: rustbgpd_wire::OrfAction::Add,
                match_: rustbgpd_wire::OrfMatch::Deny,
                sequence: 10,
                min_len: 0,
                max_len: 0,
                prefix: Some(prefix),
            }])
            .unwrap();
        let held = manager.adj_ribs_out[&observer].local_export_source(
            &prefix,
            u32::from(matches!(mode, DeferredUnicastMode::AddPath)),
        );
        assert!(
            held.is_some_and(|source| source.deferral_exempt),
            "{mode:?}: the exempt admission still waits on the writer"
        );
        let explanation = source_less_explain(&mut manager, observer, prefix);
        assert!(
            explanation.gates.iter().all(|step| {
                step.code != "selection_deferred" && step.code != "selection_deferred_frozen"
            }),
            "{mode:?}: the withdrawal is not held: {explanation:?}"
        );
        assert!(!explanation.already_advertised, "{mode:?}");

        drop(occupied);
        manager.resync_dirty_peers_bounded();
        let withdrawn: Vec<_> = deferred_unicast_drain(&mut rx)
            .iter()
            .flat_map(|update| update.unicast_withdrawals().copied().collect::<Vec<_>>())
            .collect();
        assert!(manager.selection_deferred(prefix_family(&prefix)));
        assert_eq!(
            withdrawn.iter().filter(|key| key.0 == prefix).count(),
            1,
            "{mode:?}: the hold sends the withdrawal: {withdrawn:?}"
        );
    }
}

/// At hold start an Add-Path receiver already holds an ordinary path at
/// `#1` and an exempt RTBH path at `#2` on one prefix. The hold changes
/// neither: moving the RTBH path to `#1` would send its withdraw-phase
/// UPDATE first and leave the prefix unblackholed until the announce, and
/// the frozen ordinary row must stay as admitted until release.
#[test]
fn hold_start_keeps_add_path_keys_of_frozen_and_exempt_rows() {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let mut manager = restart_unicast_manager(false);
    let observer = PeerId::from_addr(v4(4));
    let mut rx = deferred_unicast_peer(&mut manager, observer, DeferredUnicastMode::AddPath, false);
    let _ = deferred_unicast_drain(&mut rx);
    let mut ordinary = local_route(prefix, 23);
    AttrSet::edit(&mut ordinary.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(300));
    });
    inject(&mut manager, ordinary);
    inject(&mut manager, deferred_unicast_local(prefix, 17, 50));
    let mut wire = BTreeMap::new();
    for update in deferred_unicast_drain(&mut rx) {
        for key in update.unicast_withdrawals() {
            wire.remove(key);
        }
        for route in update.announce.iter() {
            wire.insert((route.prefix, route.path_id), route.local_pref());
        }
    }
    assert_eq!(
        wire,
        BTreeMap::from([((prefix, 1), 300), ((prefix, 2), 50)]),
        "before the hold: ordinary at #1, RTBH at #2"
    );

    let _waiter_rx = connect_restart_waiter(&mut manager);
    assert!(manager.selection_deferred(prefix_family(&prefix)));
    for update in deferred_unicast_drain(&mut rx) {
        // The transport sends the withdraw phase before the announce phase.
        for key in update.unicast_withdrawals() {
            wire.remove(key);
        }
        assert!(
            wire.values().any(|&preference| preference == 50),
            "the RTBH path left the wire between UPDATEs: {wire:?}"
        );
        for route in update.announce.iter() {
            wire.insert((route.prefix, route.path_id), route.local_pref());
        }
    }
    assert_eq!(
        wire,
        BTreeMap::from([((prefix, 1), 300), ((prefix, 2), 50)]),
        "the hold keeps both admitted rows at their keys"
    );
    for (path_id, outbound) in [(23, 1), (17, 2)] {
        let page = query(&mut manager, prefix, path_id, None, 10).unwrap();
        let export = row(&page, observer);
        assert_eq!(
            (export.disposition, export.advertised_path_id),
            (RouteExportDisposition::Committed, outbound),
            "path {path_id}: {export:?}"
        );
    }
}

/// Peer-scoped `ExplainBestPath` during a hold reports the keys live staging
/// keeps: a frozen ordinary row at `#1` and RTBH rows at `#2` and `#3` stay
/// put, so the runner-up RTBH path is advertised at `#3`, not at rank 2.
#[test]
fn hold_explain_best_path_reports_kept_add_path_keys() {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let mut manager = restart_unicast_manager(false);
    let observer = PeerId::from_addr(v4(4));
    let mut rx = deferred_unicast_peer(&mut manager, observer, DeferredUnicastMode::AddPath, false);
    let _ = deferred_unicast_drain(&mut rx);
    let mut ordinary = local_route(prefix, 23);
    AttrSet::edit(&mut ordinary.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(300));
    });
    inject(&mut manager, ordinary);
    inject(&mut manager, deferred_unicast_local(prefix, 17, 50));
    inject(&mut manager, deferred_unicast_local(prefix, 19, 40));
    let mut wire = BTreeMap::new();
    for update in deferred_unicast_drain(&mut rx) {
        for key in update.unicast_withdrawals() {
            wire.remove(key);
        }
        for route in update.announce.iter() {
            wire.insert((route.prefix, route.path_id), route.local_pref());
        }
    }
    let before = BTreeMap::from([((prefix, 1), 300), ((prefix, 2), 50), ((prefix, 3), 40)]);
    assert_eq!(wire, before, "before the hold");

    let _waiter_rx = connect_restart_waiter(&mut manager);
    assert!(manager.selection_deferred(prefix_family(&prefix)));
    for update in deferred_unicast_drain(&mut rx) {
        for key in update.unicast_withdrawals() {
            wire.remove(key);
        }
        for route in update.announce.iter() {
            wire.insert((route.prefix, route.path_id), route.local_pref());
        }
    }
    assert_eq!(wire, before, "the hold keeps every admitted row at its key");

    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainBestPath {
        prefix,
        peer: Some(observer),
        reply,
    });
    let explanation = result.try_recv().unwrap().expect("known prefix");
    assert_eq!(explanation.best.as_ref().map(|best| best.path_id), Some(17));
    let advertised: BTreeMap<u32, u32> = explanation
        .candidates
        .iter()
        .map(|candidate| (candidate.route.path_id, candidate.advertised_path_id))
        .collect();
    assert_eq!(advertised, BTreeMap::from([(19, 3)]), "{explanation:?}");
}
