//! The read surface over retained pre-policy input.

use super::*;
use crate::session::pre_policy::{PrePolicyAction, PrePolicyGap, PrePolicyPage};

#[tokio::test]
async fn a_pre_policy_listing_marks_the_routes_of_an_ibgp_session() {
    let mut f = fixture_with(vrps(vec![]), import_chain(vec![]), |config| {
        config.retain_pre_policy = true;
    })
    .await;
    f.announce(VALID).await;
    let mut negotiated = (**f.session.negotiated.as_ref().unwrap()).clone();
    negotiated.peer_asn = f.session.config.peer.local_asn;
    f.session.negotiated = Some(Arc::new(negotiated));
    let page = page(&mut f, None, None, 10);
    assert_eq!(page.routes.len(), 1);
    assert_eq!(
        page.routes[0].route.origin_type,
        rustbgpd_rib::RouteOrigin::Ibgp
    );
}

/// A page carries the neighbor endpoint it was read at, so a later rebind
/// cannot relabel the routes a caller converts after the reply.
#[tokio::test]
async fn a_page_keeps_the_neighbor_endpoint_it_was_read_at() {
    let peer = rustbgpd_rib::PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(
        "10.0.0.2".parse().unwrap(),
        Some("eth0"),
        None,
    ));
    let mut f = retaining(|config| {
        config.rib_peer = crate::config::RibPeerSlot::assigned(peer);
        config.peer_interface = Some("eth0".to_string());
    })
    .await;
    negotiate(&mut f.session, true, false);
    f.announce(VALID).await;
    let page = page(&mut f, None, None, 10);
    assert_eq!(page.routes.len(), 1);
    assert_eq!(page.routes[0].route.peer, peer);
    assert!(peer.rebind(rustbgpd_rib::PeerEndpoint::new(
        "10.0.0.3".parse().unwrap(),
        Some("eth1"),
        None,
    )));
    assert_eq!(page.peer_scope.display(peer), "10.0.0.2");
    assert_eq!(
        page.peer_scope
            .endpoint(peer)
            .and_then(|endpoint| endpoint.interface)
            .as_deref(),
        Some("eth0")
    );
    assert_eq!(peer.to_string(), "10.0.0.3");
    assert!(peer.release());
}

fn page(f: &mut Fixture, afi: Option<Afi>, after: Option<Key>, size: usize) -> PrePolicyPage {
    let (reply, mut answer) = tokio::sync::oneshot::channel();
    f.session
        .answer_pre_policy_routes(afi, after.as_ref(), size, reply);
    answer.try_recv().unwrap()
}

fn keys(page: &PrePolicyPage) -> Vec<Key> {
    page.routes
        .iter()
        .map(|row| (row.route.prefix, row.route.path_id))
        .collect()
}

fn state(f: &mut Fixture, afi: Afi) -> Option<(PrePolicyGap, PrePolicyAction)> {
    let families = page(f, None, None, 1).families;
    families
        .iter()
        .find(|family| family.afi == afi)
        .expect("negotiated")
        .gap
}

/// An UPDATE with something for every normalization step.
fn rich(key: Key) -> UpdateMessage {
    let mut update = vec![
        PathAttribute::Origin(Origin::Egp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002, 65010])],
        }),
        PathAttribute::LocalPref(700),
        PathAttribute::Med(30),
        PathAttribute::Communities(vec![DENY]),
        PathAttribute::ExtendedCommunities(vec![
            rustbgpd_wire::ExtendedCommunity::ORIGIN_VALIDATION_INVALID,
            rustbgpd_wire::ExtendedCommunity::new(0x0002_FDE8_0000_0064),
        ]),
        PathAttribute::OriginatorId(Ipv4Addr::new(9, 9, 9, 9)),
    ];
    let mut body = Vec::new();
    match key.0 {
        Prefix::V4(prefix) => {
            update.push(PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)));
            body.push(Ipv4NlriEntry {
                path_id: key.1,
                prefix,
            });
        }
        Prefix::V6(_) => update.push(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            next_hop: "2001:db8::2".parse().unwrap(),
            link_local_next_hop: Some("fe80::2".parse().unwrap()),
            announced: vec![NlriEntry {
                path_id: key.1,
                prefix: key.0,
            }],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        }))),
    }
    UpdateMessage::build(&body, &[], &update, true, false, Ipv4UnicastMode::Body)
}

/// With a policy that changes nothing, a listed route is the Adj-RIB-In
/// route, field for field: what import policy is given has one definition.
#[tokio::test]
async fn a_listed_route_is_what_import_policy_is_given() {
    for discard in [vec![], vec![4]] {
        let mut f = fixture_with(model_vrps(), import_chain(vec![]), |config| {
            config.retain_pre_policy = true;
            config.peer.families = vec![V4, V6];
            config.discard_path_attributes = discard.clone().into();
        })
        .await;
        negotiate(&mut f.session, true, false);
        let mut expected = Vec::new();
        for family in 0..2 {
            for index in [RPKI_INVALID, 3] {
                f.session
                    .process_update(rich((model_prefix(family, index), 0)))
                    .await;
                while let Ok(update) = f.rib_rx.try_recv() {
                    if let RibUpdate::RoutesReceived { announced, .. } = update {
                        expected.extend(announced.iter().map(|route| format!("{route:?}")));
                    }
                }
            }
        }
        let page = page(&mut f, None, None, 10);
        let listed: Vec<_> = page
            .routes
            .iter()
            .map(|row| format!("{:?}", row.route))
            .collect();
        assert_eq!(listed.len(), 4);
        assert_eq!(listed, expected, "discard {discard:?}");
        assert!(page.routes.iter().all(|row| row.accepted));
        let invalid = |row: &crate::PrePolicyRoute| {
            row.route.validation_state == rustbgpd_wire::RpkiValidation::Invalid
        };
        assert_eq!(page.routes.iter().filter(|row| invalid(row)).count(), 2);
        let med = page.routes[0].route.med_attr();
        assert_eq!(med, discard.is_empty().then_some(30));
        assert_eq!(page.peer_asn, Some(65002));
        assert!(page.chain.is_some());
    }
}

/// `next-hop self` in a comparison is the address live import installs.
#[tokio::test]
async fn a_page_resolves_next_hop_self_as_live_import_does() {
    let local_v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    for local_ipv6_nexthop in [None, Some(local_v6)] {
        let mut to_self = deny_invalid_statement(true);
        to_self.action = PolicyAction::Permit;
        to_self.match_rpki_validation = None;
        to_self.modifications.set_next_hop = Some(rustbgpd_policy::NextHopAction::Self_);
        let mut f = fixture_with(model_vrps(), import_chain(vec![to_self]), |config| {
            config.retain_pre_policy = true;
            config.peer.families = vec![V4, V6];
            config.local_ipv6_nexthop = local_ipv6_nexthop;
        })
        .await;
        negotiate(&mut f.session, true, false);
        let mut installed = BTreeMap::new();
        for family in 0..2 {
            f.session
                .process_update(rich((model_prefix(family, 3), 0)))
                .await;
            while let Ok(update) = f.rib_rx.try_recv() {
                if let RibUpdate::RoutesReceived { announced, .. } = update {
                    installed.extend(announced.iter().map(|r| (r.prefix, r.next_hop)));
                }
            }
        }
        assert_eq!(installed.len(), 2);
        let page = page(&mut f, None, None, 10);
        for row in &page.routes {
            let (prefix, received) = (row.route.prefix, row.route.next_hop);
            assert_eq!(
                page.next_hop_self.resolve(prefix, received),
                installed[&prefix],
                "{prefix:?} {local_ipv6_nexthop:?}"
            );
        }
        assert_eq!(page.next_hop_self.ipv6, local_ipv6_nexthop.map(IpAddr::V6));

        // A dry run over installed routes reads it with the session's state.
        let (reply, mut answer) = tokio::sync::oneshot::channel();
        f.session.answer_state_query(reply);
        let negotiated = answer.try_recv().unwrap().negotiated_session.unwrap();
        assert_eq!(negotiated.import_next_hop_self, page.next_hop_self);
    }
}

/// The listing shows the received attributes, not what policy made of them,
/// and says which routes policy denied.
#[tokio::test]
async fn a_listed_route_shows_received_attributes_and_the_verdict() {
    let mut rewrite = deny_invalid_statement(true);
    rewrite.action = PolicyAction::Permit;
    rewrite.match_rpki_validation = None;
    rewrite.modifications.set_med = Some(999);
    let mut f = retaining(|_| {}).await;
    let tagged = PolicyStatement {
        prefix: Some(Prefix::V4(prefix(INVALID))),
        match_rpki_validation: None,
        ..deny_invalid_statement(true)
    };
    f.session
        .install_import_policy(Some(import_chain(vec![tagged, rewrite])));
    for addr in [VALID, INVALID] {
        f.session
            .process_update(rich((Prefix::V4(prefix(addr)), 0)))
            .await;
    }
    let page = page(&mut f, None, None, 10);
    let rows: BTreeMap<_, _> = page
        .routes
        .iter()
        .map(|row| (row.route.prefix, (row.accepted, row.route.med_attr())))
        .collect();
    assert_eq!(rows[&Prefix::V4(prefix(VALID))], (true, Some(30)));
    assert_eq!(rows[&Prefix::V4(prefix(INVALID))], (false, Some(30)));
}

#[tokio::test]
async fn pages_cover_each_family_once_and_resume_past_a_withdrawn_route() {
    let mut f = retaining(|_| {}).await;
    let all: Vec<Key> = (0..2)
        .flat_map(|family| (1..4).map(move |index| (model_prefix(family, index), 0)))
        .collect();
    for &key in all.iter().rev() {
        f.session
            .process_update(model_announce(key, Announcement::default(), false))
            .await;
    }
    for size in 1..=7 {
        let mut listed = Vec::new();
        loop {
            let next = page(&mut f, None, listed.last().copied(), size);
            assert!(next.routes.len() == size || !next.has_more);
            listed.extend(keys(&next));
            if !next.has_more {
                break;
            }
        }
        assert_eq!(listed, all, "page size {size}");
    }
    let v4 = page(&mut f, Some(Afi::Ipv4), None, 3);
    assert_eq!(keys(&v4), all[..3]);
    assert!(!v4.has_more, "the other family is not more of this one");
    assert_eq!(keys(&page(&mut f, Some(Afi::Ipv6), None, 9)), all[3..]);
    assert_eq!(page(&mut f, None, None, 0).routes.len(), 1);
    assert_eq!(page(&mut f, None, None, usize::MAX).routes.len(), 6);

    let cursor = all[1];
    f.session
        .process_update(model_withdraw(cursor, false))
        .await;
    assert_eq!(keys(&page(&mut f, None, Some(cursor), 9)), all[2..]);
}

/// A multi-page reader compares versions, so one must move with every change
/// it could see and must not move on a repeated announcement.
#[tokio::test]
async fn a_version_moves_exactly_with_the_input() {
    let mut f = retaining(|_| {}).await;
    let version = |f: &mut Fixture| page(f, None, None, 1).version;
    f.announce(VALID).await;
    let first = version(&mut f);
    f.announce(VALID).await;
    assert_eq!(version(&mut f), first, "announced again");
    f.refresh_v4(&[VALID]).await;
    assert_eq!(version(&mut f), first, "refreshed unchanged");

    f.announce(OTHER).await;
    let second = version(&mut f);
    assert_ne!(second, first, "announced");
    f.session
        .process_update(ipv4_withdraw(prefix(OTHER), 0, false))
        .await;
    let third = version(&mut f);
    assert_ne!(third, second, "withdrawn");
    f.session
        .process_update(announce_from(VALID, vec![65002, 65003]))
        .await;
    let fourth = version(&mut f);
    assert_ne!(fourth, third, "attributes replaced");
    f.validation.send_replace(vrps(vec![]));
    let fifth = version(&mut f);
    assert_ne!(fifth, fourth, "new validation data");

    f.session
        .drive_fsm(Event::ManualStop { reason: None })
        .await;
    negotiate(&mut f.session, true, false);
    enter_test_fsm_established(&mut f.session);
    let empty = version(&mut f);
    f.session.set_retain_pre_policy(false);
    f.session.set_retain_pre_policy(true);
    assert_ne!(version(&mut f), empty, "two empty stores");
}

/// A listing cannot go on across the setting, also when the RPKI rule kept
/// the store meanwhile.
#[tokio::test]
async fn the_setting_turned_off_and_on_is_another_store() {
    let mut f = retaining(|config| config.local_revalidation = true).await;
    f.announce(VALID).await;
    let before = f.session.validation_retention.as_ref().unwrap().version();
    f.session.set_retain_pre_policy(false);
    assert_eq!(f.retained(VALID), Some(true), "kept for RPKI");
    f.session.set_retain_pre_policy(true);
    let after = f.session.validation_retention.as_ref().unwrap().version();
    assert_ne!(after.0, before.0);
}

/// Every reason a family is incomplete, and the action that fixes it.
#[tokio::test]
async fn each_gap_names_its_action() {
    use PrePolicyAction::{RouteRefresh, SessionReset, Wait};
    for (enhanced, fix) in [(true, RouteRefresh), (false, SessionReset)] {
        let mut f = retaining(|config| {
            config.max_prefix_action = MaxPrefixAction::Warning;
            config.max_prefixes_received_ipv4 = Some(1);
        })
        .await;
        negotiate(&mut f.session, enhanced, false);
        f.announce(VALID).await;
        assert_eq!(state(&mut f, Afi::Ipv4), None);
        f.announce(OTHER).await;
        let gap = PrePolicyGap::CeilingExceeded;
        assert_eq!(state(&mut f, Afi::Ipv4), Some((gap, fix)));
        assert_eq!(state(&mut f, Afi::Ipv6), None);

        let mut f = retaining(|config| {
            config.max_prefix_action = MaxPrefixAction::Block;
            config.max_prefixes_received_ipv4 = Some(1);
        })
        .await;
        negotiate(&mut f.session, enhanced, false);
        f.announce(VALID).await;
        f.announce(OTHER).await;
        let gap = PrePolicyGap::LimitWithheld;
        assert_eq!(state(&mut f, Afi::Ipv4), Some((gap, fix)));

        f.session.begin_refresh_accounting(V4.0, V4.1);
        let gap = PrePolicyGap::Refreshing;
        assert_eq!(state(&mut f, Afi::Ipv4), Some((gap, Wait)));
        f.session.elapse_refresh_windows_for_test();
        f.session.expire_refresh_accounting_windows().unwrap();
        let gap = PrePolicyGap::RefreshTimedOut;
        assert_eq!(state(&mut f, Afi::Ipv4), Some((gap, fix)));

        f.session.set_retain_pre_policy(false);
        f.session.writer_priority_tx = None;
        f.session.set_retain_pre_policy(true);
        let gap = PrePolicyGap::StartedLate;
        assert_eq!(state(&mut f, Afi::Ipv4), Some((gap, fix)));
        assert_eq!(state(&mut f, Afi::Ipv6), Some((gap, fix)));
    }
}

/// A refresh in progress leaves a complete family holding routes the peer may
/// have stopped announcing, so nobody may read it as everything.
#[tokio::test]
async fn a_refresh_of_a_complete_family_is_a_gap_until_it_ends() {
    let mut f = retaining(|_| {}).await;
    f.announce(VALID).await;
    f.announce(OTHER).await;
    assert_eq!(state(&mut f, Afi::Ipv4), None);
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.announce(VALID).await;
    let waiting = |gap| Some((gap, PrePolicyAction::Wait));
    assert_eq!(state(&mut f, Afi::Ipv4), waiting(PrePolicyGap::Refreshing));
    assert_eq!(state(&mut f, Afi::Ipv6), None);
    f.session.end_refresh_accounting(V4.0, V4.1);
    assert_eq!(state(&mut f, Afi::Ipv4), waiting(PrePolicyGap::Sweeping));
    f.finish_sweep().await;
    assert_eq!(state(&mut f, Afi::Ipv4), None);
    assert_eq!(keys(&page(&mut f, None, None, 9)).len(), 1);
}

/// Until End-of-RIB, the RIB still holds routes of the connection before a
/// graceful restart that this session never received.
#[tokio::test]
async fn a_restarted_family_waits_for_end_of_rib() {
    let mut f = retaining(|config| config.peer.graceful_restart = true).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![V4, V6];
    negotiated.peer_restart_state = true;
    negotiated.peer_gr_families = vec![rustbgpd_wire::GracefulRestartFamily {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        forwarding_preserved: true,
    }];
    install_test_negotiated_session(&mut f.session, negotiated);
    f.announce(VALID).await;
    let gap = PrePolicyGap::GracefulRestart;
    let waiting = Some((gap, PrePolicyAction::Wait));
    assert_eq!(state(&mut f, Afi::Ipv4), waiting);
    assert_eq!(state(&mut f, Afi::Ipv6), None);
    assert!(!page(&mut f, None, None, 1).families[0].end_of_rib);
    let end_of_rib = UpdateMessage::build(&[], &[], &[], true, false, Ipv4UnicastMode::Body);
    f.session.process_update(end_of_rib).await;
    assert_eq!(state(&mut f, Afi::Ipv4), None);
    assert!(page(&mut f, None, None, 1).families[0].end_of_rib);
}

/// Input kept for the RPKI rule alone is never shown as pre-policy input.
#[tokio::test]
async fn nothing_is_listed_with_the_setting_off_or_the_session_down() {
    let mut f = retaining(|config| {
        config.retain_pre_policy = false;
        config.local_revalidation = true;
    })
    .await;
    f.announce(VALID).await;
    assert_eq!(f.retained(VALID), Some(true));
    let off = page(&mut f, None, None, 10);
    assert!(!off.enabled && off.established);
    assert!(off.routes.is_empty() && off.families.is_empty() && !off.has_more);

    let mut f = retaining(|_| {}).await;
    f.announce(VALID).await;
    f.session
        .drive_fsm(Event::ManualStop { reason: None })
        .await;
    let down = page(&mut f, None, None, 10);
    assert!(down.enabled && !down.established);
    assert!(down.routes.is_empty() && down.families.is_empty());
}

/// Under strict-peer next-hop ownership the retained input holds no
/// link-local companion, so a trial policy and a replay see the route that
/// was imported.
#[tokio::test]
async fn strict_peer_retains_the_route_without_its_link_local_companion() {
    let mut f = retaining(|config| config.next_hop_ownership_strict_peer = true).await;
    f.session.peer_ip = "2001:db8::2".parse().unwrap();
    let key = (
        Prefix::V6(Ipv6Prefix::new("2001:db8:5::".parse().unwrap(), 48)),
        0,
    );
    f.session.process_update(rich(key)).await;
    let page = page(&mut f, Some(Afi::Ipv6), None, 10);
    assert_eq!(keys(&page), [key]);
    let route = &page.routes[0].route;
    assert_eq!(route.next_hop, f.session.peer_ip);
    assert_eq!(route.link_local_next_hop, None);
}

/// Under `local_asn_mode = "prepend-both"`, `PrePolicyPage` carries the
/// session's inbound prepend ASN for `ComparePolicy` while keeping the listed
/// pre-policy route on its wire `AS_PATH`.
#[tokio::test]
async fn pre_policy_page_exposes_prepend_both_local_asn_without_mutating_listed_path() {
    let mut stmt = deny_invalid_statement(false);
    stmt.action = PolicyAction::Permit;
    stmt.match_aspa_validation = None;
    stmt.match_as_path = Some(rustbgpd_policy::AsPathRegex::new("^65100 ").unwrap());
    let permit_prepended = PolicyChain::new(vec![Policy {
        entries: vec![stmt],
        default_action: PolicyAction::Deny,
    }]);
    let mut f = fixture_with(vrps(vec![]), permit_prepended, |config| {
        config.retain_pre_policy = true;
        config.peer.global_asn = 65_001;
        config.peer.local_asn = 65_100;
        config.peer.local_asn_mode = rustbgpd_fsm::LocalAsnMode::PrependBoth;
    })
    .await;
    f.announce(VALID).await;
    let p = page(&mut f, None, None, 10);
    assert_eq!(p.import_local_asn_prepend, Some(65_100));
    assert_eq!(p.routes.len(), 1);
    assert!(
        p.routes[0].accepted,
        "live import policy sees [65100, ...] and permits the route"
    );
    let listed_asns: Vec<u32> = p.routes[0].route.as_path().unwrap().asns().collect();
    assert!(
        !listed_asns.starts_with(&[65_100]),
        "ListPrePolicyRoutes must stay on the wire path without prepended local_asn: {listed_asns:?}"
    );

    // Other modes and iBGP do not carry an inbound local_asn prepend.
    f.session.config.peer.local_asn_mode = rustbgpd_fsm::LocalAsnMode::KeepGlobal;
    assert_eq!(page(&mut f, None, None, 10).import_local_asn_prepend, None);
    f.session.config.peer.local_asn_mode = rustbgpd_fsm::LocalAsnMode::Replace;
    assert_eq!(page(&mut f, None, None, 10).import_local_asn_prepend, None);
    f.session.config.peer.local_asn_mode = rustbgpd_fsm::LocalAsnMode::PrependBoth;
    let mut negotiated = (**f.session.negotiated.as_ref().unwrap()).clone();
    negotiated.peer_asn = f.session.config.peer.local_asn;
    f.session.negotiated = Some(Arc::new(negotiated));
    assert_eq!(page(&mut f, None, None, 10).import_local_asn_prepend, None);
}

// --- BMP pre-policy table pages -------------------------------------------

use crate::session::bmp_pre::BMP_PRE_POLICY_PAGE_SIZE;
use rustbgpd_bmp::{BmpPostDumpChunk, BmpPostDumpCursor, BmpPostDumpMessage, BmpPostDumpRequest};

fn bmp_page(
    f: &mut Fixture,
    connection: u64,
    cursor: Option<BmpPostDumpCursor>,
) -> BmpPostDumpChunk {
    let (reply, mut answer) = tokio::sync::oneshot::channel();
    f.session.answer_bmp_pre_policy_page(BmpPostDumpRequest {
        neighbors: Arc::from([17]),
        connections: Arc::from([connection]),
        cursor,
        reply,
    });
    answer.try_recv().unwrap()
}

fn bmp_table(f: &mut Fixture, connection: u64) -> Vec<BmpPostDumpMessage> {
    let mut cursor = None;
    let mut messages = Vec::new();
    for _ in 0..1000 {
        let chunk = bmp_page(f, connection, cursor);
        assert!(!chunk.retry);
        assert!(chunk.messages.len() <= BMP_PRE_POLICY_PAGE_SIZE);
        messages.extend(chunk.messages);
        match chunk.next {
            Some(next) => cursor = Some(next),
            None => return messages,
        }
    }
    panic!("BMP pre-policy table did not finish");
}

fn decode_bmp_update(
    message: &BmpPostDumpMessage,
    four_octet_as: bool,
    add_path_ipv4: bool,
    add_path_families: &[(Afi, Safi)],
) -> rustbgpd_wire::RevisedParsedUpdate {
    let message = rustbgpd_wire::decode_message(
        &mut message.update_pdu.clone(),
        rustbgpd_wire::MAX_MESSAGE_LEN,
    )
    .unwrap();
    let Message::Update(update) = message else {
        panic!("BMP table row is not an UPDATE");
    };
    update
        .parse_revised(four_octet_as, false, add_path_ipv4, add_path_families)
        .unwrap()
}

#[tokio::test]
async fn bmp_pre_table_lists_denied_routes_and_ends_complete_families() {
    let mut f = retaining(|_| {}).await;
    f.announce(VALID).await;
    f.announce(INVALID).await;
    f.session.bmp_connection = 23;
    let messages = bmp_table(&mut f, 23);
    assert_eq!(messages.len(), 4, "two routes and one EOR per family");
    let rows: Vec<_> = messages.iter().filter(|m| !m.end_of_rib).collect();
    let ends: Vec<_> = messages.iter().filter(|m| m.end_of_rib).collect();
    assert_eq!(rows.len(), 2, "denied routes stay in the pre-policy table");
    assert_eq!(ends.len(), 2);
    let announced: Vec<_> = rows
        .iter()
        .map(|row| {
            let parsed = decode_bmp_update(row, true, false, &[]);
            let prefix = Prefix::V4(parsed.update.announced[0].prefix);
            (prefix, parsed.malformed.len())
        })
        .collect();
    assert_eq!(announced.len(), 2);
    assert!(announced.iter().all(|(_, malformed)| *malformed == 0));
    assert!(
        announced
            .iter()
            .any(|(p, _)| *p == Prefix::V4(prefix(VALID)))
    );
    assert!(
        announced
            .iter()
            .any(|(p, _)| *p == Prefix::V4(prefix(INVALID)))
    );
    let v4_eor = decode_bmp_update(ends[0], true, false, &[]);
    assert_eq!(v4_eor.update.end_of_rib_family(), Some(V4));
    let v6_eor = decode_bmp_update(ends[1], true, false, &[]);
    assert_eq!(v6_eor.update.end_of_rib_family(), Some(V6));
}

#[tokio::test]
async fn bmp_pre_table_uses_the_negotiated_as2_and_add_path_framing() {
    let mut f = retaining(|_| {}).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![V4, V6];
    negotiated.four_octet_as = false;
    negotiated
        .add_path_families
        .insert(V4, AddPathMode::Receive);
    negotiated
        .add_path_families
        .insert(V6, AddPathMode::Receive);
    install_test_negotiated_session(&mut f.session, negotiated);

    let attrs = || {
        vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
        ]
    };
    let v4 = UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 7,
            prefix: v4_prefix(1),
        }],
        &[],
        &{
            let mut attrs = attrs();
            attrs.push(PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)));
            attrs
        },
        false,
        true,
        Ipv4UnicastMode::Body,
    );
    let v6 = UpdateMessage::build(
        &[],
        &[],
        &{
            let mut attrs = attrs();
            attrs.push(v6_reach(vec![NlriEntry {
                path_id: 9,
                prefix: model_prefix(1, 1),
            }]));
            attrs
        },
        false,
        true,
        Ipv4UnicastMode::Body,
    );
    f.session.process_update(v4).await;
    f.session.process_update(v6).await;
    f.session.bmp_connection = 31;
    let messages = bmp_table(&mut f, 31);
    let rows: Vec<_> = messages.iter().filter(|m| !m.end_of_rib).collect();
    assert_eq!(rows.len(), 2);
    let add_path = [V4, V6];
    let mut saw_v4 = false;
    let mut saw_v6 = false;
    for row in rows {
        let parsed = decode_bmp_update(row, false, true, &add_path);
        assert_eq!(parsed.malformed, []);
        assert!(parsed.update.attributes.iter().any(|attr| matches!(
            attr, PathAttribute::AsPath(path) if path.segments == [AsPathSegment::AsSequence(vec![65002])]
        )));
        if let Some(entry) = parsed.update.announced.first() {
            assert_eq!((entry.prefix, entry.path_id), (v4_prefix(1), 7));
            saw_v4 = true;
        }
        if let Some(mp) = parsed.update.attributes.iter().find_map(|attr| match attr {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        }) {
            assert_eq!(mp.announced.len(), 1);
            assert_eq!(
                (mp.announced[0].prefix, mp.announced[0].path_id),
                (model_prefix(1, 1), 9)
            );
            saw_v6 = true;
        }
    }
    assert!(saw_v4 && saw_v6, "both families framed with Add-Path");
}

#[tokio::test]
async fn bmp_pre_table_is_paged_bounded_and_does_not_build_policy_routes() {
    let mut f = retaining(|_| {}).await;
    super::sweep::fill(&mut f.session, Afi::Ipv4, 0..300);
    f.session.bmp_connection = 41;
    crate::session::inbound::reset_route_attr_bundle_constructions();
    let first = bmp_page(&mut f, 41, None);
    assert_eq!(first.messages.len(), BMP_PRE_POLICY_PAGE_SIZE);
    assert!(first.messages.iter().all(|m| !m.end_of_rib));
    assert!(first.next.is_some());
    let mut cursor = first.next;
    let mut messages = first.messages;
    while let Some(next) = cursor {
        let page = bmp_page(&mut f, 41, Some(next));
        messages.extend(page.messages);
        cursor = page.next;
    }
    assert_eq!(
        crate::session::inbound::route_attr_bundle_constructions(),
        0,
        "table rows come from retained input, not the policy route builder"
    );
    let rows = messages.iter().filter(|m| !m.end_of_rib).count();
    assert_eq!(rows, 300);
    let ends = messages.iter().filter(|m| m.end_of_rib).count();
    assert_eq!(ends, 2, "one EOR per complete unicast family");
}

#[tokio::test]
async fn bmp_pre_table_marks_incomplete_families_without_end_of_rib() {
    let mut f = retaining(|_| {}).await;
    f.announce(VALID).await;
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.session.bmp_connection = 43;
    let messages = bmp_table(&mut f, 43);
    assert_eq!(messages.len(), 2);
    let row = decode_bmp_update(&messages[0], true, false, &[]);
    assert_eq!(row.update.announced[0].prefix, prefix(VALID));
    let marker = decode_bmp_update(&messages[1], true, false, &[]);
    assert_eq!(
        marker.update.end_of_rib_family(),
        Some(V6),
        "only the complete family ends"
    );
}

/// A neighbor without four-octet AS numbers sends `AS4_PATH` for the last AS
/// only. The rebuilt one has the whole path and is then too long by one byte.
/// The route is left out, not withdrawn, and its family does not end, also when
/// the rest of the table is in later pages.
#[tokio::test]
async fn bmp_pre_table_with_a_route_too_long_to_rebuild_has_no_end_of_rib() {
    let mut f = retaining(|_| {}).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![V4, V6];
    negotiated.four_octet_as = false;
    install_test_negotiated_session(&mut f.session, negotiated);
    let mut attributes = vec![0x40, 1, 1, 0]; // ORIGIN
    attributes.extend([0x40, 2, 6, 2, 2]); // AS_PATH 65002 AS_TRANS
    attributes.extend([65002_u16, 23456].map(u16::to_be_bytes).concat());
    attributes.extend([0x40, 3, 4, 10, 0, 0, 2]); // NEXT_HOP
    let communities: Vec<u8> = (0..16_368_u32).flat_map(u32::to_be_bytes).collect();
    attributes.extend([0xD0, 8]);
    attributes.extend(u16::try_from(communities.len()).unwrap().to_be_bytes());
    attributes.extend(communities);
    attributes.extend([0xC0, 17, 6, 2, 1]); // AS4_PATH 4200000001
    attributes.extend(4_200_000_001_u32.to_be_bytes());
    let long = UpdateMessage {
        withdrawn_routes: Bytes::new(),
        path_attributes: attributes.into(),
        nlri: Bytes::from_static(&[24, 10, 1, 0]),
    };
    assert_eq!(long.encoded_len(), 65_532, "the neighbor may send this");
    f.session.process_update(long).await;
    super::sweep::fill(&mut f.session, Afi::Ipv4, 0..3);
    assert_eq!(
        super::sweep::store(&f).rows(Some(Afi::Ipv4), None).count(),
        4
    );

    f.session.bmp_connection = 47;
    for page_size in [1, BMP_PRE_POLICY_PAGE_SIZE] {
        crate::session::bmp_pre::TEST_PAGE_SIZE.set(page_size);
        let messages = bmp_table(&mut f, 47);
        let (ends, rows): (Vec<_>, Vec<_>) = messages.iter().partition(|m| m.end_of_rib);
        assert_eq!(rows.len(), 3);
        for row in rows {
            let update = decode_bmp_update(row, false, false, &[]).update;
            assert_eq!((update.announced.len(), update.withdrawn.len()), (1, 0));
        }
        let ends: Vec<_> = ends
            .iter()
            .map(|end| {
                decode_bmp_update(end, false, false, &[])
                    .update
                    .end_of_rib_family()
            })
            .collect();
        assert_eq!(ends, [Some(V6)], "only the family with every route ends");
    }
    let dropped: Vec<_> = counter_samples(&f.session.metrics, "bmp_source_drops_total")
        .into_iter()
        .filter(|(labels, _)| labels["reason"] == "encode_error")
        .map(|(_, count)| count)
        .collect();
    assert_eq!(dropped, [2.0], "one for each table");
}

#[tokio::test]
async fn bmp_pre_table_stops_for_another_connection_and_without_retention() {
    let mut f = retaining(|_| {}).await;
    super::sweep::fill(&mut f.session, Afi::Ipv4, 0..300);
    f.session.bmp_connection = 53;
    let cursor = bmp_page(&mut f, 53, None).next;
    assert!(cursor.is_some());
    let other = bmp_page(&mut f, 54, cursor.clone());
    assert!(other.messages.is_empty() && other.next.is_none());
    f.session.set_retain_pre_policy(false);
    let off = bmp_page(&mut f, 53, cursor.clone());
    assert!(off.messages.is_empty() && off.next.is_none());
    // Turned on again, the store is empty until the neighbor has sent its
    // routes again, so IPv4 must not end.
    f.session.set_retain_pre_policy(true);
    let on = bmp_page(&mut f, 53, cursor);
    assert!(on.messages.is_empty() && on.next.is_none());
}

/// The rows a refresh left behind are not in the table, so the family is
/// complete before they are removed.
#[tokio::test]
async fn bmp_pre_table_ends_a_family_while_a_finished_refresh_is_swept() {
    let mut f = retaining(|_| {}).await;
    f.announce(VALID).await;
    f.announce(INVALID).await;
    f.session.begin_refresh_accounting(V4.0, V4.1);
    f.announce(VALID).await;
    f.session.end_refresh_accounting(V4.0, V4.1);
    assert!(f.session.retention_sweeping());
    f.session.bmp_connection = 61;
    let messages = bmp_table(&mut f, 61);
    let ends = messages.iter().filter(|m| m.end_of_rib).count();
    assert_eq!((messages.len(), ends), (3, 2), "one route and both markers");
    let row = decode_bmp_update(&messages[0], true, false, &[]);
    assert_eq!(row.update.announced[0].prefix, prefix(VALID));
}

/// Another Peer Down and Peer Up would empty every view that a connected
/// collector has of the neighbor.
#[tokio::test]
async fn a_retention_change_leaves_connected_collectors_alone() {
    let mut f = retaining(|_| {}).await;
    let (events, mut sent) = mpsc::channel(8);
    f.session.bmp_tx = Some(events);
    f.session.start_bmp_stream();
    assert!(matches!(
        sent.try_recv(),
        Ok(rustbgpd_bmp::BmpEvent::PeerUp { .. })
    ));
    for retain in [false, true] {
        f.session.set_retain_pre_policy(retain);
        assert!(sent.try_recv().is_err(), "retention {retain}");
    }
}
