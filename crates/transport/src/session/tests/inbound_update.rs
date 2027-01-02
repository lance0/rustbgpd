use super::*;
use crate::session::inbound::is_origin_validation_state;
use rustbgpd_wire::ExtendedCommunity;

fn wire_history_actor() -> (
    mpsc::Sender<RibUpdate>,
    mpsc::Sender<RibUpdate>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(4);
    let (query_tx, query_rx) = mpsc::channel(4);
    let (notices, _notice_rx) = mpsc::unbounded_channel();
    let mut manager = rustbgpd_rib::RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
    manager
        .install_dampening_history_for_test(
            rustbgpd_rib::dampening::DampeningParameters::new(900, 750, 6000, 3600).unwrap(),
            rustbgpd_rib::dampening::DampeningHistoryLimits {
                owners: 2,
                sources: 2,
                history_keys: 4,
                source_history_keys: 4,
            },
            notices,
        )
        .unwrap();
    (tx, query_tx, tokio::spawn(manager.run()))
}

async fn publish_wire_history_owner(
    tx: &mpsc::Sender<RibUpdate>,
    owner: Arc<rustbgpd_rib::dampening::DampeningOwner>,
) {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::PublishDampeningOwners {
        publication: 1,
        owners: vec![owner],
        reply,
    })
    .await
    .unwrap();
    response.await.unwrap().unwrap();
}

#[tokio::test]
async fn tentative_update_acceptance_is_not_upgraded_by_delayed_processing() {
    use rustbgpd_rib::dampening::{DampeningAdmission, DampeningOwner};

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let owner = Arc::new(DampeningOwner::new(std::num::NonZeroU64::new(1).unwrap()));
    session.config.dampening_admission = Some(DampeningAdmission::new(Arc::clone(&owner)));
    let (history_tx, _query_tx, history_task) = wire_history_actor();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);

    // Acceptance captures the tentative authority even if processing does not
    // get polled until after the real RIB actor acknowledges publication.
    let accepted = session.process_update(ipv4_announce(prefix, 0, false));
    assert!(!owner.records_wire_history());
    publish_wire_history_owner(&history_tx, Arc::clone(&owner)).await;
    assert!(owner.records_wire_history());
    accepted.await;
    assert!(matches!(
        rib_rx.recv().await.unwrap(),
        RibUpdate::RoutesReceived { announced, .. } if announced.len() == 1
    ));

    session
        .process_update(ipv4_withdraw(prefix, 0, false))
        .await;
    let RibUpdate::WireRoutesReceived(batch) = rib_rx.recv().await.unwrap() else {
        panic!("a fresh UPDATE must capture the now-committed history consumer")
    };
    assert_eq!(batch.original_unicast_withdrawals, 1);
    assert_eq!(batch.withdrawn, vec![(Prefix::V4(prefix), 0)]);
    history_task.abort();
    assert!(history_task.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn same_owner_tentative_role_input_stays_ineligible_after_publication() {
    use rustbgpd_rib::dampening::{DampeningAdmission, DampeningOwner};

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let owner = Arc::new(DampeningOwner::new(std::num::NonZeroU64::new(1).unwrap()));
    let original = DampeningAdmission::new(Arc::clone(&owner));
    let candidate = original.tentative_publication();
    session.config.dampening_admission = Some(candidate.clone());
    let (history_tx, _query_tx, history_task) = wire_history_actor();
    publish_wire_history_owner(&history_tx, Arc::clone(&owner)).await;
    assert!(original.is_published());
    assert!(owner.records_wire_history());
    assert!(!candidate.is_published());
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);

    // The owner is already committed, but this replacement session belongs to
    // the pending role change. Publication before first poll cannot upgrade it.
    let accepted = session.process_update(ipv4_announce(prefix, 0, false));
    candidate.acknowledge_publication();
    accepted.await;
    assert!(matches!(
        rib_rx.recv().await.unwrap(),
        RibUpdate::RoutesReceived { announced, .. } if announced.len() == 1
    ));
    session
        .process_update(ipv4_withdraw(prefix, 0, false))
        .await;
    assert!(matches!(
        rib_rx.recv().await.unwrap(),
        RibUpdate::WireRoutesReceived(_)
    ));

    // A rejected replacement is never authorized, even while its owner and
    // another session under that owner remain committed.
    let rejected = original.tentative_publication();
    session.config.dampening_admission = Some(rejected.clone());
    session
        .process_update(ipv4_announce(prefix, 0, false))
        .await;
    assert!(matches!(
        rib_rx.recv().await.unwrap(),
        RibUpdate::RoutesReceived { .. }
    ));
    assert!(!rejected.is_published());
    history_task.abort();
    assert!(history_task.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn wire_history_counts_explicit_withdrawals_before_synthetic_withdrawals() {
    use rustbgpd_rib::dampening::{DampeningAdmission, DampeningOwner};

    for malformed in [true, false] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
        let owner = Arc::new(DampeningOwner::new(std::num::NonZeroU64::new(1).unwrap()));
        session.config.dampening_admission = Some(DampeningAdmission::new(Arc::clone(&owner)));
        let (history_tx, _query_tx, history_task) = wire_history_actor();
        publish_wire_history_owner(&history_tx, owner).await;
        let explicit = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        let synthetic = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
        for prefix in [explicit, synthetic] {
            session
                .process_update(ipv4_announce(prefix, 0, false))
                .await;
            assert!(matches!(
                rib_rx.recv().await.unwrap(),
                RibUpdate::WireRoutesReceived(_)
            ));
        }

        let mut attrs = rfc7606_attr_bytes(&[]);
        if malformed {
            attrs[3] = 3; // Invalid ORIGIN value: RFC 7606 treat-as-withdraw.
        } else {
            session.install_import_policy(Some(PolicyChain::new(vec![Policy {
                entries: vec![],
                default_action: PolicyAction::Deny,
            }])));
        }
        let mut update = rfc7606_update(attrs, &[synthetic]);
        let mut withdrawals = Vec::new();
        // The overlapping withdrawal does not make a denied or malformed
        // replacement an explicit withdrawal for wire history.
        rustbgpd_wire::nlri::encode_nlri(&[synthetic, explicit], &mut withdrawals);
        update.withdrawn_routes = Bytes::from(withdrawals);
        session.process_update(update).await;
        let RibUpdate::WireRoutesReceived(batch) = rib_rx.recv().await.unwrap() else {
            panic!("expected original-wire classification before synthetic withdrawal")
        };
        assert!(batch.announced.is_empty());
        assert_eq!(batch.original_unicast_withdrawals, 1);
        assert_eq!(
            batch.withdrawn,
            vec![(Prefix::V4(explicit), 0), (Prefix::V4(synthetic), 0)]
        );
        history_task.abort();
        assert!(history_task.await.unwrap_err().is_cancelled());
    }
}

/// RFC 4760 §4 / RFC 8950 §4: Extended Next Hop governs only the next-hop
/// encoding, never whether IPv4 unicast may use the MP attributes. A route
/// announced in the classic body and withdrawn by an IPv4 `MP_UNREACH_NLRI`
/// must be withdrawn whether or not Extended Next Hop was negotiated.
#[tokio::test]
async fn ipv4_mp_unreach_withdraws_body_route_with_or_without_extended_nexthop() {
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    for extended_nexthop in [false, true] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        install_test_negotiated_session(&mut session, negotiated_session(65002, extended_nexthop));
        rfc7606_drain(&mut rib_rx);

        session
            .process_update(rfc7606_update(rfc7606_attr_bytes(&[]), &[prefix]))
            .await;
        let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("ENH={extended_nexthop}: expected the body announcement");
        };
        assert_eq!(announced.len(), 1, "ENH={extended_nexthop}");
        assert_eq!(session.known_prefix_count(), 1, "ENH={extended_nexthop}");

        // MP_UNREACH_NLRI: AFI 1, SAFI 1, withdrawn 203.0.113.0/24.
        session
            .process_update(UpdateMessage {
                withdrawn_routes: Bytes::new(),
                path_attributes: Bytes::from_static(&[0x80, 15, 7, 0, 1, 1, 24, 203, 0, 113]),
                nlri: Bytes::new(),
            })
            .await;
        let RibUpdate::RoutesReceived {
            announced,
            withdrawn,
            ..
        } = rib_rx.try_recv().unwrap()
        else {
            panic!("ENH={extended_nexthop}: IPv4 MP_UNREACH must reach the RIB");
        };
        assert!(announced.is_empty(), "ENH={extended_nexthop}");
        assert_eq!(
            withdrawn,
            vec![(Prefix::V4(prefix), 0)],
            "ENH={extended_nexthop}"
        );
        assert_eq!(session.known_prefix_count(), 0, "ENH={extended_nexthop}");
        assert_eq!(session.fsm.state(), SessionState::Established);
        assert_single_malformed_disposition(&session, "none");
    }
}

#[tokio::test]
async fn process_update_accepts_ipv4_mp_with_extended_nexthop() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let negotiated = negotiated_session(65002, true);
    session.negotiated = Some(Arc::new(negotiated));
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
            Afi::Ipv4,
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            vec![NlriEntry {
                path_id: 0,
                prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            }],
        ))),
    ];
    let update = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::MpReach);
    session.process_update(update).await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(
        announced[0].prefix,
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24))
    );
    assert_eq!(
        announced[0].next_hop,
        IpAddr::V6("2001:db8::1".parse().unwrap())
    );
}

#[tokio::test]
async fn no_modification_update_shares_attribute_arc_across_nlri() {
    // Two IPv4 NLRI in one UPDATE, no import policy → both permitted with
    // no modifications. They must share one attribute `Arc` (the PR2 CoW
    // win), not deep-clone per route.
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let update = UpdateMessage::build(
        &[
            Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            },
            Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
            },
        ],
        &[],
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 2);
    assert!(
        Arc::ptr_eq(&announced[0].attributes, &announced[1].attributes),
        "two NLRI from one no-modification UPDATE must share one attribute Arc"
    );
}

/// `LOCAL_PREF` remains meaningful on iBGP. The eBGP normalization must be
/// session-type-specific rather than removing the attribute unconditionally.
#[tokio::test]
async fn ibgp_local_pref_is_preserved() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65001);
    session.negotiated = Some(Arc::new(negotiated_session(65001, false)));
    let update = UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::LocalPref(500),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;

    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced[0].local_pref_attr(), Some(500));
}

/// The RIB may pass on a `NO_ADVERTISE` only if a route-server client sent it
/// and import policy did not add it, whichever way the prefix arrived.
#[tokio::test]
async fn only_a_route_server_clients_own_no_advertise_is_marked_for_relay() {
    let adds = |community| {
        let mut statement = retention_statement(None, PolicyAction::Permit);
        statement.modifications = rustbgpd_policy::RouteModifications {
            communities_add: vec![community],
            // Also rebuilds the attributes for the rewritten next hop.
            set_next_hop: Some(rustbgpd_policy::NextHopAction::Self_),
            ..Default::default()
        };
        PolicyChain::new(vec![Policy {
            entries: vec![statement],
            default_action: PolicyAction::Deny,
        }])
    };
    let v4 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48));
    for (client, sent, import_policy, relayed) in [
        (true, true, None, true),
        (true, true, Some(adds(100)), true),
        (
            true,
            true,
            Some(adds(rustbgpd_wire::COMMUNITY_NO_ADVERTISE)),
            false,
        ),
        (
            true,
            false,
            Some(adds(rustbgpd_wire::COMMUNITY_NO_ADVERTISE)),
            false,
        ),
        (true, false, None, false),
        (false, true, None, false),
    ] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families =
            vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        session.negotiated = Some(Arc::new(negotiated));
        session.config.route_server_client = client;
        session.import_policy = import_policy;
        let communities = if sent {
            vec![rustbgpd_wire::COMMUNITY_NO_ADVERTISE]
        } else {
            vec![200]
        };
        let update = UpdateMessage::build(
            &[Ipv4NlriEntry {
                path_id: 0,
                prefix: v4,
            }],
            &[],
            &[
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65002])],
                }),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
                PathAttribute::Communities(communities),
                PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
                    Afi::Ipv6,
                    "2001:db8::2".parse().unwrap(),
                    vec![NlriEntry {
                        path_id: 0,
                        prefix: v6,
                    }],
                ))),
            ],
            true,
            false,
            Ipv4UnicastMode::Body,
        );
        session.process_update(update).await;
        let mut seen = Vec::new();
        while let Ok(update) = rib_rx.try_recv() {
            if let RibUpdate::RoutesReceived { announced, .. } = update {
                for route in announced {
                    assert_eq!(
                        route.attributes.relays_no_advertise(),
                        relayed,
                        "{} client {client}, sent {sent}",
                        route.prefix
                    );
                    seen.push(route.prefix);
                }
            }
        }
        seen.sort_unstable();
        assert_eq!(seen, [Prefix::V4(v4), v6]);
    }
}

#[tokio::test]
async fn configured_route_server_attribute_discards_normalize_before_rib_and_count_occurrences() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    session.config.route_server_client = true;
    session.config.discard_path_attributes = Arc::from([4, 8, 36]);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let second_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let update = UpdateMessage::build(
        &[
            Ipv4NlriEntry { path_id: 0, prefix },
            Ipv4NlriEntry {
                path_id: 0,
                prefix: second_prefix,
            },
        ],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::Med(4),
            PathAttribute::CommunitiesPartial(vec![0x000f_0001]),
            PathAttribute::Unknown(RawAttribute {
                flags: rustbgpd_wire::constants::attr_flags::OPTIONAL
                    | rustbgpd_wire::constants::attr_flags::TRANSITIVE
                    | rustbgpd_wire::constants::attr_flags::PARTIAL,
                type_code: 36,
                data: Bytes::from_static(&[1, 0, 0, 0, 0, 0, 0, 0]),
            }),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );

    session.process_update(update).await;

    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(
        announced.len(),
        2,
        "discarding attributes must not discard the route"
    );
    for type_code in [4, 8, 36] {
        assert!(
            announced[0]
                .attributes
                .iter()
                .all(|attribute| attribute.type_code() != type_code),
            "configured attribute {type_code} reached the normalized RIB view"
        );
    }
    assert_eq!(
        counter_samples(&session.metrics, "bgp_path_attribute_discarded_total"),
        vec![
            (
                HashMap::from([
                    ("peer".to_string(), session.peer_label.clone()),
                    ("type_code".to_string(), "36".to_string()),
                ]),
                1.0,
            ),
            (
                HashMap::from([
                    ("peer".to_string(), session.peer_label.clone()),
                    ("type_code".to_string(), "4".to_string()),
                ]),
                1.0,
            ),
            (
                HashMap::from([
                    ("peer".to_string(), session.peer_label.clone()),
                    ("type_code".to_string(), "8".to_string()),
                ]),
                1.0,
            ),
        ]
    );
}

fn explain_chain(source: &str) -> PolicyChain {
    let file = rustbgpd_policy::rpol::RpolFile::parse(source).unwrap();
    let mut store = rustbgpd_policy::sets::SetStore::new();
    let compiled = file.compile_policy("inbound", &[], &mut store).unwrap();
    PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        "inbound".to_owned(),
        Arc::new(compiled),
    )])
}

const SCRUB: &str = "policy inbound { term scrub { remove community *; accept } }";

#[tokio::test]
async fn import_explain_shares_one_context_per_update() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.import_explain_enabled = true;
    session.install_import_policy(Some(explain_chain(SCRUB)));
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let entries: Vec<_> = (0..64)
        .map(|n| Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(10, 1, n, 0), 24),
        })
        .collect();
    let update = UpdateMessage::build(
        &entries,
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::Communities((0..1000).map(|i| (65002 << 16) | i).collect()),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected accepted UPDATE");
    };
    assert_eq!(announced.len(), 64);
    let decisions = session
        .import_decision_cache
        .decisions()
        .collect::<Vec<_>>();
    assert_eq!(decisions.len(), 64);
    let mut buffers = HashMap::new();
    let mut removals = HashMap::new();
    for d in &decisions {
        let communities = &d.policy_context.communities;
        let removed = &d.modifications.communities_remove;
        assert_eq!(removed, communities);
        removals.insert(removed.as_ptr(), removed.capacity() * size_of::<u32>());
        assert_eq!(communities.len(), 1000);
        buffers.insert(
            communities.as_ptr(),
            communities.capacity() * size_of::<u32>(),
        );
    }
    eprintln!(
        "retained community capacity: {} bytes in {} buffers",
        buffers.values().sum::<usize>(),
        buffers.len()
    );
    eprintln!(
        "retained removal capacity: {} bytes in {} buffers",
        removals.values().sum::<usize>(),
        removals.len()
    );
    assert_eq!(removals.len(), 1);
    assert_eq!(buffers.len(), 1);
    assert!(
        decisions
            .iter()
            .all(|d| Arc::ptr_eq(&d.policy_context, &decisions[0].policy_context))
    );
}

#[tokio::test]
async fn import_explain_shares_mp_context_and_removals() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.import_explain_enabled = true;
    session.install_import_policy(Some(explain_chain(SCRUB)));
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    install_test_negotiated_session(&mut session, negotiated);
    let attrs = [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::Communities(vec![65002 << 16]),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
            Afi::Ipv6,
            "2001:db8::1".parse().unwrap(),
            ["2001:db8:1::", "2001:db8:2::"]
                .map(|ip| NlriEntry {
                    path_id: 0,
                    prefix: Prefix::V6(Ipv6Prefix::new(ip.parse().unwrap(), 64)),
                })
                .into(),
        ))),
    ];
    session
        .process_update(UpdateMessage::build(
            &[],
            &[],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    let decisions = session
        .import_decision_cache
        .decisions()
        .collect::<Vec<_>>();
    let [first, second] = decisions.as_slice() else {
        panic!("expected two MP decisions")
    };
    assert!(Arc::ptr_eq(&first.policy_context, &second.policy_context));
    assert_eq!(first.modifications.communities_remove, [65002 << 16]);
    assert!(Arc::ptr_eq(&first.modifications, &second.modifications));
}

#[tokio::test]
async fn import_explain_alternating_prefixes_keep_their_own_modifications() {
    use super::import_decision_cache::{ImportDecisionKey, LookupResult};

    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.import_explain_enabled = true;
    session.install_import_policy(Some(explain_chain(
        "prefix-set odd { 10.1.1.0/24, 10.1.3.0/24 }
         policy inbound {
             term selected { if route.prefix in odd { set local-pref 200; accept } }
             term rest { set local-pref 300; accept }
         }",
    )));
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let entries = [1, 2, 3, 4].map(|n| Ipv4NlriEntry {
        path_id: 0,
        prefix: Ipv4Prefix::new(Ipv4Addr::new(10, 1, n, 0), 24),
    });
    let attrs = [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    session
        .process_update(UpdateMessage::build(
            &entries,
            &[],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    for (entry, expected) in entries.iter().zip([200, 300, 200, 300]) {
        let key = ImportDecisionKey {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            prefix: Prefix::V4(entry.prefix),
            path_id: 0,
        };
        let LookupResult::Hit(decision) = session
            .import_decision_cache
            .lookup(&key, session.import_policy_generation)
        else {
            panic!("missing decision for {key:?}");
        };
        assert_eq!(decision.modifications.set_local_pref, Some(expected));
    }
}

#[tokio::test]
async fn configured_discard_is_the_import_policy_and_explain_view() {
    use super::import_decision_cache::{ImportDecisionKey, LookupResult};

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.route_server_client = true;
    session.config.discard_path_attributes = Arc::from([8]);
    session.import_explain_enabled = true;
    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Deny,
            match_community: vec![CommunityMatch::Standard { value: 0x000f_0001 }],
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
        }],
        default_action: PolicyAction::Permit,
    }])));
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let update = UpdateMessage::build(
        &[Ipv4NlriEntry { path_id: 0, prefix }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::Communities(vec![0x000f_0001]),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );

    session.process_update(update).await;

    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected configured discard to remove the deny match before policy")
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].communities().len(), 0);
    let key = ImportDecisionKey {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        prefix: Prefix::V4(prefix),
        path_id: 0,
    };
    match session
        .import_decision_cache
        .lookup(&key, session.import_policy_generation)
    {
        LookupResult::Hit(decision) => assert_eq!(decision.policy_context.communities.len(), 0),
        other => panic!("expected cached permit decision, got {other:?}"),
    }
}

#[tokio::test]
async fn configured_local_pref_discard_counts_before_ebgp_normalization() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    session.config.route_server_client = true;
    session.config.discard_path_attributes = Arc::from([5]);
    let update = UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::LocalPref(500),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );

    session.process_update(update).await;

    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::RoutesReceived { .. })
    ));
    assert_eq!(
        counter_samples(&session.metrics, "bgp_path_attribute_discarded_total"),
        vec![(
            HashMap::from([
                ("peer".to_string(), session.peer_label.clone()),
                ("type_code".to_string(), "5".to_string()),
            ]),
            1.0,
        )]
    );
}

/// Ignoring a wire-supplied eBGP value happens before import policy and
/// explain caching, but a policy-set value is local intent and must survive.
#[tokio::test]
async fn ebgp_import_policy_sees_default_local_pref_and_can_set_it() {
    use super::import_decision_cache::{ImportDecisionKey, LookupResult};

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    // Import explain is opt-in (ADR-0073); this test exercises the
    // populated cache, so turn it on explicitly.
    session.import_explain_enabled = true;
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![
            PolicyStatement {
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
                match_local_pref_ge: Some(500),
                match_local_pref_le: None,
                match_med_ge: None,
                match_med_le: None,
                match_next_hop: None,
                modifications: RouteModifications::default(),
            },
            PolicyStatement {
                prefix: Some(Prefix::V4(prefix)),
                ge: None,
                le: None,
                action: PolicyAction::Permit,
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
                modifications: RouteModifications {
                    set_local_pref: Some(200),
                    ..RouteModifications::default()
                },
            },
        ],
        default_action: PolicyAction::Deny,
    }])));
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let update = UpdateMessage::build(
        &[Ipv4NlriEntry { path_id: 0, prefix }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::LocalPref(500),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;

    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected policy-set route; peer LOCAL_PREF must not match the deny term");
    };
    assert_eq!(announced[0].local_pref_attr(), Some(200));
    let key = ImportDecisionKey {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        prefix: Prefix::V4(prefix),
        path_id: 0,
    };
    match session
        .import_decision_cache
        .lookup(&key, session.import_policy_generation)
    {
        LookupResult::Hit(decision) => {
            assert_eq!(decision.policy_context.local_pref, None);
            assert_eq!(decision.modifications.set_local_pref, Some(200));
        }
        other => panic!("expected cached permit decision, got {other:?}"),
    }
}

/// The normalized attribute vector is shared by body and MP families. Exercise
/// the MP-unicast branch explicitly so eBGP stripping cannot regress into an
/// IPv4-body-only fix.
#[tokio::test]
async fn ebgp_local_pref_is_ignored_for_ipv6_mp_reach() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    install_test_negotiated_session(&mut session, negotiated);
    let prefix = Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 64);
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::LocalPref(500),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
            Afi::Ipv6,
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            vec![NlriEntry {
                path_id: 0,
                prefix: Prefix::V6(prefix),
            }],
        ))),
    ];
    let update = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body);
    session.process_update(update).await;

    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected IPv6 RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, Prefix::V6(prefix));
    assert_eq!(announced[0].local_pref_attr(), None);
}

#[tokio::test]
async fn modified_policy_update_shares_one_mutated_arc() {
    // Two IPv4 NLRI in one UPDATE, import policy adds a community → both
    // routes are modified, so they must not share the unmodified canonical
    // Arc and the mutation must land on each. Equal modifications share
    // one mutated Arc per UPDATE.
    const ADDED_COMMUNITY: u32 = 0xFDE9_0064; // 65001:100
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))),
            ge: None,
            le: Some(32),
            action: PolicyAction::Permit,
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
            modifications: RouteModifications {
                communities_add: vec![ADDED_COMMUNITY],
                ..RouteModifications::default()
            },
        }],
        default_action: PolicyAction::Permit,
    }])));
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let update = UpdateMessage::build(
        &[
            Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            },
            Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
            },
        ],
        &[],
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 2);
    assert!(
        Arc::ptr_eq(&announced[0].attributes, &announced[1].attributes),
        "equal modifications in one UPDATE share one mutated attribute Arc"
    );
    for route in &announced {
        assert!(
            route.attributes.iter().any(|a| matches!(
                a,
                PathAttribute::Communities(c) if c.contains(&ADDED_COMMUNITY)
            )),
            "the communities_add modification must land on each modified route"
        );
    }
}

#[tokio::test]
async fn process_update_accepts_ipv4_mp_with_extended_nexthop_and_add_path() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut negotiated = negotiated_session(65002, true);
    // Enable Add-Path receive for IPv4 unicast
    negotiated
        .add_path_families
        .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Both);
    install_test_negotiated_session(&mut session, negotiated);
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
            Afi::Ipv4,
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            vec![NlriEntry {
                path_id: 42,
                prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            }],
        ))),
    ];
    // Build with Add-Path enabled and MP encoding
    let update = UpdateMessage::build(&[], &[], &attrs, true, true, Ipv4UnicastMode::MpReach);
    session.process_update(update).await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(
        announced[0].prefix,
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24))
    );
    assert_eq!(
        announced[0].next_hop,
        IpAddr::V6("2001:db8::1".parse().unwrap())
    );
    assert_eq!(announced[0].path_id, 42);
}

// ---------------------------------------------------------------------------
// RFC 7606 §7.9 / §7.10: ORIGINATOR_ID and CLUSTER_LIST from an external
// neighbor are discarded. These tests cover the well-formed case, which the
// decoder does not remove.
// ---------------------------------------------------------------------------

const FORGED_ORIGINATOR: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

fn forged_cluster_list() -> Vec<Ipv4Addr> {
    vec![Ipv4Addr::new(10, 9, 9, 1), Ipv4Addr::new(10, 9, 9, 2)]
}

fn has_rr_attribute(attrs: &[PathAttribute]) -> bool {
    attrs.iter().any(|a| matches!(a.type_code(), 9 | 10))
}

fn rr_attribute_update(peer_asn: u32, rr_attrs: Vec<PathAttribute>) -> UpdateMessage {
    let segments = if peer_asn == 65001 {
        vec![]
    } else {
        vec![AsPathSegment::AsSequence(vec![peer_asn])]
    };
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    if peer_asn == 65001 {
        attrs.push(PathAttribute::LocalPref(100));
    }
    attrs.extend(rr_attrs);
    UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        }],
        &[],
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    )
}

fn discarded_type_code_counts(session: &PeerSession) -> Vec<(String, f64)> {
    let mut rows: Vec<_> = counter_samples(&session.metrics, "bgp_path_attribute_discarded_total")
        .into_iter()
        .map(|(labels, value)| (labels["type_code"].clone(), value))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

/// Process one body-IPv4 UPDATE on an Established session and return the
/// route handed to the RIB.
async fn receive_with_rr_attributes(
    session: &mut PeerSession,
    rib_rx: &mut mpsc::Receiver<RibUpdate>,
    peer_asn: u32,
    rr_attrs: Vec<PathAttribute>,
) -> Route {
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(session, peer_asn).await;
    while rib_rx.try_recv().is_ok() {}
    session
        .process_update(rr_attribute_update(peer_asn, rr_attrs))
        .await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    let RibUpdate::RoutesReceived { mut announced, .. } =
        rib_rx.try_recv().expect("the route must reach the RIB")
    else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    announced.remove(0)
}

#[tokio::test]
async fn external_neighbor_rr_attributes_are_discarded_and_counted() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let route = receive_with_rr_attributes(
        &mut session,
        &mut rib_rx,
        65002,
        vec![
            PathAttribute::OriginatorId(FORGED_ORIGINATOR),
            PathAttribute::ClusterList(forged_cluster_list()),
        ],
    )
    .await;
    assert!(
        !has_rr_attribute(&route.attributes),
        "ORIGINATOR_ID / CLUSTER_LIST from an external neighbor reached the RIB"
    );
    assert_eq!(route.originator_id(), None);
    assert_eq!(route.cluster_list().len(), 0);
    assert_eq!(
        discarded_type_code_counts(&session),
        vec![("10".to_string(), 1.0), ("9".to_string(), 1.0)]
    );
    assert!(
        counter_samples(&session.metrics, "bgp_update_malformed_causes_total").is_empty(),
        "a well-formed attribute is not a malformed-UPDATE cause"
    );
}

fn has_origin_validation_state(attr: &PathAttribute) -> bool {
    attr.extended_communities().is_some_and(|values| {
        values
            .iter()
            .any(|value| is_origin_validation_state(*value))
    })
}

fn has_rt(attr: &PathAttribute) -> bool {
    attr.extended_communities()
        .is_some_and(|values| values.contains(&ExtendedCommunity::new(0x0002_FDE8_0000_0064)))
}

#[tokio::test]
async fn external_ebgp_drops_origin_validation_state_before_policy_and_ibgp_export() {
    for partial in [false, true] {
        for (communities, expect_attribute) in [
            (
                vec![
                    ExtendedCommunity::ORIGIN_VALIDATION_INVALID,
                    ExtendedCommunity::new(0x0002_FDE8_0000_0064),
                ],
                true,
            ),
            (vec![ExtendedCommunity::ORIGIN_VALIDATION_VALID], false),
        ] {
            let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
            let attr = if partial {
                PathAttribute::ExtendedCommunitiesPartial(communities)
            } else {
                PathAttribute::ExtendedCommunities(communities)
            };
            let route =
                receive_with_rr_attributes(&mut session, &mut rib_rx, 65002, vec![attr]).await;
            assert!(
                !route.attributes.iter().any(has_origin_validation_state),
                "partial={partial}: OV community reached the RIB"
            );
            assert_eq!(
                route.attributes.iter().any(has_rt),
                expect_attribute,
                "partial={partial}: unrelated extended communities must survive"
            );
            assert_eq!(
                route
                    .attributes
                    .iter()
                    .any(|attr| attr.extended_communities().is_some()),
                expect_attribute,
                "partial={partial}: an emptied attribute must be omitted"
            );

            let ibgp = make_test_session(65001, 65001);
            let exported =
                ibgp.prepare_outbound_attributes(&route, false, Ipv4Addr::new(10, 0, 0, 1), None);
            assert!(
                !exported.iter().any(has_origin_validation_state),
                "partial={partial}: OV community was exported to iBGP"
            );
            assert_eq!(exported.iter().any(has_rt), expect_attribute);
        }
    }
}

#[tokio::test]
async fn rfc_rule_rov_neither_adopts_ibgp_tags_nor_synthesizes_them() {
    use rustbgpd_rpki::{ValidationSnapshot, VrpEntry, VrpTable};
    use rustbgpd_wire::RpkiValidation;

    for (authorized, expected, conflicting) in [
        (
            65001,
            RpkiValidation::Valid,
            ExtendedCommunity::ORIGIN_VALIDATION_INVALID,
        ),
        (
            65099,
            RpkiValidation::Invalid,
            ExtendedCommunity::ORIGIN_VALIDATION_VALID,
        ),
    ] {
        let (_tx, snapshot) = tokio::sync::watch::channel(ValidationSnapshot::new(
            Some(Arc::new(VrpTable::new(vec![VrpEntry {
                prefix: "203.0.113.0".parse().unwrap(),
                prefix_len: 24,
                max_len: 24,
                origin_asn: authorized,
            }]))),
            None,
        ));
        let (mut ibgp, mut rx) = make_test_session_with_rib(65001, 65001);
        ibgp.validation_rx = Some(snapshot.clone());
        let tagged = receive_with_rr_attributes(
            &mut ibgp,
            &mut rx,
            65001,
            vec![PathAttribute::ExtendedCommunities(vec![conflicting])],
        )
        .await;
        assert!(tagged.attributes.iter().any(has_origin_validation_state));
        assert_eq!(tagged.validation_state, expected);

        // Use an untagged input to distinguish synthesis from propagation.
        let (mut source, mut rx) = make_test_session_with_rib(65001, 65001);
        source.validation_rx = Some(snapshot);
        let route = receive_with_rr_attributes(&mut source, &mut rx, 65001, vec![]).await;
        assert_eq!(route.validation_state, expected);
        let mut sink = make_test_session(65001, 65001);
        let (client, mut wire) = connected_stream_pair().await;
        sink.test_install_stream(client);
        sink.negotiated = Some(Arc::new(negotiated_session(65001, false)));
        let mut update = empty_outbound_update();
        update.exact_export_snapshot = Some(sink.publish_export_profile());
        update.announce = vec![route].into();
        update.next_hop_override = vec![None].into();
        sink.send_route_update(update);
        let Message::Update(frame) =
            tokio::time::timeout(Duration::from_secs(2), read_single_bgp_message(&mut wire))
                .await
                .unwrap()
        else {
            panic!("expected unicast UPDATE");
        };
        let parsed = frame.parse(true, false, &[]).unwrap();
        assert_eq!(parsed.announced.len(), 1);
        assert!(!parsed.attributes.iter().any(has_origin_validation_state));
    }
}

/// RFC 8097 §2: keep only the greatest defined state and discard undefined
/// ones, whatever their order and Reserved octets. Other communities keep
/// their order, and an emptied attribute is omitted.
#[tokio::test]
async fn rfc_rule_accepted_origin_validation_states_are_normalized() {
    let ov = |value: u64| ExtendedCommunity::new(0x4300_0000_0000_0000 | value);
    let rt = ExtendedCommunity::new(0x0002_fde8_0000_0064);
    // Same type octet with another subtype, and the transitive variant.
    let near = [
        ExtendedCommunity::new(0x4301_0000_0000_0003),
        ExtendedCommunity::new(0x0300_0000_0000_0003),
    ];
    for (received, kept) in [
        (vec![ov(3), rt], vec![rt]),
        (vec![ov(3)], vec![]),
        (vec![ov(255), ov(1), ov(3), rt], vec![ov(1), rt]),
        (vec![ov(0), ov(2), ov(1)], vec![ov(2)]),
        (vec![ov(2), rt, ov(2)], vec![ov(2), rt]),
        (vec![rt, ov(0x0100), ov(1)], vec![rt, ov(1)]),
        (vec![ov(0x0102), ov(1)], vec![ov(0x0102)]),
        (vec![ov(0)], vec![ov(0)]),
        (
            vec![near[0], rt, near[1], rt],
            vec![near[0], rt, near[1], rt],
        ),
    ] {
        for (peer_asn, accept) in [(65001, false), (65002, true)] {
            for partial in [false, true] {
                let (mut session, mut rx) = make_test_session_with_rib(65001, peer_asn);
                session.config.accept_origin_validation_state = accept;
                let attr = if partial {
                    PathAttribute::ExtendedCommunitiesPartial(received.clone())
                } else {
                    PathAttribute::ExtendedCommunities(received.clone())
                };
                let route =
                    receive_with_rr_attributes(&mut session, &mut rx, peer_asn, vec![attr]).await;
                let actual = route
                    .attributes
                    .iter()
                    .find_map(PathAttribute::extended_communities);
                assert_eq!(
                    actual,
                    (!kept.is_empty()).then_some(kept.as_slice()),
                    "received {received:?} from AS {peer_asn}, partial={partial}"
                );
            }
        }
    }
}

/// RFC 7947 §2.2.4: a route server does not modify its clients' communities.
#[tokio::test]
async fn route_server_client_origin_validation_states_are_unmodified() {
    let received = vec![
        ExtendedCommunity::ORIGIN_VALIDATION_VALID,
        ExtendedCommunity::new(0x4300_0000_0000_0003),
        ExtendedCommunity::ORIGIN_VALIDATION_INVALID,
    ];
    let (mut session, mut rx) = make_test_session_with_rib(65001, 65002);
    session.config.route_server_client = true;
    let attr = PathAttribute::ExtendedCommunities(received.clone());
    let route = receive_with_rr_attributes(&mut session, &mut rx, 65002, vec![attr]).await;
    assert_eq!(
        route
            .attributes
            .iter()
            .find_map(PathAttribute::extended_communities),
        Some(received.as_slice())
    );
}

#[tokio::test]
async fn origin_validation_states_are_normalized_for_mp_families() {
    let (mut session, mut rx) = make_test_session_with_rib(65001, 65002);
    session.config.accept_origin_validation_state = true;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::MplsVpn)];
    install_test_negotiated_session(&mut session, negotiated);
    let mut update = super::otc::otc_test_vpn_update(None);
    let mut attributes = update.path_attributes.to_vec();
    attributes.extend([0xc0, 16, 24]);
    for state in [0, 2, 3] {
        attributes.extend([0x43, 0, 0, 0, 0, 0, 0, state]);
    }
    update.path_attributes = Bytes::from(attributes);
    session.process_update(update).await;
    let RibUpdate::VpnRoutesReceived { announced, .. } = rx.try_recv().unwrap() else {
        panic!("expected VpnRoutesReceived");
    };
    assert_eq!(
        announced[0]
            .attributes
            .iter()
            .find_map(PathAttribute::extended_communities),
        Some([ExtendedCommunity::ORIGIN_VALIDATION_INVALID].as_slice())
    );
}

#[tokio::test]
async fn origin_validation_state_controls_keep_the_community() {
    for partial in [false, true] {
        let attr = if partial {
            PathAttribute::ExtendedCommunitiesPartial(vec![
                ExtendedCommunity::ORIGIN_VALIDATION_INVALID,
            ])
        } else {
            PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::ORIGIN_VALIDATION_INVALID])
        };
        // iBGP: RFC 8097 only drops from an external peer.
        let (mut ibgp, mut ibgp_rx) = make_test_session_with_rib(65001, 65001);
        let route =
            receive_with_rr_attributes(&mut ibgp, &mut ibgp_rx, 65001, vec![attr.clone()]).await;
        assert!(route.attributes.iter().any(has_origin_validation_state));

        for (name, route_server_client, accept) in [
            ("route-server client", true, false),
            ("opt-out", false, true),
        ] {
            let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
            session.config.route_server_client = route_server_client;
            session.config.accept_origin_validation_state = accept;
            let route =
                receive_with_rr_attributes(&mut session, &mut rib_rx, 65002, vec![attr.clone()])
                    .await;
            assert!(
                route.attributes.iter().any(has_origin_validation_state),
                "{name} partial={partial}: OV community was dropped"
            );
        }
    }
}

#[tokio::test]
async fn internal_neighbor_rr_attributes_are_kept() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65001);
    let route = receive_with_rr_attributes(
        &mut session,
        &mut rib_rx,
        65001,
        vec![
            PathAttribute::OriginatorId(FORGED_ORIGINATOR),
            PathAttribute::ClusterList(forged_cluster_list()),
        ],
    )
    .await;
    assert_eq!(route.originator_id(), Some(FORGED_ORIGINATOR));
    assert_eq!(route.cluster_list(), forged_cluster_list().as_slice());
    assert_eq!(discarded_type_code_counts(&session).len(), 0);
}

/// An external neighbor's attributes are discarded, so they cannot trip the
/// RFC 4456 §8 reflection-loop check first.
#[tokio::test]
async fn external_neighbor_rr_attributes_do_not_trigger_reflection_loop() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let cluster_id = Ipv4Addr::new(10, 0, 0, 9);
    session.config.cluster_id = Some(cluster_id);
    let our_router_id = session.config.peer.local_router_id;
    let route = receive_with_rr_attributes(
        &mut session,
        &mut rib_rx,
        65002,
        vec![
            PathAttribute::OriginatorId(our_router_id),
            PathAttribute::ClusterList(vec![cluster_id]),
        ],
    )
    .await;
    assert!(!has_rr_attribute(&route.attributes));
    assert!(
        counter_samples(&session.metrics, "bgp_rr_loop_detected_total")
            .iter()
            .all(|(_, value)| *value == 0.0),
        "an external neighbor's UPDATE must not count as a reflection loop"
    );
}

/// The internal-neighbor loop check is unchanged by the external gate.
#[tokio::test]
async fn internal_neighbor_reflection_loop_is_still_detected() {
    for cluster_loop in [false, true] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65001);
        let cluster_id = Ipv4Addr::new(10, 0, 0, 9);
        session.config.cluster_id = Some(cluster_id);
        session.negotiated = Some(Arc::new(negotiated_session(65001, false)));
        let attr = if cluster_loop {
            PathAttribute::ClusterList(vec![cluster_id])
        } else {
            PathAttribute::OriginatorId(session.config.peer.local_router_id)
        };
        session
            .process_update(rr_attribute_update(65001, vec![attr]))
            .await;
        assert!(
            !matches!(rib_rx.try_recv(), Ok(RibUpdate::RoutesReceived { ref announced, .. }) if !announced.is_empty()),
            "a reflected route from an internal neighbor must still be dropped"
        );
        let loop_total: f64 = counter_samples(&session.metrics, "bgp_rr_loop_detected_total")
            .iter()
            .map(|(_, value)| *value)
            .sum();
        assert_eq!(
            loop_total, 1.0,
            "an internal reflection loop (cluster_loop={cluster_loop}) must increment bgp_rr_loop_detected_total"
        );
    }
}

/// A forged low `ORIGINATOR_ID` or a forged `CLUSTER_LIST` from one external
/// peer must not move the identifier / cluster-list tie-break against another.
#[tokio::test]
async fn external_neighbor_rr_attributes_do_not_change_best_path() {
    use rustbgpd_rib::{
        BestPathReason, ValidationRanking::Off, best_path::best_path_cmp_with_reason,
    };
    use std::cmp::Ordering;

    async fn learned(peer_asn: u32, router_id: Ipv4Addr, rr_attrs: Vec<PathAttribute>) -> Route {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, peer_asn);
        let mut negotiated = negotiated_session(peer_asn, false);
        negotiated.peer_router_id = router_id;
        session.negotiated = Some(Arc::new(negotiated));
        session
            .process_update(rr_attribute_update(peer_asn, rr_attrs))
            .await;
        let RibUpdate::RoutesReceived { mut announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("expected RoutesReceived");
        };
        announced.remove(0)
    }

    // Identifier step: the honest peer has the lower BGP Identifier; the
    // other peer forges an ORIGINATOR_ID lower still.
    let honest = learned(65002, Ipv4Addr::new(10, 0, 0, 2), vec![]).await;
    let forger = learned(
        65003,
        Ipv4Addr::new(10, 0, 0, 3),
        vec![PathAttribute::OriginatorId(FORGED_ORIGINATOR)],
    )
    .await;
    // CLUSTER_LIST step: equal identifiers, one peer carries a forged list.
    let plain = learned(65002, Ipv4Addr::new(10, 0, 0, 2), vec![]).await;
    let padded = learned(
        65003,
        Ipv4Addr::new(10, 0, 0, 2),
        vec![PathAttribute::ClusterList(forged_cluster_list())],
    )
    .await;
    // Both steps are evaluated before asserting so one failure cannot hide
    // the other. With nothing forged left, the second pair ties all the way
    // down to the final path-id step.
    assert_eq!(
        (
            best_path_cmp_with_reason(&honest, &forger, Off),
            best_path_cmp_with_reason(&plain, &padded, Off),
        ),
        (
            (Ordering::Less, BestPathReason::LowerBgpIdentifier),
            (Ordering::Equal, BestPathReason::LowerPathId),
        ),
        "forged ORIGINATOR_ID / CLUSTER_LIST from an external peer changed selection"
    );
}

/// An attribute covered by both the external-neighbor rule and the operator's
/// `discard_path_attributes` is one discard, counted once.
#[tokio::test]
async fn external_neighbor_rr_discard_counts_once_with_configured_discard() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.route_server_client = true;
    session.config.discard_path_attributes = Arc::from([9]);
    let route = receive_with_rr_attributes(
        &mut session,
        &mut rib_rx,
        65002,
        vec![PathAttribute::OriginatorId(FORGED_ORIGINATOR)],
    )
    .await;
    assert!(!has_rr_attribute(&route.attributes));
    assert_eq!(
        discarded_type_code_counts(&session),
        vec![("9".to_string(), 1.0)]
    );
}

/// A malformed zero-length `CLUSTER_LIST` from an external neighbor is
/// discarded while its route survives, per RFC 7606 §7.10.
#[tokio::test]
async fn external_neighbor_empty_cluster_list_is_discarded() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let route = receive_with_rr_attributes(
        &mut session,
        &mut rib_rx,
        65002,
        vec![PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
            flags: rustbgpd_wire::constants::attr_flags::OPTIONAL,
            type_code: rustbgpd_wire::constants::attr_type::CLUSTER_LIST,
            data: bytes::Bytes::new(),
        })],
    )
    .await;
    assert!(!has_rr_attribute(&route.attributes));
    assert_single_malformed_disposition(&session, "attribute_discard");
}

/// Every family path stores attributes derived from the one normalized set,
/// so the external-neighbor discard holds for each of them.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one matrix pins every family path that stores attributes from an UPDATE"
)]
async fn external_neighbor_rr_attributes_are_discarded_for_every_family() {
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, EvpnRoute, MacAddress, MplsLabel,
        RtcNlri,
    };

    async fn stored_attrs(
        family: (Afi, Safi),
        next_hop: IpAddr,
        fill: impl FnOnce(&mut rustbgpd_wire::MpReachNlri),
    ) -> (Vec<PathAttribute>, Vec<(String, f64)>) {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![family];
        install_test_negotiated_session(&mut session, negotiated);
        let mut reach = empty_nonunicast_reach(family.0, family.1, next_hop);
        fill(&mut reach);
        let mut attrs = nonunicast_accepted_attrs();
        attrs.push(PathAttribute::OriginatorId(FORGED_ORIGINATOR));
        attrs.push(PathAttribute::ClusterList(forged_cluster_list()));
        session
            .process_update(nonunicast_update(attrs, reach, None, false))
            .await;
        let counts = discarded_type_code_counts(&session);
        let attrs = match rib_rx
            .try_recv()
            .unwrap_or_else(|_| panic!("{family:?}: no route reached the RIB"))
        {
            RibUpdate::RoutesReceived {
                announced,
                flowspec_announced,
                evpn_announced,
                ..
            } => announced
                .first()
                .map(|r| r.attributes.to_vec())
                .or_else(|| flowspec_announced.first().map(|r| r.attributes.to_vec()))
                .or_else(|| evpn_announced.first().map(|r| r.attributes.to_vec())),
            RibUpdate::BgpLsRoutesReceived { announced, .. } => {
                announced.first().map(|r| r.attributes.to_vec())
            }
            RibUpdate::VpnRoutesReceived { announced, .. } => {
                announced.first().map(|r| r.attributes.to_vec())
            }
            RibUpdate::LabeledRoutesReceived { announced, .. } => {
                announced.first().map(|r| r.attributes.to_vec())
            }
            RibUpdate::RtcRoutesReceived { announced, .. } => {
                announced.first().map(|r| r.attributes.to_vec())
            }
            _ => panic!("{family:?}: unexpected RIB update"),
        }
        .unwrap_or_else(|| panic!("{family:?}: the announcement was not installed"));
        (attrs, counts)
    }

    let v4_next_hop = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let v6_prefix = Prefix::V6(Ipv6Prefix::new("2001:db8:710::".parse().unwrap(), 48));
    let cases = vec![
        (
            (Afi::Ipv6, Safi::Unicast),
            stored_attrs(
                (Afi::Ipv6, Safi::Unicast),
                "2001:db8::2".parse().unwrap(),
                |mp| {
                    mp.announced = vec![NlriEntry {
                        path_id: 0,
                        prefix: v6_prefix,
                    }];
                },
            )
            .await,
        ),
        (
            (Afi::Ipv4, Safi::FlowSpec),
            stored_attrs((Afi::Ipv4, Safi::FlowSpec), v4_next_hop, |mp| {
                mp.flowspec_announced = vec![FlowSpecRule {
                    components: vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(
                        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
                    ))],
                }];
            })
            .await,
        ),
        (
            (Afi::L2Vpn, Safi::Evpn),
            stored_attrs((Afi::L2Vpn, Safi::Evpn), v4_next_hop, |mp| {
                mp.evpn_announced = vec![EvpnRoute::MacIp(EvpnMacIp {
                    rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]),
                    esi: EthernetSegmentIdentifier::ZERO,
                    ethernet_tag: EthernetTagId(100),
                    mac: MacAddress([0x02, 0x00, 0x00, 0xAA, 0xBB, 0xCC]),
                    ip: None,
                    label1: MplsLabel::new(10_000),
                    label2: None,
                })];
            })
            .await,
        ),
        (
            (Afi::BgpLs, Safi::BgpLs),
            stored_attrs((Afi::BgpLs, Safi::BgpLs), v4_next_hop, |mp| {
                mp.bgpls_announced =
                    decode_bgpls_nlri(&[0xfd, 0xe8, 0, 3, 0xaa, 0xcc, 11]).unwrap();
            })
            .await,
        ),
        (
            (Afi::Ipv4, Safi::MplsVpn),
            stored_attrs((Afi::Ipv4, Safi::MplsVpn), v4_next_hop, |mp| {
                mp.vpn_announced = vec![rustbgpd_wire::VpnNlriEntry {
                    path_id: 0,
                    nlri: VpnNlri {
                        labels: vec![MplsLabelEntry::try_new(4093, 0, true).unwrap()],
                        route_distinguisher: RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 45]),
                        prefix: VpnPrefix::v4(Ipv4Addr::new(10, 44, 5, 0), 24).unwrap(),
                    },
                }];
            })
            .await,
        ),
        (
            (Afi::Ipv4, Safi::LabeledUnicast),
            stored_attrs((Afi::Ipv4, Safi::LabeledUnicast), v4_next_hop, |mp| {
                mp.labeled_announced = vec![rustbgpd_wire::LabeledNlriEntry {
                    path_id: 0,
                    nlri: rustbgpd_wire::LabeledNlri {
                        labels: vec![MplsLabelEntry::try_new(4092, 0, true).unwrap()],
                        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 44, 6, 0), 24)),
                    },
                }];
            })
            .await,
        ),
        (
            (Afi::Ipv4, Safi::RtConstrain),
            stored_attrs((Afi::Ipv4, Safi::RtConstrain), v4_next_hop, |mp| {
                mp.rtc_announced = vec![RtcNlri::new(65002, 0x0002_FDEA_0000_000B, 96).unwrap()];
            })
            .await,
        ),
    ];
    assert_eq!(cases.len(), 7);
    // Collect every failing family so one family cannot mask another.
    let mut kept = Vec::new();
    let mut miscounted = Vec::new();
    for (family, (attrs, counts)) in cases {
        assert!(
            attrs.iter().any(|a| matches!(a, PathAttribute::AsPath(_))),
            "{family:?}: fixture sanity — the stored set must still carry AS_PATH"
        );
        if has_rr_attribute(&attrs) {
            kept.push(family);
        }
        if counts != [("10".to_string(), 1.0), ("9".to_string(), 1.0)] {
            miscounted.push(family);
        }
    }
    assert_eq!(
        (kept, miscounted),
        (vec![], vec![]),
        "families that kept (left) or did not count (right) an external neighbor's \
         ORIGINATOR_ID / CLUSTER_LIST"
    );
}

/// A modifying import policy materializes one attribute set per distinct
/// modification per UPDATE, not one deep clone per accepted NLRI: the RIB
/// otherwise hashes, compares, and frees every duplicate on its actor.
/// Routes with different modifications keep distinct sets.
#[tokio::test]
async fn modifying_import_shares_one_attribute_set_per_distinct_modification() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let prefix = |octet: u8| Ipv4Prefix::new(Ipv4Addr::new(203, 0, octet, 0), 24);
    let mut low = retention_statement(Some(Prefix::V4(prefix(3))), PolicyAction::Permit);
    low.modifications.set_local_pref = Some(100);
    let mut high = retention_statement(None, PolicyAction::Permit);
    high.modifications.set_local_pref = Some(200);
    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![low, high],
        default_action: PolicyAction::Deny,
    }])));
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let entries: Vec<Ipv4NlriEntry> = (1..=3)
        .map(|octet| Ipv4NlriEntry {
            path_id: 0,
            prefix: prefix(octet),
        })
        .collect();
    let update = UpdateMessage::build(
        &entries,
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;

    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected accepted routes");
    };
    let by_prefix = |octet: u8| {
        announced
            .iter()
            .find(|route| route.prefix == Prefix::V4(prefix(octet)))
            .unwrap()
    };
    assert_eq!(by_prefix(1).local_pref_attr(), Some(200));
    assert_eq!(by_prefix(3).local_pref_attr(), Some(100));
    assert!(
        Arc::ptr_eq(&by_prefix(1).attributes, &by_prefix(2).attributes),
        "equal modifications in one UPDATE must share one attribute set"
    );
    assert!(!Arc::ptr_eq(
        &by_prefix(1).attributes,
        &by_prefix(3).attributes
    ));
}

/// One `/16` destination-prefix `FlowSpec` rule per index: 5 bytes of NLRI.
fn flowspec_dest_rule(index: usize) -> FlowSpecRule {
    let [high, low] = u16::try_from(index).unwrap().to_be_bytes();
    FlowSpecRule {
        components: vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(
            Ipv4Prefix::new(Ipv4Addr::new(10u8.wrapping_add(high), low, 0, 0), 16),
        ))],
    }
}

/// An IPv4 `FlowSpec` UPDATE carrying `rules` plus a COMMUNITIES attribute
/// with `communities` values.
fn flowspec_update_with(rules: usize, communities: u32) -> UpdateMessage {
    let mut reach =
        empty_nonunicast_reach(Afi::Ipv4, Safi::FlowSpec, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    reach.flowspec_announced = (0..rules).map(flowspec_dest_rule).collect();
    let mut attrs = nonunicast_accepted_attrs();
    attrs.push(PathAttribute::Communities(
        (0..communities)
            .map(|value| (64_512 << 16) | value)
            .collect(),
    ));
    nonunicast_update(attrs, reach, None, false)
}

fn flowspec_test_session() -> (PeerSession, mpsc::Receiver<RibUpdate>) {
    let (mut session, rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::FlowSpec)];
    install_test_negotiated_session(&mut session, negotiated);
    (session, rib_rx)
}

/// A peer's `MP_REACH_NLRI` next-hop length: 0 on every `FlowSpec` export.
fn mp_reach_next_hop_len(attrs: &[u8]) -> u8 {
    let mut cur = attrs;
    while !cur.is_empty() {
        let flags = cur[0];
        let type_code = cur[1];
        let (len, header) = if flags & rustbgpd_wire::constants::attr_flags::EXTENDED_LENGTH != 0 {
            (usize::from(u16::from_be_bytes([cur[2], cur[3]])), 4)
        } else {
            (usize::from(cur[2]), 3)
        };
        let value = &cur[header..header + len];
        if type_code == rustbgpd_wire::constants::attr_type::MP_REACH_NLRI {
            return value[3];
        }
        cur = &cur[header + len..];
    }
    panic!("no MP_REACH_NLRI attribute");
}

/// RFC 8955 §4 and erratum 7654: a received `FlowSpec` `MP_REACH_NLRI` with a
/// non-empty next-hop field keeps the session and stores its rule, and a
/// second peer receives the rule with next-hop length 0.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end receive, store, and second-peer export scenario"
)]
async fn flowspec_nonzero_next_hop_keeps_session_and_is_readvertised_empty() {
    let (mut ingress, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    ingress.peer_ip = Ipv4Addr::new(10, 0, 0, 2).into();
    let (client, _server) = connected_stream_pair().await;
    ingress.test_install_stream(client);
    establish_test_session(&mut ingress, 65002).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::FlowSpec)];
    install_test_negotiated_session(&mut ingress, negotiated);
    rfc7606_drain(&mut rib_rx);

    let rule = flowspec_dest_rule(3);
    let mut nlri = Vec::new();
    rustbgpd_wire::flowspec::try_encode_flowspec_nlri(
        std::slice::from_ref(&rule),
        &mut nlri,
        Afi::Ipv4,
    )
    .unwrap();
    let mut mp = vec![0x00, 0x01, 0x85, 0x04, 10, 0, 0, 1, 0x00];
    mp.extend_from_slice(&nlri);
    let mut attrs = vec![0x40, 1, 1, 0]; // ORIGIN = IGP
    attrs.extend([0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xEA]); // AS_PATH seq [65002]
    attrs.extend([0x80, 14, u8::try_from(mp.len()).unwrap()]);
    attrs.extend_from_slice(&mp);
    ingress
        .process_update(UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from(attrs),
            nlri: Bytes::new(),
        })
        .await;
    assert_eq!(ingress.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&ingress, "none");
    let ingest = rib_rx
        .try_recv()
        .expect("the FlowSpec rule reaches the RIB");
    let RibUpdate::RoutesReceived {
        peer: source,
        session_id,
        ref flowspec_announced,
        ..
    } = ingest
    else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(flowspec_announced.len(), 1);
    assert_eq!(flowspec_announced[0].afi, Afi::Ipv4);
    assert_eq!(flowspec_announced[0].rule, rule);

    let (rib_tx, rib_rx_chan) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(8);
    let manager = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx_chan, query_rx, None, None, BgpMetrics::new()).run(),
    );
    register_test_source(&rib_tx, source, session_id).await;

    let mut peer_config = PeerConfig::new(65001, 65003, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::FlowSpec)];
    let mut egress = make_test_session_with_peer_config(peer_config);
    egress.peer_ip = Ipv4Addr::new(10, 0, 0, 3).into();
    egress.rib_tx = rib_tx.clone();
    egress.session_identity = SessionIdentity::primary(1);
    let (client, mut wire) = connected_stream_pair().await;
    egress.test_install_stream(client);
    let mut negotiated = negotiated_session(65003, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::FlowSpec)];
    install_test_negotiated_session(&mut egress, negotiated);
    enter_test_fsm_established(&mut egress);
    egress.publish_export_profile();
    let egress_peer = PeerId::from_addr(egress.peer_ip);
    rib_tx
        .send(RibUpdate::SetPeerExportEncoder {
            peer: egress_peer,
            session_id: 1,
            encoder: egress.export_encoder.clone(),
        })
        .await
        .unwrap();
    rib_tx
        .send(RibUpdate::PeerUp {
            supersedes: None,
            peer: egress_peer,
            session_id: 1,
            peer_asn: 65003,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 3),
            outbound_tx: egress.outbound_tx.clone(),
            export_policy: None,
            sendable_families: vec![(Afi::Ipv4, Safi::FlowSpec)],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();
    rib_tx.send(ingest).await.unwrap();
    let advertised = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let update = egress
                .outbound_rx
                .recv()
                .await
                .expect("egress outbound channel stays open");
            if !update.flowspec_announce.is_empty() {
                break update;
            }
        }
    })
    .await
    .expect("the second peer receives the FlowSpec rule");
    assert_eq!(advertised.flowspec_announce.len(), 1);
    assert_eq!(advertised.flowspec_announce[0].rule, rule);
    egress.test_drain_outbound(advertised).await;
    let raw = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let raw = read_single_raw_bgp_message(&mut wire).await;
            let mut buf = Bytes::from(raw.clone());
            if let Message::Update(update) =
                rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
                && update
                    .parse(true, false, &[])
                    .is_ok_and(|parsed| {
                        parsed.attributes.iter().any(|attr| {
                            matches!(attr, PathAttribute::MpReachNlri(mp) if mp.safi == Safi::FlowSpec)
                        })
                    })
            {
                break (raw, update);
            }
        }
    })
    .await
    .expect("the FlowSpec UPDATE reaches the second peer's wire");
    let (raw, update) = raw;
    let mut buf = Bytes::from(raw);
    let Message::Update(decoded) =
        rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
    else {
        unreachable!();
    };
    assert_eq!(
        mp_reach_next_hop_len(&decoded.path_attributes),
        0,
        "FlowSpec export keeps next-hop length 0"
    );
    let parsed = update.parse(true, false, &[]).unwrap();
    let mp = parsed
        .attributes
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        })
        .expect("FlowSpec MP_REACH_NLRI");
    assert_eq!(mp.next_hop, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    assert_eq!(mp.flowspec_announced, [rule]);
    manager.abort();
}

/// An import policy carrying `set next-hop` on a `FlowSpec` route must neither
/// store a legacy `NEXT_HOP` attribute on the RIB route nor emit one on the
/// wire when re-advertised to another neighbor.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end receive, store, and second-peer export scenario"
)]
async fn flowspec_import_set_next_hop_does_not_leak_to_stored_route_or_wire() {
    let (mut ingress, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    ingress.peer_ip = Ipv4Addr::new(10, 0, 0, 2).into();
    let (client, _server) = connected_stream_pair().await;
    ingress.test_install_stream(client);
    establish_test_session(&mut ingress, 65002).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::FlowSpec)];
    install_test_negotiated_session(&mut ingress, negotiated);
    rfc7606_drain(&mut rib_rx);

    let mut stmt = retention_statement(None, PolicyAction::Permit);
    stmt.modifications.set_next_hop = Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V4(
        Ipv4Addr::new(192, 0, 2, 9),
    )));
    ingress.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![stmt],
        default_action: PolicyAction::Deny,
    }])));

    let rule = flowspec_dest_rule(3);
    let mut nlri = Vec::new();
    rustbgpd_wire::flowspec::try_encode_flowspec_nlri(
        std::slice::from_ref(&rule),
        &mut nlri,
        Afi::Ipv4,
    )
    .unwrap();
    let mut mp = vec![0x00, 0x01, 0x85, 0x00, 0x00]; // AFI=1, SAFI=133, NH-Len=0, Reserved=0
    mp.extend_from_slice(&nlri);
    let mut attrs = vec![0x40, 1, 1, 0]; // ORIGIN = IGP
    attrs.extend([0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xEA]); // AS_PATH seq [65002]
    attrs.extend([0x80, 14, u8::try_from(mp.len()).unwrap()]);
    attrs.extend_from_slice(&mp);
    ingress
        .process_update(UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from(attrs),
            nlri: Bytes::new(),
        })
        .await;
    let ingest = rib_rx
        .try_recv()
        .expect("the FlowSpec rule reaches the RIB");
    let RibUpdate::RoutesReceived {
        peer: source,
        session_id,
        ref flowspec_announced,
        ..
    } = ingest
    else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(flowspec_announced.len(), 1);
    let stored_next_hop: Vec<_> = flowspec_announced[0]
        .attributes
        .iter()
        .filter(|attr| matches!(attr, PathAttribute::NextHop(_)))
        .cloned()
        .collect();

    let (rib_tx, rib_rx_chan) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(8);
    let manager = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx_chan, query_rx, None, None, BgpMetrics::new()).run(),
    );
    register_test_source(&rib_tx, source, session_id).await;

    let mut peer_config = PeerConfig::new(65001, 65003, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::FlowSpec)];
    let mut egress = make_test_session_with_peer_config(peer_config);
    egress.peer_ip = Ipv4Addr::new(10, 0, 0, 3).into();
    egress.rib_tx = rib_tx.clone();
    egress.session_identity = SessionIdentity::primary(1);
    let (client, mut wire) = connected_stream_pair().await;
    egress.test_install_stream(client);
    let mut negotiated = negotiated_session(65003, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::FlowSpec)];
    install_test_negotiated_session(&mut egress, negotiated);
    enter_test_fsm_established(&mut egress);
    egress.publish_export_profile();
    let egress_peer = PeerId::from_addr(egress.peer_ip);
    rib_tx
        .send(RibUpdate::SetPeerExportEncoder {
            peer: egress_peer,
            session_id: 1,
            encoder: egress.export_encoder.clone(),
        })
        .await
        .unwrap();
    rib_tx
        .send(RibUpdate::PeerUp {
            supersedes: None,
            peer: egress_peer,
            session_id: 1,
            peer_asn: 65003,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 3),
            outbound_tx: egress.outbound_tx.clone(),
            export_policy: None,
            sendable_families: vec![(Afi::Ipv4, Safi::FlowSpec)],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();
    rib_tx.send(ingest).await.unwrap();
    let advertised = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let update = egress
                .outbound_rx
                .recv()
                .await
                .expect("egress outbound channel stays open");
            if !update.flowspec_announce.is_empty() {
                break update;
            }
        }
    })
    .await
    .expect("the second peer receives the FlowSpec rule");
    egress.test_drain_outbound(advertised).await;
    let (raw, update) = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let raw = read_single_raw_bgp_message(&mut wire).await;
            let mut buf = Bytes::from(raw.clone());
            if let Message::Update(update) =
                rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
                && update
                    .parse(true, false, &[])
                    .is_ok_and(|parsed| {
                        parsed.attributes.iter().any(|attr| {
                            matches!(attr, PathAttribute::MpReachNlri(mp) if mp.safi == Safi::FlowSpec)
                        })
                    })
            {
                break (raw, update);
            }
        }
    })
    .await
    .expect("the FlowSpec UPDATE reaches the second peer's wire");
    let mut buf = Bytes::from(raw);
    let Message::Update(decoded) =
        rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
    else {
        unreachable!();
    };
    let parsed = update.parse(true, false, &[]).unwrap();
    let wire_next_hop: Vec<_> = parsed
        .attributes
        .iter()
        .filter(|attr| matches!(attr, PathAttribute::NextHop(_)))
        .cloned()
        .collect();
    let wire_nh_len = mp_reach_next_hop_len(&decoded.path_attributes);
    manager.abort();

    assert_eq!(wire_nh_len, 0, "FlowSpec export keeps next-hop length 0");
    assert!(
        wire_next_hop.is_empty(),
        "FlowSpec wire UPDATE must not carry NEXT_HOP: {wire_next_hop:?}"
    );
    assert!(
        stored_next_hop.is_empty(),
        "stored FlowSpecRoute must not carry NEXT_HOP: {stored_next_hop:?}"
    );
}

/// Encoded attribute bytes of each distinct allocation, so a per-rule copy
/// counts once per copy.
fn retained_attribute_bytes<'a>(sets: impl IntoIterator<Item = &'a Arc<AttrSet>>) -> usize {
    let mut seen = std::collections::HashSet::new();
    sets.into_iter()
        .filter(|set| seen.insert(Arc::as_ptr(set)))
        .map(|set| {
            let mut buf = Vec::new();
            rustbgpd_wire::attribute::encode_path_attributes(set, &mut buf, true, false).unwrap();
            buf.len()
        })
        .sum()
}

/// A maximum-size (65,535-byte) `FlowSpec` UPDATE with thousands of rules and a
/// large COMMUNITIES attribute stores one attribute set, shared by every rule
/// through ingest, the Adj-RIB-In and the Loc-RIB. A per-rule copy would
/// retain the COMMUNITIES attribute once per rule (about 6,500 times the
/// UPDATE's size).
#[tokio::test]
async fn flowspec_rules_from_one_max_size_update_share_one_attribute_set() {
    const MAX_UPDATE: usize = 65_535;
    const COMMUNITIES: u32 = 8_000;
    // Fill the rest of the message with 5-byte rules.
    let base = flowspec_update_with(1, COMMUNITIES).encoded_len();
    let rules = 1 + (MAX_UPDATE - base) / 5;
    let update = flowspec_update_with(rules, COMMUNITIES);
    let wire_len = update.encoded_len();
    assert!(
        wire_len <= MAX_UPDATE && wire_len > MAX_UPDATE - 5,
        "{wire_len}"
    );
    assert!(rules > 6_000, "{rules}");

    let (mut session, mut session_rx) = flowspec_test_session();
    session.process_update(update).await;
    let ingest = session_rx.try_recv().unwrap();
    let RibUpdate::RoutesReceived {
        peer,
        session_id,
        ref flowspec_announced,
        ..
    } = ingest
    else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(flowspec_announced.len(), rules);
    let shared = Arc::clone(&flowspec_announced[0].attributes);
    assert!(
        flowspec_announced
            .iter()
            .all(|route| Arc::ptr_eq(&route.attributes, &shared)),
        "every unmodified rule of one UPDATE shares one attribute set"
    );
    assert!(
        retained_attribute_bytes(flowspec_announced.iter().map(|route| &route.attributes))
            < wire_len,
        "ingest retains the attributes once, not once per rule"
    );

    let (rib_tx, rib_rx) = mpsc::channel(8);
    let (query_tx, query_rx) = mpsc::channel(8);
    let manager = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    register_test_source(&rib_tx, peer, session_id).await;
    rib_tx.send(ingest).await.unwrap();

    // The RIB stores the batch in chunks; wait until the Loc-RIB holds it.
    let selected = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let (reply, response) = oneshot::channel();
            query_tx
                .send(RibUpdate::QueryFlowSpecRoutes {
                    filter: None,
                    reply,
                })
                .await
                .unwrap();
            let rows = response.await.unwrap().routes;
            if rows.len() == rules {
                break rows;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the Loc-RIB selects every rule");
    let (reply, response) = oneshot::channel();
    query_tx
        .send(RibUpdate::QueryReceivedFlowSpecRoutes {
            peer,
            filter: None,
            reply,
        })
        .await
        .unwrap();
    let received = response.await.unwrap().routes;
    assert_eq!(received.len(), rules);

    let stored: Vec<&Arc<AttrSet>> = received
        .iter()
        .map(|row| &row.route.attributes)
        .chain(selected.iter().map(|route| &route.attributes))
        .collect();
    assert!(
        stored.iter().all(|set| Arc::ptr_eq(set, &shared)),
        "the Adj-RIB-In and Loc-RIB keep the ingest attribute set"
    );
    assert!(retained_attribute_bytes(stored) < wire_len);
    manager.abort();
}

/// Import policy that modifies some `FlowSpec` rules gives each distinct
/// modification its own set and leaves unmodified rules on the shared one.
#[tokio::test]
async fn flowspec_import_modifications_apply_per_rule() {
    const FIRST: u32 = 0xFDE9_0001; // 65001:1
    const SECOND: u32 = 0xFDE9_0002; // 65001:2
    let (mut session, mut rib_rx) = flowspec_test_session();
    // Rules 0 and 1 (10.0/16, 10.1/16) take FIRST; rule 2 (10.2/16) takes
    // SECOND; rules 3 and 4 fall through to the unmodified default permit.
    let mut first = retention_statement(
        Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 15))),
        PolicyAction::Permit,
    );
    first.ge = Some(16);
    first.le = Some(16);
    first.modifications.communities_add = vec![FIRST];
    let mut second = retention_statement(
        Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 16))),
        PolicyAction::Permit,
    );
    second.modifications.communities_add = vec![SECOND];
    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![first, second],
        default_action: PolicyAction::Permit,
    }])));
    session.process_update(flowspec_update_with(5, 4)).await;
    let RibUpdate::RoutesReceived {
        flowspec_announced, ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("expected RoutesReceived");
    };
    let rule = |index: usize| {
        flowspec_announced
            .iter()
            .find(|route| route.rule == flowspec_dest_rule(index))
            .unwrap()
    };
    let communities = |index: usize| {
        rule(index)
            .attributes
            .iter()
            .find_map(PathAttribute::communities)
            .unwrap()
            .to_vec()
    };
    let base: Vec<u32> = (0..4).map(|value| (64_512 << 16) | value).collect();
    for index in [0, 1] {
        let mut expected = base.clone();
        expected.push(FIRST);
        assert_eq!(communities(index), expected, "rule {index}");
    }
    let mut expected = base.clone();
    expected.push(SECOND);
    assert_eq!(communities(2), expected);
    for index in [3, 4] {
        assert_eq!(communities(index), base, "rule {index}");
    }
    assert!(Arc::ptr_eq(&rule(0).attributes, &rule(1).attributes));
    assert!(Arc::ptr_eq(&rule(3).attributes, &rule(4).attributes));
    for (a, b) in [(0, 2), (0, 3), (2, 3)] {
        assert!(
            !Arc::ptr_eq(&rule(a).attributes, &rule(b).attributes),
            "{a} {b}"
        );
    }
}

/// More distinct import outcomes in one UPDATE than the memo's fixed slots
/// still share one set per outcome: the rules past the slots that receive
/// the same modification share one allocation instead of one copy each.
#[tokio::test]
async fn import_outcomes_past_the_memo_slots_share_one_set_per_outcome() {
    const DISTINCT: u16 = 9;
    const RULES: usize = 200;
    const BROAD: u32 = 0xFDE9_FFFF; // 65001:65535
    let (mut session, mut rib_rx) = flowspec_test_session();
    // Rules 0..9 (10.0/16 .. 10.8/16) each take their own community, which
    // fills the memo's slots and overflows by one. Every later rule takes the
    // broad statement's single community.
    let mut entries: Vec<PolicyStatement> = (0..DISTINCT)
        .map(|index| {
            let mut statement = retention_statement(
                Some(Prefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::new(10, u8::try_from(index).unwrap(), 0, 0),
                    16,
                ))),
                PolicyAction::Permit,
            );
            statement.modifications.communities_add = vec![0xFDE9_0000 | u32::from(index)];
            statement
        })
        .collect();
    let mut broad = retention_statement(
        Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8))),
        PolicyAction::Permit,
    );
    broad.ge = Some(16);
    broad.le = Some(16);
    broad.modifications.communities_add = vec![BROAD];
    entries.push(broad);
    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Permit,
    }])));
    session
        .process_update(flowspec_update_with(RULES, 64))
        .await;
    let RibUpdate::RoutesReceived {
        flowspec_announced, ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(flowspec_announced.len(), RULES);
    let distinct: std::collections::HashSet<_> = flowspec_announced
        .iter()
        .map(|route| Arc::as_ptr(&route.attributes))
        .collect();
    assert_eq!(
        distinct.len(),
        usize::from(DISTINCT) + 1,
        "one attribute set per distinct import outcome"
    );
    let broad_set = &flowspec_announced
        .iter()
        .find(|route| route.rule == flowspec_dest_rule(usize::from(DISTINCT)))
        .unwrap()
        .attributes;
    for (index, route) in flowspec_announced.iter().enumerate() {
        let communities = route
            .attributes
            .iter()
            .find_map(PathAttribute::communities)
            .unwrap();
        if index < usize::from(DISTINCT) {
            assert_eq!(
                communities.last(),
                Some(&(0xFDE9_0000 | u32::try_from(index).unwrap()))
            );
        } else {
            assert_eq!(communities.last(), Some(&BROAD));
            assert!(Arc::ptr_eq(&route.attributes, broad_set));
        }
    }
}

/// The next-hop alignment memo has the same fixed slots. Body IPv4 routes
/// whose `next-hop self` rewrite leaves the received `NEXT_HOP` stale share
/// one aligned set per (outcome, next hop) past those slots too.
#[tokio::test]
async fn aligned_next_hops_past_the_memo_slots_share_one_set_per_outcome() {
    const DISTINCT: u8 = 9;
    const ROUTES: u8 = 60;
    const BROAD: u32 = 0xFDE9_FFFF; // 65001:65535
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let prefix = |octet: u8| Ipv4Prefix::new(Ipv4Addr::new(203, 0, octet, 0), 24);
    let next_hop_self = |statement: &mut PolicyStatement, community: u32| {
        statement.modifications.communities_add = vec![community];
        statement.modifications.set_next_hop = Some(rustbgpd_policy::NextHopAction::Self_);
    };
    // Routes 0..9 each take their own community, filling the alignment
    // slots and overflowing by one; every later route takes the broad term.
    let mut entries: Vec<PolicyStatement> = (0..DISTINCT)
        .map(|octet| {
            let mut statement =
                retention_statement(Some(Prefix::V4(prefix(octet))), PolicyAction::Permit);
            next_hop_self(&mut statement, 0xFDE9_0000 | u32::from(octet));
            statement
        })
        .collect();
    let mut broad = retention_statement(
        Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 0, 0), 16))),
        PolicyAction::Permit,
    );
    broad.ge = Some(24);
    broad.le = Some(24);
    next_hop_self(&mut broad, BROAD);
    entries.push(broad);
    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Deny,
    }])));
    let nlri: Vec<Ipv4NlriEntry> = (0..ROUTES)
        .map(|octet| Ipv4NlriEntry {
            path_id: 0,
            prefix: prefix(octet),
        })
        .collect();
    let update = UpdateMessage::build(
        &nlri,
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), usize::from(ROUTES));
    let local = session.config.peer.local_router_id;
    for route in &announced {
        assert_eq!(route.next_hop, IpAddr::V4(local));
        assert!(
            route
                .attributes
                .iter()
                .any(|attr| matches!(attr, PathAttribute::NextHop(hop) if *hop == local)),
            "the stored NEXT_HOP follows the resolved next hop"
        );
    }
    let distinct: std::collections::HashSet<_> = announced
        .iter()
        .map(|route| Arc::as_ptr(&route.attributes))
        .collect();
    assert_eq!(
        distinct.len(),
        usize::from(DISTINCT) + 1,
        "one aligned set per distinct import outcome"
    );
}

async fn rr_client(
    tx: &mpsc::Sender<RibUpdate>,
    address: Ipv4Addr,
    session_id: u64,
    identifier: Ipv4Addr,
    add_path: bool,
) -> (PeerSession, TcpStream) {
    rr_client_after(tx, address, session_id, identifier, add_path, None).await
}

async fn rr_client_after(
    tx: &mpsc::Sender<RibUpdate>,
    address: Ipv4Addr,
    session_id: u64,
    identifier: Ipv4Addr,
    add_path: bool,
    prior: Option<&PeerSession>,
) -> (PeerSession, TcpStream) {
    // The FSM negotiates from the configuration it was built with.
    let mut client = if add_path {
        let mut peer = PeerConfig::new(65001, 65001, Ipv4Addr::new(10, 0, 0, 1));
        peer.families = vec![(Afi::Ipv4, Safi::Unicast)];
        peer.add_path_send = true;
        peer.add_path_send_max = 2;
        make_test_session_with_peer_config(peer)
    } else {
        make_test_session_with_rib(65001, 65001).0
    };
    if let Some(prior) = prior {
        let retained = prior
            .gr_retained_connection
            .get()
            .expect("GR retained the previous connection");
        client.gr_retained_connection.set(Some(retained));
    }
    client.peer_ip = address.into();
    client.rib_tx = tx.clone();
    client.session_identity = SessionIdentity::primary(session_id);
    client.config.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 1));
    client.config.route_reflector_client = true;
    client.config.peer.graceful_restart = true;
    let (socket, remote) = connected_stream_pair().await;
    client.test_install_stream(socket);
    let mut open = notification_gr_open(false);
    open.my_as = 65001;
    open.bgp_identifier = identifier;
    for capability in &mut open.capabilities {
        match capability {
            Capability::FourOctetAs { asn } => *asn = 65001,
            Capability::GracefulRestart {
                restart_state,
                families,
                ..
            } => {
                *restart_state = session_id == 2;
                families[0].forwarding_preserved = *restart_state || prior.is_some();
            }
            _ => {}
        }
    }
    if add_path {
        open.capabilities
            .push(Capability::AddPath(vec![rustbgpd_wire::AddPathFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                send_receive: AddPathMode::Receive,
            }]));
    }
    client.drive_fsm(Event::ManualStart).await;
    client.drive_fsm(Event::OpenReceived(open)).await;
    client.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(client.fsm.state(), SessionState::Established);
    assert_eq!(
        client
            .publish_export_profile()
            .add_path_send((Afi::Ipv4, Safi::Unicast)),
        add_path
    );
    (client, remote)
}

async fn selected_source_row(tx: &mpsc::Sender<RibUpdate>) -> Route {
    let (reply, done) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: tokio::time::Instant::now() + Duration::from_secs(3),
        reply,
    })
    .await
    .unwrap();
    let [row]: [Route; 1] = done.await.unwrap().try_into().expect("one retained prefix");
    row
}

async fn reflected_wire_ids(
    sink: &mut PeerSession,
    wire: &mut TcpStream,
    add_path: bool,
) -> Vec<Ipv4Addr> {
    let mut ids = Vec::new();
    while let Ok(update) = sink.outbound_rx.try_recv() {
        assert!(
            update.unicast_withdrawals().next().is_none(),
            "retained route was withdrawn"
        );
        if update.announce.is_empty() {
            continue;
        }
        assert_eq!(update.announce.len(), 1);
        sink.send_route_update(update);
        let parsed = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Message::Update(frame) = read_single_bgp_message(wire).await {
                    break frame.parse(true, add_path, &[]).unwrap();
                }
            }
        })
        .await
        .expect("reflected UPDATE on writer socket");
        let [entry] = parsed.announced[..] else {
            panic!("one reflected NLRI: {:?}", parsed.announced);
        };
        assert_eq!(
            entry.prefix,
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)
        );
        if !add_path {
            assert_eq!(entry.path_id, 0);
        }
        let actual = parsed
            .attributes
            .iter()
            .filter_map(|attr| match attr {
                PathAttribute::OriginatorId(id) => Some(*id),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(actual.len(), 1, "one ORIGINATOR_ID on the wire");
        ids.push(actual[0]);
    }
    ids
}

async fn update_group(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> String {
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::QueryPeerUpdateGroup { peer, reply })
        .await
        .unwrap();
    result.await.unwrap()
}

fn assert_receiver_group(group: &str, private: bool, add_path: bool) {
    if add_path {
        assert_eq!(group, "add_path_send");
    } else if private {
        assert_eq!(group, "slow_peer");
    } else {
        assert!(group.starts_with("group:"), "{group}");
    }
}

async fn reconnect_reflected_source(private: bool, add_path: bool) {
    let old = Ipv4Addr::new(192, 0, 2, 10);
    let new = Ipv4Addr::new(192, 0, 2, 11);
    for carried in [None, Some(Ipv4Addr::new(192, 0, 2, 99))] {
        let (tx, rx) = mpsc::channel(64);
        let (_qtx, qrx) = mpsc::channel(8);
        let manager = rustbgpd_rib::RibManager::new(
            rx,
            qrx,
            None,
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            BgpMetrics::new(),
        );
        let task = tokio::spawn(manager.run());
        let sink_addr = Ipv4Addr::new(10, 0, 0, 3);
        let (mut sink, mut wire) = rr_client(&tx, sink_addr, 7, sink_addr, add_path).await;
        let peer = sink.rib_peer();
        if private {
            tx.send(RibUpdate::PeerSlowState {
                peer,
                session_id: 7,
                slow: true,
            })
            .await
            .unwrap();
        }
        assert_receiver_group(&update_group(&tx, peer).await, private, add_path);

        let source_addr = Ipv4Addr::new(10, 0, 0, 2);
        let announce = || {
            rr_attribute_update(
                65001,
                carried
                    .into_iter()
                    .map(PathAttribute::OriginatorId)
                    .collect(),
            )
        };
        let (mut first, _source_wire) = rr_client(&tx, source_addr, 1, old, false).await;
        first.process_update(announce()).await;
        assert_eq!(selected_source_row(&tx).await.peer_router_id, old);
        assert_eq!(
            reflected_wire_ids(&mut sink, &mut wire, add_path).await,
            [carried.unwrap_or(old)]
        );

        first.drive_fsm(Event::TcpConnectionFails).await;
        assert!(
            selected_source_row(&tx).await.is_stale,
            "GR retained the original row"
        );
        let (mut second, _replacement_wire) = rr_client(&tx, source_addr, 2, new, false).await;
        assert!(
            selected_source_row(&tx).await.is_stale,
            "replacement OPEN retained the original row"
        );
        assert!(
            reflected_wire_ids(&mut sink, &mut wire, add_path)
                .await
                .iter()
                .all(|id| *id == carried.unwrap_or(old))
        );

        second.process_update(announce()).await;
        let current = selected_source_row(&tx).await;
        assert!(!current.is_stale);
        assert_eq!(current.peer_router_id, new);
        let ids = reflected_wire_ids(&mut sink, &mut wire, add_path).await;
        if let Some(existing) = carried {
            assert!(
                ids.is_empty(),
                "the received ORIGINATOR_ID {existing} is unchanged on the wire: {ids:?}"
            );
        } else {
            assert_eq!(ids, [new], "the receiver must learn its new ORIGINATOR_ID");
        }
        second.process_update(announce()).await;
        assert_eq!(selected_source_row(&tx).await.peer_router_id, new);
        assert!(
            reflected_wire_ids(&mut sink, &mut wire, add_path)
                .await
                .is_empty(),
            "unchanged source identity enqueued a duplicate UPDATE"
        );
        let late_addr = Ipv4Addr::new(10, 0, 0, 4);
        let (mut late, mut late_wire) = rr_client(&tx, late_addr, 8, late_addr, add_path).await;
        assert_receiver_group(&update_group(&tx, late.rib_peer()).await, false, add_path);
        assert_eq!(
            reflected_wire_ids(&mut late, &mut late_wire, add_path).await,
            [carried.unwrap_or(new)],
            "initial replay must use the current ORIGINATOR_ID"
        );
        task.abort();
    }
}

#[derive(Clone, Copy, Debug)]
enum ReplayOutcome {
    InvalidOrigin,
    ImportDeny,
    ImportDenyWithoutRestartBit,
    Otc,
    Withdraw,
}

async fn check_rejected_gr_replay(outcome: ReplayOutcome) {
    let (tx, rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(4);
    let manager = rustbgpd_rib::RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
    let task = tokio::spawn(manager.run());
    let addr = Ipv4Addr::new(10, 0, 0, 2);
    let announce = || rr_attribute_update(65001, vec![]);
    let (mut first, _first_wire) = rr_client(&tx, addr, 1, addr, false).await;
    first.process_update(announce()).await;
    assert!(!selected_source_row(&tx).await.is_stale);
    first.drive_fsm(Event::TcpConnectionFails).await;
    let (mut second, _second_wire) =
        if matches!(outcome, ReplayOutcome::ImportDenyWithoutRestartBit) {
            rr_client_after(&tx, addr, 3, addr, false, Some(&first)).await
        } else {
            rr_client(&tx, addr, 2, addr, false).await
        };
    let retained = selected_source_row(&tx).await;
    assert!(retained.is_stale);
    assert!(!second.has_accepted_identity(retained.prefix));
    match outcome {
        ReplayOutcome::InvalidOrigin => {
            // Exercise the session's RFC 7606 disposition, independently of
            // the wire decoder's tests for a malformed ORIGIN.
            let frame = announce();
            let mut parsed = frame.parse(true, false, &[]).unwrap();
            parsed
                .attributes
                .retain(|a| !matches!(a, PathAttribute::Origin(_)));
            let decoded = rustbgpd_wire::RevisedParsedUpdate::new(
                parsed,
                vec![rustbgpd_wire::MalformedAttribute {
                    type_code: rustbgpd_wire::constants::attr_type::ORIGIN,
                    disposition: rustbgpd_wire::ErrorDisposition::TreatAsWithdraw,
                    error: rustbgpd_wire::DecodeError::UpdateAttributeError {
                        subcode: rustbgpd_wire::notification::update_subcode::INVALID_ORIGIN,
                        data: vec![],
                        detail: "invalid ORIGIN".to_string(),
                    },
                }],
                0,
            );
            second
                .process_decoded_update(Some(&frame), decoded, vec![], false, None)
                .await;
        }
        ReplayOutcome::ImportDeny | ReplayOutcome::ImportDenyWithoutRestartBit => {
            second.install_import_policy(Some(PolicyChain::new(vec![Policy {
                entries: vec![],
                default_action: PolicyAction::Deny,
            }])));
            second.process_update(announce()).await;
        }
        ReplayOutcome::Otc => {
            second.config.peer.local_role = Some(rustbgpd_wire::BgpRole::Provider);
            second
                .process_update(rr_attribute_update(
                    65001,
                    vec![PathAttribute::OnlyToCustomer(65001)],
                ))
                .await;
        }
        ReplayOutcome::Withdraw => {
            let Prefix::V4(prefix) = retained.prefix else {
                unreachable!()
            };
            second.process_update(ipv4_withdraw(prefix, 0, false)).await;
        }
    }
    assert!(second.received_eor_families.is_empty());
    assert_eq!(second.fsm.state(), SessionState::Established);
    let (reply, done) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: tokio::time::Instant::now() + Duration::from_secs(3),
        reply,
    })
    .await
    .unwrap();
    assert!(
        done.await.unwrap().is_empty(),
        "{outcome:?}: stale route still selected before EoR"
    );
    task.abort();
}

#[tokio::test]
async fn gr_replay_retained_connection_with_clear_r_bit_withdraws_denied_route() {
    Box::pin(check_rejected_gr_replay(
        ReplayOutcome::ImportDenyWithoutRestartBit,
    ))
    .await;
}

#[tokio::test]
async fn gr_replay_llgr_only_family_stops_withdrawing_unknown_keys_at_its_eor() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.graceful_restart = true;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_llgr_capable = true;
    negotiated.peer_restart_state = true;
    negotiated.peer_llgr_families.push(LlgrFamily {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        forwarding_preserved: false,
        stale_time: 360,
    });
    install_test_negotiated_session(&mut session, negotiated);
    enter_test_fsm_established(&mut session);
    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }])));
    session
        .received_eor_families
        .insert((Afi::Ipv6, Safi::Unicast));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let other = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let mut mixed = ipv4_announce(prefix, 0, false);
    let mut nlri = Vec::new();
    rustbgpd_wire::nlri::encode_nlri(&[prefix, other, other], &mut nlri);
    mixed.nlri = nlri.into();
    mixed.withdrawn_routes = ipv4_withdraw(prefix, 0, false).withdrawn_routes;
    session.process_update(mixed).await;
    let RibUpdate::RoutesReceived { withdrawn, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected withdrawals on the pre-EoR family");
    };
    assert_eq!(withdrawn, [(Prefix::V4(prefix), 0), (Prefix::V4(other), 0)]);
    assert_eq!(session.known_unicast_v4, 0);
    session
        .process_update(UpdateMessage::build(
            &[],
            &[],
            &[],
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::EndOfRib {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            ..
        })
    ));
    session.process_update(ipv4_announce(other, 0, false)).await;
    assert!(matches!(
        rib_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn gr_replay_invalid_origin_removes_stale_route() {
    Box::pin(check_rejected_gr_replay(ReplayOutcome::InvalidOrigin)).await;
}

#[tokio::test]
async fn gr_replay_import_deny_removes_stale_route() {
    Box::pin(check_rejected_gr_replay(ReplayOutcome::ImportDeny)).await;
}

#[tokio::test]
async fn gr_replay_otc_reject_removes_stale_route() {
    Box::pin(check_rejected_gr_replay(ReplayOutcome::Otc)).await;
}

#[tokio::test]
async fn gr_replay_explicit_withdraw_removes_stale_route() {
    Box::pin(check_rejected_gr_replay(ReplayOutcome::Withdraw)).await;
}

#[tokio::test]
async fn installed_group_reflects_current_source_identifier_on_wire() {
    Box::pin(reconnect_reflected_source(false, false)).await;
}

#[tokio::test]
async fn private_peer_reflects_current_source_identifier_on_wire() {
    Box::pin(reconnect_reflected_source(true, false)).await;
}

/// Add-Path send peers stay private and stage through the multipath path.
#[tokio::test]
async fn add_path_peer_reflects_current_source_identifier_on_wire() {
    Box::pin(reconnect_reflected_source(false, true)).await;
}

async fn ebgp_sink(
    tx: &mpsc::Sender<RibUpdate>,
    address: Ipv4Addr,
    session_id: u64,
) -> (PeerSession, TcpStream) {
    let (mut sink, _unused) = make_test_session_with_rib(65001, 65002);
    sink.peer_ip = address.into();
    sink.rib_tx = tx.clone();
    sink.session_identity = SessionIdentity::primary(session_id);
    sink.config.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 1));
    let (socket, remote) = connected_stream_pair().await;
    sink.test_install_stream(socket);
    let mut open = notification_gr_open(false);
    open.bgp_identifier = address;
    sink.drive_fsm(Event::ManualStart).await;
    sink.drive_fsm(Event::OpenReceived(open)).await;
    sink.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(sink.fsm.state(), SessionState::Established);
    (sink, remote)
}

async fn ebgp_wire_announcements(sink: &mut PeerSession, wire: &mut TcpStream) -> usize {
    let mut announced = 0;
    while let Ok(update) = sink.outbound_rx.try_recv() {
        if update.announce.is_empty() {
            continue;
        }
        sink.send_route_update(update);
        let parsed = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Message::Update(frame) = read_single_bgp_message(wire).await {
                    break frame.parse(true, false, &[]).unwrap();
                }
            }
        })
        .await
        .expect("UPDATE on eBGP writer socket");
        assert!(
            !parsed.attributes.iter().any(|attr| matches!(
                attr,
                PathAttribute::OriginatorId(_) | PathAttribute::ClusterList(_)
            )),
            "eBGP export carries no reflector attributes"
        );
        announced += parsed.announced.len();
    }
    announced
}

async fn ebgp_receiver_source_identifier(private: bool) {
    let old = Ipv4Addr::new(192, 0, 2, 10);
    let new = Ipv4Addr::new(192, 0, 2, 11);
    let (tx, rx) = mpsc::channel(64);
    let (_qtx, qrx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(
        rx,
        qrx,
        None,
        Some(Ipv4Addr::new(10, 0, 0, 1)),
        BgpMetrics::new(),
    );
    let task = tokio::spawn(manager.run());
    let sink_addr = Ipv4Addr::new(10, 0, 0, 5);
    let (mut sink, mut wire) = ebgp_sink(&tx, sink_addr, 7).await;
    let peer = sink.rib_peer();
    if private {
        tx.send(RibUpdate::PeerSlowState {
            peer,
            session_id: 7,
            slow: true,
        })
        .await
        .unwrap();
    }
    let group = update_group(&tx, peer).await;
    if private {
        assert_eq!(group, "slow_peer");
    } else {
        assert!(group.starts_with("group:"), "{group}");
    }
    let source_addr = Ipv4Addr::new(10, 0, 0, 2);
    let announce = || rr_attribute_update(65001, vec![]);
    let (mut first, _w1) = rr_client(&tx, source_addr, 1, old, false).await;
    first.process_update(announce()).await;
    assert_eq!(selected_source_row(&tx).await.peer_router_id, old);
    assert_eq!(ebgp_wire_announcements(&mut sink, &mut wire).await, 1);
    first.drive_fsm(Event::TcpConnectionFails).await;
    assert!(selected_source_row(&tx).await.is_stale);
    let (mut second, _w2) = rr_client(&tx, source_addr, 2, new, false).await;
    let _ = ebgp_wire_announcements(&mut sink, &mut wire).await;
    second.process_update(announce()).await;
    let current = selected_source_row(&tx).await;
    assert!(!current.is_stale);
    assert_eq!(current.peer_router_id, new);
    assert_eq!(
        ebgp_wire_announcements(&mut sink, &mut wire).await,
        0,
        "a source identifier change must not re-send an identical eBGP UPDATE"
    );
    task.abort();
}

#[tokio::test]
async fn grouped_ebgp_receiver_ignores_source_identifier_change() {
    Box::pin(ebgp_receiver_source_identifier(false)).await;
}

#[tokio::test]
async fn private_ebgp_receiver_ignores_source_identifier_change() {
    Box::pin(ebgp_receiver_source_identifier(true)).await;
}

fn bundle_test_v4_nlri() -> [Ipv4NlriEntry; 2] {
    [
        Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32),
        },
        Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32),
        },
    ]
}

fn bundle_test_v6_mp_reach() -> PathAttribute {
    PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
        Afi::Ipv6,
        "2001:db8::2".parse().unwrap(),
        vec![
            NlriEntry {
                path_id: 0,
                prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48)),
            },
            NlriEntry {
                path_id: 0,
                prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:2::".parse().unwrap(), 48)),
            },
        ],
    )))
}

#[tokio::test]
async fn route_attr_bundle_builds_only_used_forms_per_update() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));

    let v4_nlri = bundle_test_v4_nlri();
    let v4_attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
    ];

    // 1. Body-NLRI UPDATE: constructs only `unicast` (1) and shares the Arc across routes.
    let body_update =
        UpdateMessage::build(&v4_nlri, &[], &v4_attrs, true, false, Ipv4UnicastMode::Body);
    inbound::reset_route_attr_bundle_constructions();
    session.process_update(body_update).await;
    assert_eq!(inbound::route_attr_bundle_constructions(), 1);
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 2);
    assert!(Arc::ptr_eq(
        &announced[0].attributes,
        &announced[1].attributes
    ));

    // 2. MP-only UPDATE: constructs only `mp_unicast` (1) and shares the Arc across routes.
    let mp_reach = bundle_test_v6_mp_reach();
    let mp_attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        mp_reach.clone(),
    ];
    let mp_update = UpdateMessage::build(&[], &[], &mp_attrs, true, false, Ipv4UnicastMode::Body);
    inbound::reset_route_attr_bundle_constructions();
    session.process_update(mp_update).await;
    assert_eq!(inbound::route_attr_bundle_constructions(), 1);
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 2);
    assert!(Arc::ptr_eq(
        &announced[0].attributes,
        &announced[1].attributes
    ));

    // 3. Mixed body + MP UPDATE: constructs one AttrSet per form read (2).
    let mut mixed_attrs = v4_attrs;
    mixed_attrs.push(mp_reach);
    let mixed_update = UpdateMessage::build(
        &v4_nlri,
        &[],
        &mixed_attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    inbound::reset_route_attr_bundle_constructions();
    session.process_update(mixed_update).await;
    assert_eq!(inbound::route_attr_bundle_constructions(), 2);
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 4);
}

#[tokio::test]
async fn route_attr_bundle_builds_zero_forms_for_withdraw_only_update() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));

    let withdraw_update = UpdateMessage::build(
        &[],
        &bundle_test_v4_nlri(),
        &[PathAttribute::MpUnreachNlri(Box::new(
            MpUnreachNlri::unicast(
                Afi::Ipv6,
                vec![NlriEntry {
                    path_id: 0,
                    prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48)),
                }],
            ),
        ))],
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    inbound::reset_route_attr_bundle_constructions();
    session.process_update(withdraw_update).await;
    assert_eq!(
        inbound::route_attr_bundle_constructions(),
        0,
        "withdraw-only UPDATE must build zero AttrSets"
    );
    let RibUpdate::RoutesReceived { withdrawn, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(withdrawn.len(), 3);
}

#[tokio::test]
async fn rr_loop_reject_reason_clears_on_clean_replacement() {
    let cluster_id = Ipv4Addr::new(10, 0, 0, 9);
    for cluster_loop in [false, true] {
        let (mut s, _rx) = make_test_session_with_rib(65001, 65001);
        s.config.cluster_id = Some(cluster_id);
        s.negotiated = Some(Arc::new(negotiated_session(65001, false)));
        let loop_attr = if cluster_loop {
            PathAttribute::ClusterList(vec![cluster_id])
        } else {
            PathAttribute::OriginatorId(s.config.peer.local_router_id)
        };
        s.process_update(rr_attribute_update(65001, vec![loop_attr]))
            .await;
        let rejected = s.rejected_routes.snapshot();
        assert_eq!(rejected.len(), 1);
        assert_eq!(
            rejected[0].1.reason,
            rustbgpd_telemetry::reason_labels::ImportRejectReason::RrLoop
        );
        s.process_update(rr_attribute_update(65001, vec![])).await;
        assert!(s.rejected_routes.is_empty());
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one session, RIB, destination and two discard controls"
)]
#[tokio::test]
async fn discarded_large_community_does_not_suppress_route_server_control() {
    let (mut source, mut source_updates) = make_test_session_with_rib(65001, 65002);
    source.config.route_server_client = true;
    source.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let (rib_tx, rib_rx) = mpsc::channel(32);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let target = PeerId::from_ipv4(Ipv4Addr::new(10, 0, 0, 3));
    let (tx, mut target_updates) = mpsc::channel(32);
    let mut sink = make_test_session(65001, 65003);
    sink.peer_ip = Ipv4Addr::new(10, 0, 0, 3).into();
    sink.config.route_server_client = true;
    sink.test_set_export_local_addr(Some(Ipv4Addr::new(10, 0, 0, 1).into()));
    install_test_negotiated_session(&mut sink, negotiated_session(65003, false));
    sink.publish_export_profile();
    rib_tx
        .send(RibUpdate::SetPeerExportEncoder {
            peer: target,
            session_id: 0,
            encoder: sink.export_encoder.clone(),
        })
        .await
        .unwrap();
    rib_tx
        .send(RibUpdate::SetPeerRsControl {
            peer: target,
            session_id: 0,
            rs_control_asn: Some(65001),
        })
        .await
        .unwrap();
    rib_tx
        .send(RibUpdate::PeerUp {
            supersedes: None,
            peer: target,
            session_id: 0,
            peer_asn: 65003,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 3),
            outbound_tx: tx,
            export_policy: None,
            sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();
    let _ = target_updates.recv().await.unwrap();
    register_test_source(&rib_tx, source.rib_peer(), source.session_identity.id).await;

    for discard in [true, false] {
        source.config.discard_path_attributes = if discard {
            Arc::from([32])
        } else {
            Arc::from([])
        };
        source
            .process_update(rr_attribute_update(
                65002,
                vec![PathAttribute::LargeCommunities(vec![
                    rustbgpd_wire::LargeCommunity::new(65001, 0, 65003),
                ])],
            ))
            .await;
        let msg = source_updates.try_recv().unwrap();
        let RibUpdate::RoutesReceived { announced, .. } = &msg else {
            panic!()
        };
        assert_eq!(announced[0].large_communities().is_empty(), discard);
        let prefix = announced[0].prefix;
        rib_tx.send(msg).await.unwrap();
        let (reply, ans) = oneshot::channel();
        rib_tx
            .send(RibUpdate::ExplainAdvertisedRoute {
                peer: target,
                prefix,
                rd: None,
                labeled: false,
                source: None,
                reply,
            })
            .await
            .unwrap();
        let view = ans.await.unwrap().unwrap();
        let gates = &view.gates;
        assert_eq!(view.already_advertised, discard, "{gates:?}");
        let sent = tokio::time::timeout(Duration::from_secs(3), target_updates.recv())
            .await
            .unwrap()
            .unwrap();
        if discard {
            assert_eq!(sent.announce.len(), 1);
            assert_eq!(sent.announce[0].large_communities(), []);
        } else {
            assert_eq!(sent.unicast_withdrawals().count(), 1);
        }
    }
    actor.abort();
}
