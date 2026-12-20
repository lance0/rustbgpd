//! Exercise the registration's native export encoder and read only the
//! decoded output. No refusal keys are seeded into the RIB.
use super::*;
use rustbgpd_rib::ExportPolicyCohortOutcome::{self, Committed, RequiresAuthoritativePerPeerApply};

fn adjusted_policy(tag: u32) -> PolicyChain {
    let entries = [0, 1]
        .map(|i| {
            let mut st = retention_statement(Some(Prefix::V4(v4_prefix(i))), PolicyAction::Permit);
            st.modifications.communities_add.push(tag);
            if i == 0 || tag == OLD {
                st.modifications.set_next_hop =
                    Some(rustbgpd_policy::NextHopAction::Specific(SOURCE.into()));
            }
            st
        })
        .into();
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Deny,
    }])
}

async fn assert_phase(
    primary: &mpsc::Sender<RibUpdate>,
    members: &mut [Member; 2],
    states: &mut [BTreeSet<Ipv4Prefix>; 2],
    announced: &[u8],
    withdrawn: &[u8],
    tag: u32,
    inventory: &[u8],
) {
    for (member, state) in members.iter_mut().zip(states) {
        let (reply, response) = oneshot::channel();
        primary
            .send(RibUpdate::QueryAdvertisedCount {
                peer: PeerId::from_addr(member.session.peer_ip),
                reply,
            })
            .await
            .unwrap();
        assert_eq!(response.await.unwrap(), inventory.len());
        let delta = member.read_delta().await;
        assert_eq!(
            delta.announce.keys().copied().collect::<BTreeSet<_>>(),
            announced.iter().copied().map(v4_prefix).collect()
        );
        assert_eq!(
            delta.withdraw,
            withdrawn.iter().copied().map(v4_prefix).collect()
        );
        for prefix in &delta.withdraw {
            assert!(
                state.remove(prefix),
                "withdrew a prefix absent from this receiver"
            );
        }
        state.extend(delta.announce.keys().copied());
        assert_eq!(*state, inventory.iter().copied().map(v4_prefix).collect());
        for attrs in delta.announce.values() {
            assert_eq!(attrs.len(), 4, "unexpected decoded attributes: {attrs:?}");
            assert!(attrs.contains(&PathAttribute::Origin(Origin::Igp)));
            assert!(attrs.contains(&PathAttribute::NextHop(SOURCE)));
            assert!(attrs.contains(&PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65009])],
            })));
            assert!(attrs.contains(&PathAttribute::Communities(vec![tag])));
        }
    }
}

async fn send_input(primary: &mpsc::Sender<RibUpdate>, announced: Vec<Route>, withdraw: bool) {
    primary
        .send(RibUpdate::RoutesReceived {
            peer: PeerId::from_ipv4(SOURCE),
            session_id: 0,
            announced,
            withdrawn: if withdraw {
                vec![(Prefix::V4(v4_prefix(0)), 0)]
            } else {
                vec![]
            },
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
}

async fn change_policy(
    primary: &mpsc::Sender<RibUpdate>,
    peers: [PeerId; 2],
    restore: bool,
    clean: Option<ExportPolicyCohortOutcome>,
) {
    let previous = group(primary, peers[0]).await.unwrap();
    assert!(previous.starts_with("group:"));
    assert_eq!(group(primary, peers[1]).await.unwrap(), previous);
    let next = if restore {
        policy(OLD)
    } else {
        adjusted_policy(NEW)
    };
    let replacements: Vec<_> = peers
        .map(|peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(next.clone()),
        })
        .into();
    if let Some(expected) = &clean {
        let (reply, result) = oneshot::channel();
        primary
            .try_send(RibUpdate::ReplacePeerExportPolicies {
                preparation: None,
                replacements: replacements.clone(),
                reply,
            })
            .unwrap();
        assert_eq!(&result.await.unwrap().unwrap(), expected);
    }
    if clean != Some(Committed) {
        if restore {
            let (reply, response) = oneshot::channel();
            primary
                .send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                })
                .await
                .unwrap();
            assert_eq!(
                response.await.unwrap().unwrap(),
                [peers[1], peers[0]].map(|peer| PeerExportPolicyRestoreReceipt::Restored {
                    original_matched: false,
                    peer
                })
            );
        } else {
            let (reply, response) = oneshot::channel();
            primary
                .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                })
                .await
                .unwrap();
            assert_eq!(response.await.unwrap().unwrap(), []);
        }
    }
    let destination = group(primary, peers[0]).await.unwrap();
    assert_ne!(destination, previous);
    assert_eq!(group(primary, peers[1]).await.unwrap(), destination);
}

#[test]
fn native_refusal_then_reload_withdraw_and_restore_has_exact_receiver_deltas() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let events = super::super::super::notification::capture_session_logs(|| {
        runtime.block_on(exercise_receiver_history());
    });
    let batches: Vec<_> = events
        .iter()
        .filter(|e| e.contains_key("shared_members"))
        .collect();
    assert_eq!(
        batches.len(),
        2,
        "apply and restore batch receipts: {events:?}"
    );
    for batch in batches {
        for (field, expected) in [
            ("shared_members", "2"),
            ("emits_attempted", "2"),
            ("emits_succeeded", "2"),
            ("emits_degraded", "0"),
            ("lagging_members", "0"),
        ] {
            assert_eq!(batch[field], expected, "{field} in batch {batch:?}");
        }
    }
}

async fn exercise_receiver_history() {
    let (primary, rx) = mpsc::channel(64);
    let (query, queries) = mpsc::channel(8);
    let metrics = BgpMetrics::new();
    let actor =
        tokio::spawn(rustbgpd_rib::RibManager::new(rx, queries, None, None, metrics.clone()).run());
    let mut members = [
        Member::register_with_role(&primary, 2, true).await,
        Member::register_with_role(&primary, 3, true).await,
    ];
    let mut states = [BTreeSet::new(), BTreeSet::new()];
    let peers = members
        .each_ref()
        .map(|member| PeerId::from_addr(member.session.peer_ip));
    register_test_source(&primary, PeerId::from_ipv4(SOURCE), 0).await;
    let mut route = make_sourced_route(SOURCE, v4_prefix(0), 65009);
    route.next_hop = "2001:db8::9".parse().unwrap();
    let attrs = route
        .attributes
        .iter()
        .filter(|attr| !matches!(attr, PathAttribute::NextHop(_)))
        .cloned()
        .collect();
    route.attributes = AttrSet::new(attrs);
    send_input(
        &primary,
        vec![route, make_sourced_route(SOURCE, v4_prefix(1), 65009)],
        false,
    )
    .await;
    assert_phase(&primary, &mut members, &mut states, &[1], &[], OLD, &[1]).await;
    let counters = counter_samples(&metrics, "bgp_exact_export_rejections_total");
    for peer in peers {
        let peer = peer.addr().to_string();
        assert!(
            counters.iter().any(|(labels, count)| {
                labels["peer"] == peer
                    && labels["family"] == "ipv4_unicast"
                    && labels["reason"] == "ipv4_requires_extended_next_hop"
                    && (*count - 1.0).abs() < f64::EPSILON
            }),
            "{peer}: missing native refusal: {counters:?}"
        );
    }
    change_policy(&primary, peers, false, None).await;
    assert_phase(
        &primary,
        &mut members,
        &mut states,
        &[0, 1],
        &[],
        NEW,
        &[0, 1],
    )
    .await;
    send_input(&primary, vec![], true).await;
    assert_phase(&primary, &mut members, &mut states, &[], &[0], NEW, &[1]).await;
    change_policy(&primary, peers, true, None).await;
    assert_phase(&primary, &mut members, &mut states, &[1], &[], OLD, &[1]).await;
    drop((primary, query, members));
    actor.await.unwrap();
}

async fn deny_and_retag(tx: &mpsc::Sender<RibUpdate>, peers: [PeerId; 2], tag: u32) {
    let target = policy(tag);
    let replacements = peers
        .map(|peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(target.clone()),
        })
        .into();
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer: peers[0],
        export_policy: Some(target),
        reply,
    })
    .await
    .unwrap();
    result.await.unwrap().unwrap();
    if tag == NEW {
        let (reply, result) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        })
        .await
        .unwrap();
        assert_eq!(result.await.unwrap().unwrap(), []);
    } else {
        let (reply, result) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements,
            reply,
        })
        .await
        .unwrap();
        assert_eq!(
            result.await.unwrap().unwrap(),
            rustbgpd_rib::ExportPolicyCohortOutcome::Committed
        );
    }
}

fn clean_fallbacks(metrics: &BgpMetrics, cause: &str) -> f64 {
    crate::session::tests::rib_park::counter(
        metrics,
        "bgp_rib_paced_fallback_total",
        &[("job", "clean_transition"), ("cause", cause)],
    )
}

fn extended_route(asn: u32) -> Route {
    let mut key = make_sourced_route(SOURCE, v4_prefix(1), asn);
    key.next_hop = "2001:db8::9".parse().unwrap();
    AttrSet::edit(&mut key.attributes, |attrs| {
        attrs.retain(|a| !matches!(a, PathAttribute::NextHop(_)));
    });
    key
}

async fn re_permit_extended_route(
    tx: &mpsc::Sender<RibUpdate>,
    members: &mut [Member; 2],
    peers: [PeerId; 2],
    metrics: &BgpMetrics,
    both_capable: bool,
) {
    let rejections = || {
        crate::session::tests::rib_park::counter(
            metrics,
            "bgp_exact_export_rejections_total",
            &[
                ("peer", &peers[1].addr().to_string()),
                ("reason", "ipv4_requires_extended_next_hop"),
            ],
        )
    };
    let before = rejections();
    // Only an incompatible receiver forces handoff. The probe must use
    // the current path, not the refusal recorded before the denial.
    let expected = if both_capable {
        Committed
    } else {
        RequiresAuthoritativePerPeerApply {
            prepared_batch: None,
        }
    };
    change_policy(tx, peers, true, Some(expected)).await;
    assert_eq!(
        clean_fallbacks(metrics, "exact_export") > 0.0,
        !both_capable
    );
    assert!(clean_fallbacks(metrics, "inventory_rejected") < f64::EPSILON);
    for (i, member) in members.iter_mut().enumerate() {
        let delta = member.read_delta().await;
        let n = if i == 0 || both_capable { 2 } else { 1 };
        assert_eq!(
            delta.announce.keys().copied().collect::<Vec<_>>(),
            [v4_prefix(0), v4_prefix(1)][..n]
        );
        assert!(delta.withdraw.is_empty());
        let (reply, count) = oneshot::channel();
        tx.send(RibUpdate::QueryAdvertisedCount {
            peer: peers[i],
            reply,
        })
        .await
        .unwrap();
        assert_eq!(count.await.unwrap(), n);
    }
    assert_eq!(rejections() > before, !both_capable);
}

// Prefix 1 stays live, but only the first receiver can encode its next hop
// unless both negotiated extended next hops. The second reload keeps it denied.
#[tokio::test]
async fn stable_denial_after_native_refusal_can_reload_cleanly() {
    for both_capable in [true, false] {
        let (tx, rx) = mpsc::channel(16);
        let (query, queries) = mpsc::channel(8);
        let metrics = BgpMetrics::new();
        let actor = tokio::spawn(
            rustbgpd_rib::RibManager::new(rx, queries, None, None, metrics.clone()).run(),
        );
        let mut members = [
            Member::with_profile(
                &tx,
                2,
                true,
                true,
                connected_stream_pair().await,
                policy(OLD),
            )
            .await,
            Member::with_profile(
                &tx,
                3,
                true,
                both_capable,
                connected_stream_pair().await,
                policy(OLD),
            )
            .await,
        ];
        let peers = members
            .each_ref()
            .map(|m| PeerId::from_addr(m.session.peer_ip));
        register_test_source(&tx, PeerId::from_ipv4(SOURCE), 0).await;
        send_input(
            &tx,
            vec![
                make_sourced_route(SOURCE, v4_prefix(0), 65009),
                extended_route(65009),
            ],
            false,
        )
        .await;
        dirty_prestage::settle(&tx, 2).await;
        for (i, m) in members.iter_mut().enumerate() {
            let delta = m.read_delta().await;
            let n = if both_capable || i == 0 { 2 } else { 1 };
            assert_eq!(
                delta.announce.keys().copied().collect::<Vec<_>>(),
                [v4_prefix(0), v4_prefix(1)][..n]
            );
            assert!(delta.withdraw.is_empty());
        }
        let counters = counter_samples(&metrics, "bgp_exact_export_rejections_total");
        assert_eq!(
            counters
                .iter()
                .any(|(labels, n)| labels["peer"] == peers[1].addr().to_string()
                    && labels["reason"] == "ipv4_requires_extended_next_hop"
                    && *n > 0.0),
            !both_capable
        );

        for tag in [NEW, NEW + 1] {
            deny_and_retag(&tx, peers, tag).await;
            for (i, m) in members.iter_mut().enumerate() {
                let delta = m.read_delta().await;
                assert_eq!(
                    delta.announce.keys().copied().collect::<Vec<_>>(),
                    [v4_prefix(0)]
                );
                assert!(
                    delta.announce[&v4_prefix(0)].contains(&PathAttribute::Communities(vec![tag]))
                );
                let withdrawn = (tag == NEW && (both_capable || i == 0)).then(|| v4_prefix(1));
                assert_eq!(delta.withdraw, withdrawn.into_iter().collect());
            }
            if tag == NEW {
                // A normal update changes the denied row, not its policy.
                send_input(&tx, vec![extended_route(65010)], false).await;
                dirty_prestage::settle(&tx, 2).await;
                for member in &mut members {
                    assert_eq!(member.read_delta().await, Delta::default());
                }
            }
        }
        assert!(clean_fallbacks(&metrics, "ineligible_shape") < f64::EPSILON);
        re_permit_extended_route(&tx, &mut members, peers, &metrics, both_capable).await;
        drop((members, tx, query));
        actor.await.unwrap();
    }
}

// The old chain supplies an IPv4 next hop on both rows. Removing the rewrite
// on row 1 must withdraw it from just the last member, not close its writer.
async fn member_refusal(rs: bool, clean: bool) {
    let (tx, rx) = mpsc::channel(16);
    let (query, queries) = mpsc::channel(8);
    let metrics = BgpMetrics::new();
    let actor =
        tokio::spawn(rustbgpd_rib::RibManager::new(rx, queries, None, None, metrics.clone()).run());
    let limited = if rs {
        connected_stream_pair().await
    } else {
        super::super::super::next_hop::connected_ipv6_stream_pair().await
    };
    let mut members = [
        Member::with_profile(
            &tx,
            2,
            rs,
            rs,
            connected_stream_pair().await,
            adjusted_policy(OLD),
        )
        .await,
        Member::with_profile(&tx, 3, rs, false, limited, adjusted_policy(OLD)).await,
    ];
    let peers = members
        .each_ref()
        .map(|m| PeerId::from_addr(m.session.peer_ip));
    register_test_source(&tx, PeerId::from_ipv4(SOURCE), 0).await;
    let routes = |asn| {
        let mut row = make_sourced_route(SOURCE, v4_prefix(1), asn);
        if rs {
            row.next_hop = "2001:db8::9".parse().unwrap();
            AttrSet::edit(&mut row.attributes, |a| {
                a.retain(|p| !matches!(p, PathAttribute::NextHop(_)));
            });
        }
        vec![make_sourced_route(SOURCE, v4_prefix(0), asn), row]
    };
    send_input(&tx, routes(65009), false).await;
    dirty_prestage::settle(&tx, 2).await;
    capture(&mut members, OLD, None).await;
    change_policy(
        &tx,
        peers,
        false,
        clean.then_some(RequiresAuthoritativePerPeerApply {
            prepared_batch: None,
        }),
    )
    .await;
    if clean && rs {
        assert!(clean_fallbacks(&metrics, "exact_export") > 0.0);
    }
    // The refused receiver may get its own repair after the batch reply.
    let repair = next_export(&mut members[1].exports).await;
    members[1].session.test_drain_outbound(repair).await;
    for reload in [true, false] {
        if !reload {
            send_input(&tx, routes(65010), false).await;
            dirty_prestage::settle(&tx, 2).await;
        }
        for (i, member) in members.iter_mut().enumerate() {
            let delta = member.read_delta().await;
            let expected = [v4_prefix(0), v4_prefix(1)];
            assert_eq!(
                delta.announce.keys().copied().collect::<Vec<_>>(),
                expected[..2 - i]
            );
            let removed = (reload && i == 1).then(|| v4_prefix(1));
            assert_eq!(delta.withdraw, removed.into_iter().collect());
            for attrs in delta.announce.values() {
                assert!(attrs.contains(&PathAttribute::Communities(vec![NEW])));
            }
        }
    }
    let reason = if rs {
        "ipv4_requires_extended_next_hop"
    } else {
        "missing_ipv4_next_hop"
    };
    let counters = counter_samples(&metrics, "bgp_exact_export_rejections_total");
    assert!(
        counters
            .iter()
            .any(|(labels, n)| labels["peer"] == peers[1].addr().to_string()
                && labels["reason"] == reason
                && *n > 0.0),
        "{counters:?}"
    );
    drop((members, tx, query));
    actor.await.unwrap();
}

#[tokio::test]
async fn reload_refuses_missing_local_ipv4_only_for_the_last_member() {
    for clean in [true, false] {
        Box::pin(member_refusal(false, clean)).await;
    }
}

#[tokio::test]
async fn reload_refuses_missing_extended_next_hop_only_for_the_last_member() {
    for clean in [true, false] {
        Box::pin(member_refusal(true, clean)).await;
    }
}
