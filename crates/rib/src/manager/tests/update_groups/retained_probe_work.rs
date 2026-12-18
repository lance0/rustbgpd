use super::commit_source_retirement::RS_ASN;
use super::*;
use crate::manager::slice_timing::group_work;

fn prefix(index: usize) -> Ipv4Prefix {
    Ipv4Prefix::new(
        Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 150, 0, 0)) + u32::try_from(index).unwrap()),
        32,
    )
}

fn commit_max_length_visits(
    manager: &mut RibManager,
    peers: &[PeerId],
    target: &PolicyChain,
) -> usize {
    let max_visits = || {
        group_work()
            .get("prestaged_max_length_visits")
            .copied()
            .unwrap_or(0)
    };
    let mut max = 0;
    let before = max_visits();
    let mut reply = start_clean_transition(manager, peers, target);
    max = max.max(max_visits() - before);
    loop {
        let before = max_visits();
        let (phase, outcome) = step_parked_transition(manager);
        max = max.max(max_visits() - before);
        match outcome {
            "continue" => {}
            "committed" => break,
            other => panic!("{phase} reached {other}"),
        }
    }
    assert_eq!(
        reply.try_recv().unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );
    max
}

fn measure(members: usize, rows: usize, dirty: bool) {
    let old = community_chain(0xFDE8_2101);
    let next = community_chain(0xFDE8_2102);
    let from = Ipv4Addr::new(192, 0, 2, 42);
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&old, members, 0, None, Some(RS_ASN));
    for start in (0..rows).step_by(256) {
        churn_fixture_source(
            &mut manager,
            (start..(start + 256).min(rows))
                .map(|index| crate::test_support::make_route_with_lp(prefix(index), from, 100))
                .collect(),
            vec![],
        );
        for rx in &mut receivers {
            while rx.try_recv().map(delivered).is_ok() {}
        }
    }
    for (direction, target, tag) in [
        ("forward", &next, 0xFDE8_2102_u32),
        ("restore", &old, 0xFDE8_2101_u32),
    ] {
        // The previous commit can still own its paged source when its wire reply arrives.
        super::commit_source_retirement::drain_retirement(&mut manager);
        let (source, dest) = complete_prestage(&mut manager, peers[0], target);
        let replacement = if direction == "forward" { 200 } else { 250 };
        if dirty {
            churn_fixture_source(
                &mut manager,
                vec![crate::test_support::make_route_with_lp(
                    prefix(rows / 2),
                    from,
                    replacement,
                )],
                vec![],
            );
            for rx in &mut receivers {
                while rx.try_recv().map(delivered).is_ok() {}
            }
        }
        for gid in [source, dest] {
            assert_eq!(
                manager.group_ribs[&gid]
                    .inventory_log
                    .as_ref()
                    .unwrap()
                    .len(),
                usize::from(dirty),
            );
        }
        let max = commit_max_length_visits(&mut manager, &peers, target);
        for rx in &mut receivers {
            let mut seen = std::collections::BTreeSet::new();
            while let Ok(update) = rx.try_recv().map(delivered) {
                assert!(
                    update.end_of_rib.is_empty() && update.unicast_withdrawals().next().is_none()
                );
                for route in update.announce.iter() {
                    assert!(seen.insert(route.prefix));
                    let pref = if dirty && route.prefix == Prefix::V4(prefix(rows / 2)) {
                        replacement
                    } else {
                        100
                    };
                    assert!(
                        route
                            .attributes
                            .iter()
                            .any(|attr| *attr == PathAttribute::LocalPref(pref))
                    );
                    assert!(route.attributes.iter().any(|attr| matches!(attr, PathAttribute::Communities(tags) if tags.contains(&tag))));
                }
            }
            assert_eq!(
                seen,
                (0..rows).map(|index| Prefix::V4(prefix(index))).collect()
            );
        }
        eprintln!(
            "members={members} rows={rows} dirty={dirty} direction={direction} peak_length_visits={max}"
        );
        let bound = if dirty { 3 } else { 1 };
        assert!(
            (1..=bound).contains(&max),
            "{members} RS / {rows} rows, {direction} dirty={dirty}: {max} length visits"
        );
    }
}

#[test]
fn successful_prestaged_reload_bounds_fenced_length_visits() {
    for members in [8, 32] {
        for rows in [2048, 4096] {
            for dirty in [false, true] {
                measure(members, rows, dirty);
            }
        }
    }
}

#[test]
fn in_place_shrink_of_sole_longest_row_lowers_maximum() {
    for (shrink, expected) in [(true, "committed"), (false, "fallback")] {
        let (mut manager, peers, mut receivers) = direct_clean_transition_manager(2, 0, None);
        let source_peer = Ipv4Addr::new(192, 0, 2, 42);
        let long = |p: Ipv4Prefix| {
            let mut route = crate::test_support::make_route(p, source_peer);
            let mut attrs = route.attributes.iter().cloned().collect::<Vec<_>>();
            attrs.push(PathAttribute::Communities(vec![0xFDE8_0002]));
            route.attributes = AttrSet::new(attrs);
            route
        };
        churn_fixture_source(
            &mut manager,
            vec![
                long(fixture_prefix(0)),
                crate::test_support::make_route(fixture_prefix(1), source_peer),
            ],
            vec![],
        );
        for receiver in &mut receivers {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
        let probes = Arc::new(AtomicUsize::new(0));
        install_prestage_test_encoder(&mut manager, peers[0], 1, 65_535, &probes);
        install_prestage_test_encoder(
            &mut manager,
            peers[1],
            2,
            192,
            &Arc::new(AtomicUsize::new(0)),
        );
        let policy = community_chain(0xFDE8_2102);
        complete_prestage(&mut manager, peers[0], &policy);
        assert_eq!(
            manager
                .prestaged_inventory
                .as_ref()
                .unwrap()
                .probe
                .as_ref()
                .unwrap()
                .maximum_length(),
            256
        );
        let replacement = if shrink {
            crate::test_support::make_route_with_lp(fixture_prefix(0), source_peer, 300)
        } else {
            let mut route = long(fixture_prefix(0));
            route.attributes = AttrSet::new(
                route
                    .attributes
                    .iter()
                    .cloned()
                    .chain([PathAttribute::LocalPref(300)])
                    .filter(|a| !matches!(a, PathAttribute::LocalPref(p) if *p != 300))
                    .collect(),
            );
            route
        };
        churn_fixture_source(&mut manager, vec![replacement], vec![]);
        for receiver in &mut receivers {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
        let _response = start_clean_transition(&mut manager, &peers, &policy);
        let outcome = loop {
            let (_, outcome) = step_parked_transition(&mut manager);
            if outcome != "continue" {
                break outcome;
            }
        };
        assert_eq!(outcome, expected, "shrink={shrink}");
    }
}

#[test]
fn withdrawing_the_only_prestaged_row_commits_with_zero_maximum() {
    let policy = community_chain(0xFDE8_0002);
    let prefix = Prefix::V4(fixture_prefix(0));
    let after_withdrawal = || {
        let (mut manager, peers, mut receivers) = direct_clean_transition_manager(2, 1, None);
        let probes = Arc::new(AtomicUsize::new(0));
        install_prestage_test_encoder(&mut manager, peers[1], 2, 192, &probes);
        let (source, destination) = complete_prestage(&mut manager, peers[0], &policy);
        let prepared = manager.prestaged_inventory.as_ref().unwrap();
        assert_eq!(prepared.announce.len(), 1);
        assert_eq!(prepared.announce[0].prefix, prefix);
        let proof = prepared.probe.as_ref().unwrap();
        assert_eq!(proof.encoded_lengths, [256]);
        assert_eq!(proof.maximum_length(), 256);

        churn_fixture_source(&mut manager, vec![], vec![prefix]);
        for receiver in &mut receivers {
            let update = receiver.try_recv().map(delivered).unwrap();
            assert_eq!(
                update.unicast_withdrawals().copied().collect::<Vec<_>>(),
                [(prefix, 0)]
            );
            assert!(update.announce.is_empty() && update.end_of_rib.is_empty());
            assert!(receiver.is_empty());
        }
        (manager, peers, receivers, source, destination)
    };

    // Taking the reconciled proof consumes it. Inspect it on one fixture and
    // drive an identical withdrawal through the whole cohort on a fresh one.
    let (mut manager, _peers, _receivers, source, destination) = after_withdrawal();
    let crate::manager::update_groups::PrestagedInventoryOutcome::Ready(rows, Some(proof)) =
        manager.take_prestaged_transition_inventory(source, destination, &[])
    else {
        panic!("withdrawal of the last row must retain the completed proof");
    };
    let inventory = rows.finish(&mut |_| {});
    assert!(inventory.announce.is_empty() && inventory.next_hop_override.is_empty());
    assert_eq!(proof.encoded_lengths, [] as [usize; 0]);
    assert_eq!(proof.maximum_length(), 0);

    let (mut manager, peers, receivers, _, destination) = after_withdrawal();
    super::commit_source_retirement::commit_fenced(&mut manager, &peers, &policy);
    for (peer, receiver) in peers.into_iter().zip(receivers) {
        assert_eq!(manager.grouped_member_of(peer), Some(destination));
        assert_eq!(manager.export_policy_for(peer), Some(&policy));
        assert!(receiver.is_empty(), "empty commit emitted an UPDATE or EoR");
    }
}

fn commit_length_work(
    manager: &mut RibManager,
    peers: &[PeerId],
    target: &PolicyChain,
) -> (usize, usize) {
    let max_visits = || {
        group_work()
            .get("prestaged_max_length_visits")
            .copied()
            .unwrap_or(0)
    };
    let unnamed_checkpoints = || {
        crate::manager::slice_timing::checkpoints()
            .get("")
            .copied()
            .unwrap_or(0)
    };
    let mut peak_visits = 0;
    let mut peak_probe_checkpoints = 0;
    let visits_before = max_visits();
    let mut reply = start_clean_transition(manager, peers, target);
    peak_visits = peak_visits.max(max_visits() - visits_before);
    loop {
        let visits_before = max_visits();
        let cp_before = unnamed_checkpoints();
        let (phase, outcome) = step_parked_transition(manager);
        peak_visits = peak_visits.max(max_visits() - visits_before);
        if phase == "bounded" {
            peak_probe_checkpoints = peak_probe_checkpoints.max(unnamed_checkpoints() - cp_before);
        }
        match outcome {
            "continue" => {}
            "committed" => break,
            other => panic!("{phase} reached {other}"),
        }
    }
    assert_eq!(
        reply.try_recv().unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );
    (peak_visits, peak_probe_checkpoints)
}

fn route_with_large_community(
    p: Ipv4Prefix,
    from: Ipv4Addr,
    lp: u32,
    lc: rustbgpd_wire::LargeCommunity,
) -> crate::route::Route {
    let mut route = crate::test_support::make_route_with_lp(p, from, lp);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::LargeCommunities(vec![lc]));
    });
    route
}

fn route_with_community(p: Ipv4Prefix, from: Ipv4Addr, community: u32) -> crate::route::Route {
    let mut route = crate::test_support::make_route(p, from);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![community]));
    });
    route
}

fn assert_announced_prefixes(
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    expected: &std::collections::BTreeSet<Prefix>,
    required_tag: Option<u32>,
) {
    for rx in receivers {
        let mut seen = std::collections::BTreeSet::new();
        while let Ok(update) = rx.try_recv().map(delivered) {
            assert!(update.end_of_rib.is_empty() && update.unicast_withdrawals().next().is_none());
            for (idx, route) in update.announce.iter().enumerate() {
                if !update.announces(idx) {
                    continue;
                }
                assert!(seen.insert(route.prefix));
                if let Some(tag) = required_tag {
                    assert!(route.attributes.iter().any(|attr| {
                        matches!(attr, PathAttribute::Communities(tags) if tags.contains(&tag))
                    }));
                }
            }
        }
        assert_eq!(&seen, expected);
    }
}

fn measure_store_path(members: usize, rows: usize, mode: &str) -> (usize, usize) {
    let old = community_chain(0xFDE8_2101);
    let next = community_chain(0xFDE8_2102);
    let from = Ipv4Addr::new(192, 0, 2, 42);
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&old, members, 0, None, Some(RS_ASN));
    let origin_encoder = if mode == "invalidated_proof" {
        let probes = Arc::new(AtomicUsize::new(0));
        Some(install_prestage_test_encoder(
            &mut manager,
            peers[0],
            1,
            65_535,
            &probes,
        ))
    } else {
        None
    };
    let variant_lc = rustbgpd_wire::LargeCommunity::new(RS_ASN, 101, 0);
    for start in (0..rows).step_by(256) {
        churn_fixture_source(
            &mut manager,
            (start..(start + 256).min(rows))
                .map(|index| {
                    if mode == "prestaged_variant" {
                        route_with_large_community(prefix(index), from, 100, variant_lc)
                    } else {
                        crate::test_support::make_route_with_lp(prefix(index), from, 100)
                    }
                })
                .collect(),
            vec![],
        );
        for rx in &mut receivers {
            while rx.try_recv().map(delivered).is_ok() {}
        }
    }

    let mut worst_visits = 0;
    let mut worst_checkpoints = 0;
    for (direction, target, tag) in [
        ("forward", &next, 0xFDE8_2102_u32),
        ("restore", &old, 0xFDE8_2101_u32),
    ] {
        super::commit_source_retirement::drain_retirement(&mut manager);
        let proof_before = counter_metric_value(
            &manager.metrics,
            "bgp_rib_paced_fallback_total",
            &[("job", "policy_inventory"), ("cause", "proof_state")],
        );
        match mode {
            "cold" => {}
            "invalidated_proof" => {
                complete_prestage(&mut manager, peers[0], target);
                origin_encoder
                    .as_ref()
                    .unwrap()
                    .generation
                    .fetch_add(2, Ordering::Relaxed);
            }
            "prestaged_variant" => {
                complete_prestage(&mut manager, peers[0], target);
            }
            other => panic!("unexpected mode {other}"),
        }
        let (peak_visits, peak_checkpoints) = commit_length_work(&mut manager, &peers, target);
        let proof_after = counter_metric_value(
            &manager.metrics,
            "bgp_rib_paced_fallback_total",
            &[("job", "policy_inventory"), ("cause", "proof_state")],
        );
        if mode == "invalidated_proof" {
            assert_eq!(
                proof_after - proof_before,
                1.0,
                "invalidated proof must emit ProofState ({members} / {rows} / {direction})"
            );
        } else {
            assert_eq!(proof_after, proof_before);
        }
        let expected: std::collections::BTreeSet<Prefix> =
            (0..rows).map(|index| Prefix::V4(prefix(index))).collect();
        assert_announced_prefixes(&mut receivers, &expected, Some(tag));
        eprintln!(
            "mode={mode} members={members} rows={rows} direction={direction} peak_length_visits={peak_visits} peak_probe_checkpoints={peak_checkpoints}"
        );
        assert_eq!(
            peak_visits, 1,
            "mode={mode} {members} RS / {rows} rows, {direction}: {peak_visits} length visits"
        );
        worst_visits = worst_visits.max(peak_visits);
        worst_checkpoints = worst_checkpoints.max(peak_checkpoints);
    }
    (worst_visits, worst_checkpoints)
}

#[test]
fn cold_invalidated_and_variant_reloads_bound_fenced_length_visits() {
    for mode in ["prestaged_variant", "cold", "invalidated_proof"] {
        for members in [8, 32] {
            let (_, cp_2048) = measure_store_path(members, 2048, mode);
            let (_, cp_4096) = measure_store_path(members, 4096, mode);
            assert!(
                cp_4096 <= cp_2048 + 64,
                "mode={mode} members={members}: ProbeAndPrepare checkpoints grew with rows ({cp_2048} -> {cp_4096})"
            );
        }
    }
}

#[test]
fn cold_folded_maximum_handles_ties_slice_position_and_empty_payload() {
    let from = Ipv4Addr::new(192, 0, 2, 42);
    let policy = community_chain(0xFDE8_2102);

    // Empty payload commits cleanly with zero length visits and no wire emissions.
    {
        let (mut manager, peers, mut receivers) = direct_clean_transition_manager(2, 0, None);
        let (peak_visits, _) = commit_length_work(&mut manager, &peers, &policy);
        assert_eq!(peak_visits, 0);
        for rx in &mut receivers {
            assert!(rx.is_empty(), "empty cold commit emitted an UPDATE or EoR");
        }
    }

    // Long route in slice 0 only, last slice only, and tied across the 1024-row slice seam.
    let rows = 2050_usize;
    let long_prefix = |index: usize| {
        // Even third octet -> CohortExactEncoder returns 256 for community 0xFDE8_0002.
        Ipv4Prefix::new(
            Ipv4Addr::new(
                10,
                160,
                u8::try_from((index / 256) * 2).unwrap(),
                u8::try_from(index % 256).unwrap(),
            ),
            32,
        )
    };
    let cases: [(&str, &[usize]); 3] = [
        ("first_slice_only", &[0]),
        ("last_slice_only", &[rows - 1]),
        ("ties_across_slices", &[0, 1500, rows - 1]),
    ];
    for (case, long_indices) in cases {
        for (sibling_ceiling, expected) in [(192, "fallback"), (256, "committed")] {
            let (mut manager, peers, mut receivers) = direct_clean_transition_manager(2, 0, None);
            for start in (0..rows).step_by(256) {
                churn_fixture_source(
                    &mut manager,
                    (start..(start + 256).min(rows))
                        .map(|index| {
                            if long_indices.contains(&index) {
                                route_with_community(long_prefix(index), from, 0xFDE8_0002)
                            } else {
                                crate::test_support::make_route_with_lp(
                                    long_prefix(index),
                                    from,
                                    100,
                                )
                            }
                        })
                        .collect(),
                    vec![],
                );
                for rx in &mut receivers {
                    while rx.try_recv().map(delivered).is_ok() {}
                }
            }
            let probes0 = Arc::new(AtomicUsize::new(0));
            let probes1 = Arc::new(AtomicUsize::new(0));
            install_prestage_test_encoder(&mut manager, peers[0], 1, 65_535, &probes0);
            install_prestage_test_encoder(&mut manager, peers[1], 2, sibling_ceiling, &probes1);
            let _reply = start_clean_transition(&mut manager, &peers, &policy);
            let outcome = loop {
                let (_, outcome) = step_parked_transition(&mut manager);
                if outcome != "continue" {
                    break outcome;
                }
            };
            assert_eq!(
                outcome, expected,
                "case={case} sibling_ceiling={sibling_ceiling}"
            );
            assert_eq!(
                probes1.load(Ordering::Relaxed),
                0,
                "sibling must decide via cached folded maximum without full re-probing ({case})"
            );
        }
    }
}

#[test]
fn cold_probe_advance_resets_maximum_across_raw_variant_and_private() {
    let old = community_chain(0xFDE8_2101);
    let next = community_chain(0xFDE8_2102);
    let from = Ipv4Addr::new(192, 0, 2, 42);
    let variant_lc = rustbgpd_wire::LargeCommunity::new(RS_ASN, 101, 0);
    let private_lc = rustbgpd_wire::LargeCommunity::new(RS_ASN, 101, 65_000);

    // Case 1: Raw has short (64B) routes, Variant has a 256B route, Private has a 64B route.
    // A sibling with ceiling 192 must reject Variant; ceiling 256 must commit with exact rows.
    for (sibling_ceiling, expected) in [(192, "fallback"), (256, "committed")] {
        let (mut manager, peers, mut receivers) =
            direct_clean_transition_fixture(&old, 2, 0, None, Some(RS_ASN));
        let raw_p = Ipv4Prefix::new(Ipv4Addr::new(10, 170, 0, 1), 32);
        let var_p = Ipv4Prefix::new(Ipv4Addr::new(10, 170, 0, 2), 32);
        let priv_p = Ipv4Prefix::new(Ipv4Addr::new(10, 170, 0, 3), 32);
        let mut var_route = route_with_large_community(var_p, from, 100, variant_lc);
        AttrSet::edit(&mut var_route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![0xFDE8_0002]));
        });
        let priv_route = route_with_large_community(priv_p, from, 100, private_lc);
        churn_fixture_source(
            &mut manager,
            vec![
                crate::test_support::make_route_with_lp(raw_p, from, 100),
                var_route,
                priv_route,
            ],
            vec![],
        );
        for rx in &mut receivers {
            while rx.try_recv().map(delivered).is_ok() {}
        }
        let probes0 = Arc::new(AtomicUsize::new(0));
        let probes1 = Arc::new(AtomicUsize::new(0));
        install_prestage_test_encoder(&mut manager, peers[0], 1, 65_535, &probes0);
        install_prestage_test_encoder(&mut manager, peers[1], 2, sibling_ceiling, &probes1);
        let _reply = start_clean_transition(&mut manager, &peers, &next);
        let outcome = loop {
            let (_, outcome) = step_parked_transition(&mut manager);
            if outcome != "continue" {
                break outcome;
            }
        };
        assert_eq!(
            outcome, expected,
            "variant_max=256 ceiling={sibling_ceiling}"
        );
        if expected == "committed" {
            let expected_prefixes: std::collections::BTreeSet<Prefix> =
                [Prefix::V4(raw_p), Prefix::V4(var_p), Prefix::V4(priv_p)]
                    .into_iter()
                    .collect();
            assert_announced_prefixes(&mut receivers, &expected_prefixes, None);
        }
    }

    // Case 2: Raw has a 256B route, Variant has only 64B routes, Private has a 256B route.
    // Raw's 256 must not bleed into Variant, and Private must not be cached at all (both peers
    // probe their own Private row).
    {
        let (mut manager, peers, mut receivers) =
            direct_clean_transition_fixture(&old, 2, 0, None, Some(RS_ASN));
        let raw_p = Ipv4Prefix::new(Ipv4Addr::new(10, 171, 0, 1), 32);
        let var_p = Ipv4Prefix::new(Ipv4Addr::new(10, 171, 0, 2), 32);
        let priv_p = Ipv4Prefix::new(Ipv4Addr::new(10, 171, 0, 3), 32);
        let mut priv_route = route_with_large_community(priv_p, from, 100, private_lc);
        AttrSet::edit(&mut priv_route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![0xFDE8_0002]));
        });
        churn_fixture_source(
            &mut manager,
            vec![
                route_with_community(raw_p, from, 0xFDE8_0002),
                route_with_large_community(var_p, from, 100, variant_lc),
                priv_route,
            ],
            vec![],
        );
        for rx in &mut receivers {
            while rx.try_recv().map(delivered).is_ok() {}
        }
        let probes0 = Arc::new(AtomicUsize::new(0));
        let probes1 = Arc::new(AtomicUsize::new(0));
        install_prestage_test_encoder(&mut manager, peers[0], 1, 65_535, &probes0);
        install_prestage_test_encoder(&mut manager, peers[1], 2, 65_535, &probes1);
        let (peak_visits, _) = commit_length_work(&mut manager, &peers, &next);
        assert_eq!(peak_visits, 1);
        // Peer 0 probes Raw(3) + Variant(2) + Private(1) = 6; peer 1 reuses Raw and Variant,
        // so peer 1 only probes its own Private(1).
        assert_eq!(probes0.load(Ordering::Relaxed), 6);
        assert_eq!(probes1.load(Ordering::Relaxed), 1);
        let expected_prefixes: std::collections::BTreeSet<Prefix> =
            [Prefix::V4(raw_p), Prefix::V4(var_p), Prefix::V4(priv_p)]
                .into_iter()
                .collect();
        assert_announced_prefixes(&mut receivers, &expected_prefixes, None);
    }
}
