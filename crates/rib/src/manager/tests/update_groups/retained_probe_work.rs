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
    let all_checkpoints = || {
        crate::manager::slice_timing::checkpoints()
            .values()
            .copied()
            .sum::<usize>()
    };
    let mut peak_visits = 0;
    let mut peak_probe_checkpoints = 0;
    let visits_before = max_visits();
    let mut reply = start_clean_transition(manager, peers, target);
    peak_visits = peak_visits.max(max_visits() - visits_before);
    loop {
        let phase_name = manager
            .pending_clean_policy_transition
            .as_ref()
            .expect("parked transition")
            .phase_name();
        let visits_before = max_visits();
        let cp_before = all_checkpoints();
        let (poll_kind, outcome) = step_parked_transition(manager);
        peak_visits = peak_visits.max(max_visits() - visits_before);
        if phase_name == "probe" {
            peak_probe_checkpoints = peak_probe_checkpoints.max(all_checkpoints() - cp_before);
        }
        match outcome {
            "continue" => {}
            "committed" => break,
            other => panic!("{phase_name}/{poll_kind} reached {other}"),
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

#[derive(Clone)]
enum LengthRule {
    Prefixes(Arc<std::sync::Mutex<std::collections::HashSet<Prefix>>>),
    PrependedIsLong,
    UnprependedIsLong,
}

struct RecordingProbeEncoder {
    owner: u64,
    profile: u64,
    max_len: usize,
    rule: LengthRule,
    probes: Arc<AtomicUsize>,
    reused_maxima: Arc<std::sync::Mutex<Vec<usize>>>,
}

struct RecordingProbeSnapshot {
    owner: u64,
    profile: u64,
    max_len: usize,
    rule: LengthRule,
    probes: Arc<AtomicUsize>,
    reused_maxima: Arc<std::sync::Mutex<Vec<usize>>>,
}

fn route_as_path_len(route: &crate::route::Route) -> usize {
    route
        .attributes
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::AsPath(path) => Some(
                path.segments
                    .iter()
                    .map(|seg| match seg {
                        rustbgpd_wire::AsPathSegment::AsSequence(asns)
                        | rustbgpd_wire::AsPathSegment::AsSet(asns) => asns.len(),
                    })
                    .sum(),
            ),
            _ => None,
        })
        .unwrap_or(0)
}

impl crate::update::ExactExportSnapshot for RecordingProbeSnapshot {
    fn owner_id(&self) -> u64 {
        self.owner
    }

    fn generation(&self) -> u64 {
        1
    }

    fn probe_announcement(
        &self,
        candidate: crate::update::ExactExportCandidate<'_>,
    ) -> Result<crate::update::ExactExportResult, crate::update::ExactExportError> {
        self.probes.fetch_add(1, Ordering::Relaxed);
        let encoded_len = match candidate {
            crate::update::ExactExportCandidate::Unicast { route, .. } => match &self.rule {
                LengthRule::Prefixes(long) => {
                    if long.lock().unwrap().contains(&route.prefix) {
                        256
                    } else {
                        64
                    }
                }
                LengthRule::PrependedIsLong => {
                    if route_as_path_len(route) > 1 {
                        256
                    } else {
                        64
                    }
                }
                LengthRule::UnprependedIsLong => {
                    if route_as_path_len(route) <= 1 {
                        256
                    } else {
                        64
                    }
                }
            },
            _ => 64,
        };
        if encoded_len > self.max_len {
            Err(crate::update::ExactExportError::new(
                crate::update::ExactExportErrorCode::MessageTooLong,
                "synthetic recorded ceiling",
            ))
        } else {
            Ok(crate::update::ExactExportResult {
                encoded_len,
                max_len: self.max_len,
                generation: 1,
            })
        }
    }

    fn reuse_successful_probes(
        &self,
        source: &dyn crate::update::ExactExportSnapshot,
        encoded_lengths: &[usize],
    ) -> Option<Vec<Result<crate::update::ExactExportResult, crate::update::ExactExportError>>>
    {
        let source = source.as_any().downcast_ref::<Self>()?;
        if self.profile != source.profile {
            return None;
        }
        self.reused_maxima
            .lock()
            .unwrap()
            .extend_from_slice(encoded_lengths);
        Some(
            encoded_lengths
                .iter()
                .map(|&encoded_len| {
                    if encoded_len > self.max_len {
                        Err(crate::update::ExactExportError::new(
                            crate::update::ExactExportErrorCode::MessageTooLong,
                            "synthetic recorded reuse ceiling",
                        ))
                    } else {
                        Ok(crate::update::ExactExportResult {
                            encoded_len,
                            max_len: self.max_len,
                            generation: 1,
                        })
                    }
                })
                .collect(),
        )
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl crate::update::ExactExportEncoder for RecordingProbeEncoder {
    fn owner_id(&self) -> u64 {
        self.owner
    }

    fn snapshot(&self) -> Arc<dyn crate::update::ExactExportSnapshot> {
        Arc::new(RecordingProbeSnapshot {
            owner: self.owner,
            profile: self.profile,
            max_len: self.max_len,
            rule: self.rule.clone(),
            probes: Arc::clone(&self.probes),
            reused_maxima: Arc::clone(&self.reused_maxima),
        })
    }
}

fn install_recording_encoder(
    manager: &mut RibManager,
    peer: PeerId,
    owner: u64,
    max_len: usize,
    rule: LengthRule,
) -> (Arc<AtomicUsize>, Arc<std::sync::Mutex<Vec<usize>>>) {
    install_recording_encoder_with_profile(manager, peer, owner, 0, max_len, rule)
}

fn install_recording_encoder_with_profile(
    manager: &mut RibManager,
    peer: PeerId,
    owner: u64,
    profile: u64,
    max_len: usize,
    rule: LengthRule,
) -> (Arc<AtomicUsize>, Arc<std::sync::Mutex<Vec<usize>>>) {
    let probes = Arc::new(AtomicUsize::new(0));
    let reused_maxima = Arc::new(std::sync::Mutex::new(Vec::new()));
    manager.peer_export_encoders.insert(
        peer,
        Arc::new(RecordingProbeEncoder {
            owner,
            profile,
            max_len,
            rule,
            probes: Arc::clone(&probes),
            reused_maxima: Arc::clone(&reused_maxima),
        }),
    );
    (probes, reused_maxima)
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

    // With one-row test slices (`POLICY_TRANSITION_ROUTE_SLICE == 1`), pick the long
    // prefixes directly from the parked probe inventory's staged `announce` order so
    // first-slice, last-slice, and tied maxima span the real slice sequence.
    let rows = 64_usize;
    let cases: [(&str, &[usize]); 3] = [
        ("first_slice_only", &[0]),
        ("last_slice_only", &[rows - 1]),
        ("ties_across_slices", &[0, rows / 2, rows - 1]),
    ];
    for (case, long_indices) in cases {
        for (sibling_ceiling, expected) in [(192, "fallback"), (256, "committed")] {
            let (mut manager, peers, mut receivers) = direct_clean_transition_manager(2, 0, None);
            churn_fixture_source(
                &mut manager,
                (0..rows)
                    .map(|index| crate::test_support::make_route_with_lp(prefix(index), from, 100))
                    .collect(),
                vec![],
            );
            for rx in &mut receivers {
                while rx.try_recv().map(delivered).is_ok() {}
            }
            let long_prefixes = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
            let (_probes0, _) = install_recording_encoder(
                &mut manager,
                peers[0],
                1,
                65_535,
                LengthRule::Prefixes(Arc::clone(&long_prefixes)),
            );
            let (probes1, reused1) = install_recording_encoder(
                &mut manager,
                peers[1],
                2,
                sibling_ceiling,
                LengthRule::Prefixes(Arc::clone(&long_prefixes)),
            );
            let _reply = start_clean_transition(&mut manager, &peers, &policy);
            // Step to the start of ProbeAndPrepare and mark exact staged announce positions.
            loop {
                let pending = manager.pending_clean_policy_transition.as_ref().unwrap();
                if let Some(inventory) = pending.probe_inventory() {
                    assert_eq!(inventory.announce.len(), rows);
                    let mut guard = long_prefixes.lock().unwrap();
                    for &idx in long_indices {
                        guard.insert(inventory.announce[idx].prefix);
                    }
                    break;
                }
                assert_eq!(step_parked_transition(&mut manager).1, "continue");
            }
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
            assert_eq!(
                *reused1.lock().unwrap(),
                vec![256],
                "sibling must receive the folded 256-byte maximum ({case})"
            );
        }
    }
}

#[test]
fn cold_probe_variant_maximum_enforced_independently_of_raw() {
    let old = community_chain(0xFDE8_2101);
    let next = community_chain(0xFDE8_2102);
    let from = Ipv4Addr::new(192, 0, 2, 42);
    let variant_lc = rustbgpd_wire::LargeCommunity::new(RS_ASN, 101, 0);
    let private_lc = rustbgpd_wire::LargeCommunity::new(RS_ASN, 101, 65_000);

    // Rewritten AS_PATH gives Raw max 64B (unprepended) and Variant max 256B
    // (prepended). The sibling accepts Raw (64 <= 192) and rejects only Variant (256 > 192).
    for (sibling_ceiling, expected) in [(192, "fallback"), (256, "committed")] {
        let (mut manager, peers, mut receivers) =
            direct_clean_transition_fixture(&old, 2, 0, None, Some(RS_ASN));
        let raw_p = Ipv4Prefix::new(Ipv4Addr::new(10, 170, 0, 1), 32);
        let var_p = Ipv4Prefix::new(Ipv4Addr::new(10, 170, 0, 2), 32);
        let priv_p = Ipv4Prefix::new(Ipv4Addr::new(10, 170, 0, 3), 32);
        churn_fixture_source(
            &mut manager,
            vec![
                crate::test_support::make_route_with_lp(raw_p, from, 100),
                route_with_large_community(var_p, from, 100, variant_lc),
                route_with_large_community(priv_p, from, 100, private_lc),
            ],
            vec![],
        );
        for rx in &mut receivers {
            while rx.try_recv().map(delivered).is_ok() {}
        }
        let (_probes0, _) = install_recording_encoder(
            &mut manager,
            peers[0],
            1,
            65_535,
            LengthRule::PrependedIsLong,
        );
        let (probes1, reused1) = install_recording_encoder(
            &mut manager,
            peers[1],
            2,
            sibling_ceiling,
            LengthRule::PrependedIsLong,
        );
        let _reply = start_clean_transition(&mut manager, &peers, &next);
        let outcome = loop {
            let (_, outcome) = step_parked_transition(&mut manager);
            if outcome != "continue" {
                break outcome;
            }
        };
        assert_eq!(
            outcome, expected,
            "raw_max=64 variant_max=256 ceiling={sibling_ceiling}"
        );
        assert_eq!(
            *reused1.lock().unwrap(),
            vec![64, 256],
            "sibling must observe distinct cached maxima [Raw=64, Variant=256]"
        );
        if expected == "committed" {
            assert_eq!(probes1.load(Ordering::Relaxed), 1);
            let expected_prefixes: std::collections::BTreeSet<Prefix> =
                [Prefix::V4(raw_p), Prefix::V4(var_p), Prefix::V4(priv_p)]
                    .into_iter()
                    .collect();
            assert_announced_prefixes(&mut receivers, &expected_prefixes, None);
        } else {
            assert_eq!(probes1.load(Ordering::Relaxed), 0);
        }
    }
}

#[test]
fn cold_probe_advance_resets_maximum_across_raw_variant_and_private() {
    let old = community_chain(0xFDE8_2101);
    let next = community_chain(0xFDE8_2102);
    let from = Ipv4Addr::new(192, 0, 2, 42);
    let variant_lc = rustbgpd_wire::LargeCommunity::new(RS_ASN, 101, 0);
    let private_lc = rustbgpd_wire::LargeCommunity::new(RS_ASN, 102, 65_000);

    // Rewritten AS_PATH gives Raw max 256B (unprepended, len 1) and Variant max 64B
    // (every ruled row generically prepended, len 2). Variant must NOT inherit Raw's
    // 256B maximum, and Private (member-specific prepend, len 3) is never cached.
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&old, 2, 0, None, Some(RS_ASN));
    let raw_p = Ipv4Prefix::new(Ipv4Addr::new(10, 171, 0, 1), 32);
    let var_p = Ipv4Prefix::new(Ipv4Addr::new(10, 171, 0, 2), 32);
    let priv_p = Ipv4Prefix::new(Ipv4Addr::new(10, 171, 0, 3), 32);
    let mut priv_route = route_with_large_community(priv_p, from, 100, variant_lc);
    AttrSet::edit(&mut priv_route.attributes, |attrs| {
        if let Some(PathAttribute::LargeCommunities(lcs)) = attrs
            .iter_mut()
            .find(|attr| matches!(attr, PathAttribute::LargeCommunities(_)))
        {
            lcs.push(private_lc);
        }
    });
    churn_fixture_source(
        &mut manager,
        vec![
            crate::test_support::make_route_with_lp(raw_p, from, 100),
            route_with_large_community(var_p, from, 100, variant_lc),
            priv_route,
        ],
        vec![],
    );
    for rx in &mut receivers {
        while rx.try_recv().map(delivered).is_ok() {}
    }
    let (probes0, _) = install_recording_encoder(
        &mut manager,
        peers[0],
        1,
        65_535,
        LengthRule::UnprependedIsLong,
    );
    let (probes1, reused1) = install_recording_encoder(
        &mut manager,
        peers[1],
        2,
        65_535,
        LengthRule::UnprependedIsLong,
    );
    let (peak_visits, _) = commit_length_work(&mut manager, &peers, &next);
    assert_eq!(peak_visits, 1);
    assert_eq!(
        *reused1.lock().unwrap(),
        vec![256, 64],
        "Variant must store its own 64B maximum rather than inheriting Raw's 256B"
    );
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

struct MultiProfileRsFixture {
    manager: RibManager,
    peers: Vec<PeerId>,
    receivers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    probe_counters: Vec<Arc<AtomicUsize>>,
    expected_prefixes: std::collections::BTreeSet<Prefix>,
}

fn setup_multi_profile_rs_fixture_with_profiles(
    member_profiles: &[u64],
    raw_only_rows: usize,
    variant_rows: usize,
) -> MultiProfileRsFixture {
    let old = community_chain(0xFDE8_2101);
    let from = Ipv4Addr::new(192, 0, 2, 42);
    let variant_lc = rustbgpd_wire::LargeCommunity::new(RS_ASN, 101, 0);
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&old, member_profiles.len(), 0, None, Some(RS_ASN));
    let mut routes = Vec::with_capacity(raw_only_rows + variant_rows);
    let mut expected_prefixes = std::collections::BTreeSet::new();
    for idx in 0..raw_only_rows {
        let p = Ipv4Prefix::new(
            Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 180, 0, 0)) + u32::try_from(idx).unwrap()),
            32,
        );
        expected_prefixes.insert(Prefix::V4(p));
        routes.push(crate::test_support::make_route_with_lp(p, from, 100));
    }
    for idx in 0..variant_rows {
        let p = Ipv4Prefix::new(
            Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 181, 0, 0)) + u32::try_from(idx).unwrap()),
            32,
        );
        expected_prefixes.insert(Prefix::V4(p));
        routes.push(route_with_large_community(p, from, 100, variant_lc));
    }
    churn_fixture_source(&mut manager, routes, vec![]);
    for rx in &mut receivers {
        while rx.try_recv().map(delivered).is_ok() {}
    }
    let probe_counters: Vec<Arc<AtomicUsize>> = peers
        .iter()
        .enumerate()
        .map(|(i, &peer)| {
            let (probes, _) = install_recording_encoder_with_profile(
                &mut manager,
                peer,
                u64::try_from(i + 1).unwrap(),
                member_profiles[i],
                65_535,
                LengthRule::PrependedIsLong,
            );
            probes
        })
        .collect();
    MultiProfileRsFixture {
        manager,
        peers,
        receivers,
        probe_counters,
        expected_prefixes,
    }
}

fn setup_multi_profile_rs_fixture(
    profiles: usize,
    members: usize,
    raw_only_rows: usize,
    variant_rows: usize,
) -> MultiProfileRsFixture {
    let member_profiles: Vec<u64> = (0..members)
        .map(|i| u64::try_from(i % profiles).unwrap())
        .collect();
    setup_multi_profile_rs_fixture_with_profiles(&member_profiles, raw_only_rows, variant_rows)
}

fn run_multi_profile_rs_transition_with_profiles(
    member_profiles: &[u64],
    raw_only_rows: usize,
    variant_rows: usize,
) -> (Vec<usize>, f64) {
    let next = community_chain(0xFDE8_2102);
    let MultiProfileRsFixture {
        mut manager,
        peers,
        mut receivers,
        probe_counters,
        expected_prefixes,
    } = setup_multi_profile_rs_fixture_with_profiles(member_profiles, raw_only_rows, variant_rows);
    let cap_before = counter_metric_value(
        &manager.metrics,
        "bgp_rib_paced_fallback_total",
        &[("job", "clean_transition"), ("cause", "probe_cache_cap")],
    );
    let mut reply = start_clean_transition(&mut manager, &peers, &next);
    loop {
        let (phase, outcome) = step_parked_transition(&mut manager);
        match outcome {
            "continue" => {}
            "committed" => break,
            other => panic!("members={}: {phase} reached {other}", member_profiles.len()),
        }
    }
    assert_eq!(
        reply.try_recv().unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );
    let cap_after = counter_metric_value(
        &manager.metrics,
        "bgp_rib_paced_fallback_total",
        &[("job", "clean_transition"), ("cause", "probe_cache_cap")],
    );
    assert_announced_prefixes(&mut receivers, &expected_prefixes, Some(0xFDE8_2102));
    let per_member = probe_counters
        .into_iter()
        .map(|counter| counter.load(Ordering::Relaxed))
        .collect();
    (per_member, cap_after - cap_before)
}

fn run_multi_profile_rs_transition(
    profiles: usize,
    members: usize,
    raw_only_rows: usize,
    variant_rows: usize,
) -> (Vec<usize>, f64) {
    let member_profiles: Vec<u64> = (0..members)
        .map(|i| u64::try_from(i % profiles).unwrap())
        .collect();
    run_multi_profile_rs_transition_with_profiles(&member_profiles, raw_only_rows, variant_rows)
}

#[test]
fn shared_probe_cache_keeps_up_to_eight_profiles_per_variant_flat_across_members() {
    let raw_only = 4;
    let variant = 4;
    let full_probe_per_profile = (raw_only + variant) + variant;
    for profiles in [5, 8] {
        let (counts_k8, cap_k8) = run_multi_profile_rs_transition(profiles, 8, raw_only, variant);
        let (counts_k32, cap_k32) =
            run_multi_profile_rs_transition(profiles, 32, raw_only, variant);
        let total_k8: usize = counts_k8.iter().sum();
        let total_k32: usize = counts_k32.iter().sum();
        let expected_total = profiles * full_probe_per_profile;
        assert_eq!(
            total_k8, expected_total,
            "profiles={profiles} K=8 per-member probes={counts_k8:?}"
        );
        assert_eq!(
            total_k32, expected_total,
            "profiles={profiles} K=32 per-member probes={counts_k32:?}"
        );
        assert_eq!(cap_k8, 0.0, "profiles={profiles} K=8 must not overflow");
        assert_eq!(cap_k32, 0.0, "profiles={profiles} K=32 must not overflow");
        // Only the first member of each profile probes; every later member reuses both Raw and Variant.
        assert!(
            counts_k32[profiles..].iter().all(|&c| c == 0),
            "profiles={profiles} K=32 later members re-probed: {:?}",
            &counts_k32[profiles..]
        );
    }
}

#[test]
fn clean_transition_keeps_ninth_profile_and_caps_at_129th() {
    let raw_only = 4;
    let variant = 4;
    let full_probe_per_profile = (raw_only + variant) + variant;
    // 9 distinct wire profiles across 18 members (2 per profile) all fit in
    // the clean-transition maximum-only cache (128 per variant / 256 per group)
    // and reuse on every second member with zero probe_cache_cap fallbacks.
    let (counts, cap_fallbacks) = run_multi_profile_rs_transition(9, 18, raw_only, variant);
    let mut expected_nine = vec![full_probe_per_profile; 9];
    expected_nine.extend(std::iter::repeat_n(0, 9));
    assert_eq!(counts, expected_nine);
    assert_eq!(
        cap_fallbacks, 0.0,
        "9 clean-transition profiles must fit without probe_cache_cap overflow"
    );

    // 129 distinct wire profiles across 131 members: profiles 0..128 fill both
    // Raw and Variant caches (256 total maximum-only entries), profile 0 reuses
    // on member 129, and profile 128 overflows both Raw and Variant on both of
    // its members (2 * 2 = 4 ProbeCacheCap counts) while still delivering routes.
    let small_raw = 1;
    let small_variant = 1;
    let small_full = (small_raw + small_variant) + small_variant;
    let mut member_profiles: Vec<u64> = (0..129).collect();
    member_profiles.push(0);
    member_profiles.push(128);
    let (counts, cap_fallbacks) =
        run_multi_profile_rs_transition_with_profiles(&member_profiles, small_raw, small_variant);
    let mut expected = vec![small_full; 129];
    expected.push(0);
    expected.push(small_full);
    assert_eq!(counts, expected);
    assert_eq!(
        cap_fallbacks, 4.0,
        "each of the 2 members in the 129th profile overflows Raw and Variant once"
    );
}

#[test]
fn multi_variant_probe_cache_retires_cleanly_on_mid_probe_abort() {
    let next = community_chain(0xFDE8_2102);
    let MultiProfileRsFixture {
        mut manager,
        peers,
        mut receivers,
        probe_counters,
        expected_prefixes,
    } = setup_multi_profile_rs_fixture(5, 10, 4, 4);
    let mut reply = start_clean_transition(&mut manager, &peers, &next);
    // Advance ProbeAndPrepare until all 5 profiles have populated both Raw and Variant.
    for _ in 0..200 {
        let (phase, outcome) = step_parked_transition(&mut manager);
        assert_eq!(outcome, "continue", "unexpected early {phase} -> {outcome}");
        if probe_counters[..5]
            .iter()
            .all(|counter| counter.load(Ordering::Relaxed) == 12)
        {
            break;
        }
    }
    assert!(
        probe_counters[..5]
            .iter()
            .all(|counter| counter.load(Ordering::Relaxed) == 12),
        "expected all 5 profiles to populate Raw+Variant before abort: {:?}",
        probe_counters[..5]
            .iter()
            .map(|c| c.load(Ordering::Relaxed))
            .collect::<Vec<_>>()
    );
    // Mid-probe peer departure aborts the transition and retires the multi-variant cache.
    manager.handle_update(RibUpdate::PeerDown {
        peer: peers[9],
        session_id: manager.outbound_session_ids[&peers[9]],
    });
    let fallback_cause = loop {
        let pending = manager
            .pending_clean_policy_transition
            .take()
            .expect("parked transition must stay present until fallback");
        match manager.advance_clean_policy_transition(pending) {
            crate::manager::distribution::CleanPolicyTransitionAdvance::Continue(next) => {
                manager.pending_clean_policy_transition = Some(next);
            }
            crate::manager::distribution::CleanPolicyTransitionAdvance::Fallback(
                mut failed,
                cause,
            ) => {
                failed
                    .discard_uncommitted_transition(&mut manager)
                    .expect("fallback cleanup succeeds");
                if let Some(tx) = failed.take_reply() {
                    let _ = tx.send(Ok(
                        crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply { prepared_batch: None },
                    ));
                }
                break cause;
            }
            crate::manager::distribution::CleanPolicyTransitionAdvance::Committed(_) => {
                panic!("mid-probe peer departure must not commit");
            }
        }
    };
    assert_eq!(
        fallback_cause,
        crate::manager::initial_member_replay::PacedFallbackCause::SourceChanged
    );
    assert_eq!(
        reply.try_recv().unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
            prepared_batch: None
        }
    );
    assert!(manager.pending_clean_policy_transition.is_none());
    // Surviving peers received no partial transition update from the aborted run.
    for rx in &mut receivers[..9] {
        assert!(
            rx.try_recv().is_err(),
            "aborted transition must not emit partial updates to surviving peers"
        );
    }

    // A follow-up transition for the remaining 9 members commits cleanly.
    let mut follow_up = start_clean_transition(&mut manager, &peers[..9], &next);
    loop {
        let (phase, outcome) = step_parked_transition(&mut manager);
        match outcome {
            "continue" => {}
            "committed" => break,
            other => panic!("follow-up {phase} reached {other}"),
        }
    }
    assert_eq!(
        follow_up.try_recv().unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );
    assert_announced_prefixes(&mut receivers[..9], &expected_prefixes, Some(0xFDE8_2102));
}

#[test]
fn ordinary_distribution_ninth_profile_counts_probe_cache_cap_fallback() {
    let policy = community_chain(0xFDE8_2101);
    let from = Ipv4Addr::new(192, 0, 2, 42);
    let run = |profiles: usize| -> (Vec<usize>, f64) {
        let members = profiles * 2;
        let (mut manager, peers, mut receivers) =
            direct_clean_transition_fixture(&policy, members, 0, None, None);
        let probe_counters: Vec<Arc<AtomicUsize>> = peers
            .iter()
            .enumerate()
            .map(|(i, &peer)| {
                let (probes, _) = install_recording_encoder_with_profile(
                    &mut manager,
                    peer,
                    u64::try_from(i + 1).unwrap(),
                    u64::try_from(i % profiles).unwrap(),
                    65_535,
                    LengthRule::PrependedIsLong,
                );
                probes
            })
            .collect();
        let cap_before = counter_metric_value(
            &manager.metrics,
            "bgp_rib_paced_fallback_total",
            &[
                ("job", "grouped_distribution"),
                ("cause", "probe_cache_cap"),
            ],
        );
        let mut expected_prefixes = std::collections::BTreeSet::new();
        let routes: Vec<_> = (0..4)
            .map(|idx| {
                let p = Ipv4Prefix::new(Ipv4Addr::new(10, 184, 0, idx), 32);
                expected_prefixes.insert(Prefix::V4(p));
                crate::test_support::make_route_with_lp(p, from, 100)
            })
            .collect();
        churn_fixture_source(&mut manager, routes, vec![]);
        let cap_after = counter_metric_value(
            &manager.metrics,
            "bgp_rib_paced_fallback_total",
            &[
                ("job", "grouped_distribution"),
                ("cause", "probe_cache_cap"),
            ],
        );
        assert_announced_prefixes(&mut receivers, &expected_prefixes, Some(0xFDE8_2101));
        let counts = probe_counters
            .into_iter()
            .map(|c| c.load(Ordering::Relaxed))
            .collect();
        (counts, cap_after - cap_before)
    };

    let profile_pairs = |profiles: usize, counts: &[usize]| -> Vec<[usize; 2]> {
        let mut pairs: Vec<[usize; 2]> = (0..profiles)
            .map(|p| {
                let mut pair = [counts[p], counts[p + profiles]];
                pair.sort_unstable();
                pair
            })
            .collect();
        pairs.sort_unstable();
        pairs
    };

    let (counts_8, cap_8) = run(8);
    assert_eq!(cap_8, 0.0, "8 profiles fit without overflow");
    assert_eq!(profile_pairs(8, &counts_8), vec![[0, 4]; 8]);

    let (counts_9, cap_9) = run(9);
    assert_eq!(
        cap_9, 2.0,
        "both members in the 9th profile overflow ordinary grouped distribution"
    );
    let mut expected_9 = vec![[0, 4]; 8];
    expected_9.push([4, 4]);
    assert_eq!(profile_pairs(9, &counts_9), expected_9);
}
