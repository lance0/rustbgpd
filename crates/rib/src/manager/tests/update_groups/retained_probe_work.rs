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
