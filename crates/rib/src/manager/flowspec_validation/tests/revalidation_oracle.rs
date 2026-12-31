use super::*;

/// Ignore all retained validation state and cursors. With a single received
/// rule, selection must agree with the result of a fresh full-table walk.
fn scratch(flow: &FlowSpecRoute, cover: &Route, rib: &AdjRibIn) -> Feasibility {
    match feasibility::begin(flow, Some(cover), 65000) {
        ControlFlow::Break(result) => result,
        ControlFlow::Continue(mut check) => {
            for route in rib.iter() {
                if check.visit(route).is_break() {
                    break;
                }
            }
            check.finish()
        }
    }
}

#[test]
fn flowspec_replacement_matches_scratch_at_every_pause() {
    let budget = u32::try_from(VALIDATION_VISITS_PER_TURN).unwrap();
    let paths = 3 * budget + 1;
    let mut seed = 0x9117_u32;
    for pause in 1..=3 {
        for _ in 0..8 {
            let (mut manager, _tx, mut flow, mut cover) = fixture();
            let rib = manager.ribs.get_mut(&flow.peer).unwrap();
            for id in 1..=paths {
                rib.insert(child(&cover, id, 65001));
            }
            let mut last = 0;
            for _ in 0..pause {
                assert!(manager.process_flowspec_validation_chunk());
                let job = manager.flowspec_validation.active.as_ref().unwrap();
                let (_, cursor) = job.after.unwrap();
                assert!((1..=budget).contains(&(cursor - last)));
                last = cursor;
            }

            // Vary replacement, cover and more-specific paths independently.
            // The low three bits cycle through all eight combinations.
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let rule_as = 65002 + (seed & 1);
            let cover_as = 65002 + ((seed >> 1) & 1);
            flow.attributes = AttrSet::new(vec![path(rule_as)]);
            manager
                .ribs
                .get_mut(&flow.peer)
                .unwrap()
                .insert_flowspec(flow.clone());
            manager.recompute_and_distribute_flowspec(&HashSet::from([flow.selection_key()]));

            cover.attributes = AttrSet::new(vec![path(cover_as)]);
            let rib = manager.ribs.get_mut(&flow.peer).unwrap();
            rib.insert(cover.clone());
            let conflict = 1 + seed % paths;
            for id in 1..=paths {
                let asn = if seed & 4 != 0 && id == conflict {
                    65004
                } else {
                    cover_as
                };
                rib.insert(child(&cover, id, asn));
            }
            let expected = scratch(&flow, &cover, rib);
            manager
                .loc_rib
                .recompute(cover.prefix, std::iter::once(&cover));
            let changed = HashSet::from([cover.prefix, child(&cover, 1, cover_as).prefix]);
            manager.invalidate_flowspec_dependencies(&changed);
            drain(&mut manager);

            let id = (flow.selection_key(), flow.peer, flow.path_id);
            let candidate = manager.flowspec_validation.candidate(&id).unwrap();
            assert!(!candidate.pending);
            assert_eq!(
                candidate.completed,
                Some(expected),
                "pause={pause} seed={seed}"
            );
            assert_eq!(
                selected(&manager, &flow),
                expected == Feasibility::Feasible,
                "pause={pause} seed={seed}"
            );
        }
    }
}
