use super::*;
use crate::manager::distribution::rs_control::{rs_control_route_rewrite, rs_control_suppressed};
use rustbgpd_wire::{AsPath, AsPathSegment};

fn control_route(key: Prefix, source: PeerId, std: Vec<u32>, large: Vec<LargeCommunity>) -> Route {
    let mut route = route(prefix(1), source);
    route.prefix = key;
    let mut attrs = vec![PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![64_400])],
    })];
    if !std.is_empty() {
        attrs.push(PathAttribute::Communities(std));
    }
    if !large.is_empty() {
        attrs.push(PathAttribute::LargeCommunities(large));
    }
    route.attributes = AttrSet::new(attrs);
    route
}

fn change(group: &mut GroupRibOut, key: Prefix, delta: &GroupDelta) {
    group.rs_adjust_before_commit(&[(key, 0)], &mut || {});
    group.apply_delta(delta);
    group.rs_adjust_after_commit(&[(key, 0)], &mut || {});
}

/// Identical post-policy attributes hide both suppress and prepend controls.
fn stripped_delta(source: &Route) -> GroupDelta {
    let mut delta = announce_route_delta(source.clone());
    delta.new.as_mut().unwrap().0.attributes =
        control_route(source.prefix, source.peer, vec![], vec![]).attributes;
    delta.policy_label = Some(chain_default_permit_label());
    delta
}

#[test]
fn rs_suppressed_counts_match_wire_across_source_and_control_changes() {
    let mut group = plain_group_with_chain(Some(strip_communities_chain(vec![RS_ASN])));
    assert!(!group.source_control_passthrough);
    let large = |f, t| LargeCommunity::new(RS_ASN, f, t);
    let v6 = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128));
    let mut sources = vec![
        control_route(
            prefix(1),
            MEMBER,
            vec![],
            vec![large(0, 0), large(1, TARGET_ASN), large(103, TARGET_ASN)],
        ),
        control_route(
            v6,
            OTHER2,
            vec![RS_ASN, (RS_ASN << 16) | TARGET_ASN, (RS_ASN << 16) | RS_ASN],
            vec![large(0, TARGET_ASN)],
        ),
        control_route(prefix(3), OTHER1, vec![TARGET_ASN, TARGET_ASN], vec![]),
    ];
    for src in &sources {
        group.apply_delta(&stripped_delta(src));
    }
    let members = [
        (MEMBER, (RS_ASN, TARGET_ASN)),
        (OTHER1, (RS_ASN, TARGET_ASN)),
        (OTHER2, (RS_ASN, 64_399)),
        (FOURTH, (RS_ASN + 1, TARGET_ASN)),
        (peer_v4(Ipv4Addr::LOCALHOST), (RS_ASN, RS_ASN)),
    ];
    for &(member, ctx) in &members {
        group.add_rs_member(member, ctx, &mut || {});
    }
    let check = |group: &GroupRibOut, sources: &[Route]| {
        for &(member, ctx) in &members {
            let wire = group.member_view_snapshot(member, Some(ctx), &HashSet::new());
            let mut expected = [0_u64; 2];
            for src in sources {
                let allowed = member != src.peer
                    && !rs_control_suppressed(
                        src.communities(),
                        src.large_communities(),
                        Some(ctx),
                    );
                let delivered = wire.get(&(src.prefix, 0));
                assert_eq!(
                    delivered.is_some(),
                    allowed,
                    "{member} {ctx:?} {}",
                    src.prefix
                );
                if let Some(delivered) = delivered {
                    let mut expected_wire = stripped_delta(src).new.unwrap().0;
                    rs_control_route_rewrite(
                        &mut expected_wire,
                        src.large_communities(),
                        Some(ctx),
                    );
                    assert_eq!(delivered.attributes, expected_wire.attributes);
                    expected[GroupRibOut::count_slot(&src.prefix)] += 1;
                }
            }
            assert_eq!(wire.len() as u64, expected.iter().sum::<u64>());
            assert_eq!(group.advertised_count_for(member), wire.len());
            let families: Vec<_> = [Afi::Ipv4, Afi::Ipv6]
                .into_iter()
                .zip(expected)
                .filter(|(_, n)| *n != 0)
                .map(|(afi, n)| ((afi, Safi::Unicast), n))
                .collect();
            assert_eq!(group.family_counts_for(member), families);
        }
    };
    check(&group, &sources);
    assert_eq!(
        group.member_view_snapshot(OTHER1, Some((RS_ASN, TARGET_ASN)), &HashSet::new())
            [&(prefix(1), 0)]
            .as_path()
            .unwrap()
            .len(),
        4
    );
    // Same source controls, different winning PeerId with the very same ASN.
    sources[0].peer = OTHER1;
    change(&mut group, prefix(1), &stripped_delta(&sources[0]));
    let removed = sources.pop().unwrap();
    change(
        &mut group,
        removed.prefix,
        &withdraw_delta(removed.prefix, Some(removed.peer)),
    );
    for &(m, ctx) in &members {
        group.remove_rs_member(m, true, &mut || {});
        group.add_rs_member(m, ctx, &mut || {});
    }
    check(&group, &sources);
}

#[test]
fn rs_suppressed_counts_reclassify_churn_and_retire_residue() {
    let mut group = empty_group();
    let key = prefix(1);
    let ctx = (1, 2);
    group.add_rs_member(MEMBER, ctx, &mut || {});
    for i in 0..24 {
        let source = peer_v4(Ipv4Addr::from(0xc000_0000 + i));
        for width in [3, 4, 3] {
            let staged = control_route(key, source, (1..=width).collect(), vec![]);
            change(&mut group, key, &announce_route_delta(staged));
            let residual = usize::from(width == 4);
            // Both indexes name the row for (RS=1,target=2); visit it once.
            assert_eq!(group.rs_member_visits(OTHER1, ctx), 2 * residual);
            let mut charged = 0;
            group.add_rs_member(OTHER1, ctx, &mut || charged += 1);
            assert_eq!(charged, 2 * residual);
            assert_eq!(group.advertised_count_for(OTHER1), 0);
            assert_eq!(group.advertised_count_for(MEMBER), 0);
            group.remove_rs_member(OTHER1, false, &mut || {});
            group.add_rs_member(OTHER2, (99, 77), &mut || {});
            assert_eq!(group.advertised_count_for(OTHER2), 1);
            group.remove_rs_member(OTHER2, false, &mut || {});
        }
        change(&mut group, key, &withdraw_delta(key, Some(source)));
        assert!(
            group.rs_counts.0.is_empty() && group.rs_named.is_empty() && group.rs_all.is_empty()
        );
    }
}

#[test]
fn rs_suppressed_counts_keep_wide_allows_out_of_source_counters() {
    const ROWS: u32 = 700;
    let mut controls = vec![LargeCommunity::new(RS_ASN, 0, 0)];
    controls.extend((1..=700).map(|t| LargeCommunity::new(RS_ASN, 1, t)));
    let template = control_route(prefix(1), OTHER1, vec![], controls);
    let mut group = empty_group();
    for i in 0..ROWS {
        let mut staged = template.clone();
        staged.prefix = growth_prefix(i);
        staged.peer = peer_v4(Ipv4Addr::from(0xc000_0000 + i));
        group.apply_delta(&announce_route_delta(staged));
    }
    group.index_prestaged_rs_slots(0..group.table.unicast_slot_count(), &mut || {});
    group.seal_prestaged_rs_index(&[], &mut || {});
    assert!(group.rs_counts.0.is_empty() && group.rs_named.is_empty());
    assert_eq!(
        group.rs_all.len(),
        ROWS as usize,
        "one posting per prefix, not 491,401 source/target cells"
    );
    assert_eq!(group.rs_member_visits(MEMBER, (RS_ASN, 700)), ROWS as usize);
    group.add_rs_member(MEMBER, (RS_ASN, 700), &mut || {});
    group.add_rs_member(OTHER2, (RS_ASN, 701), &mut || {});
    assert_eq!(group.advertised_count_for(MEMBER), ROWS as usize);
    assert_eq!(group.advertised_count_for(OTHER2), 0);
    let owner = peer_v4(Ipv4Addr::from(0xc000_0000));
    group.add_rs_member(owner, (RS_ASN, 700), &mut || {});
    assert_eq!(group.advertised_count_for(owner), ROWS as usize - 1);
}

#[test]
fn rs_suppressed_counts_page_compact_source_totals() {
    let mut group = empty_group();
    let template = control_route(prefix(1), OTHER1, vec![1, 2, 3], vec![]);
    for i in 0..64 {
        let mut staged = template.clone();
        staged.prefix = growth_prefix(i);
        staged.peer = peer_v4(Ipv4Addr::from(0xc000_0000 + i));
        group.apply_delta(&announce_route_delta(staged));
    }
    group.index_prestaged_rs_slots(0..group.table.unicast_slot_count(), &mut || {});
    let counters = group.rs_counts.0.len();
    assert_eq!(counters, 65 * 15);
    assert!(group.rs_tagged.values().all(|row| Arc::ptr_eq(
        row.seed.as_ref().unwrap().attrs.as_ref().unwrap(),
        &template.attributes
    )));
    println!(
        "scalar_cell_bytes={} seed_bytes={}",
        std::mem::size_of::<((Option<PeerId>, rs_counts::Term), [i64; 2])>(),
        std::mem::size_of::<rs_counts::Seed>()
    );
    let mut owner = OptionalGroupRetirement::new(group);
    let mut count_pages = 0;
    loop {
        let mut budget = 8;
        count_pages += 1;
        if owner.retire_page(&mut budget) {
            break;
        }
    }
    assert!(
        count_pages >= counters.div_ceil(8),
        "aggregate retirement cannot hide in the final drop"
    );
}

#[test]
fn rs_suppressed_counts_reseal_changed_otc_and_charge_discarded_index() {
    let mut group = empty_group();
    group.local_role = Some(BgpRole::Customer);
    let ctx = (RS_ASN, TARGET_ASN);
    let tagged = |source| control_route(prefix(1), source, vec![TARGET_ASN], vec![]);
    group.apply_delta(&announce_route_delta(tagged(MEMBER)));
    group.index_prestaged_rs_slots(0..group.table.unicast_slot_count(), &mut || {});
    // Changes after the scan, before the fenced take. The old indexed
    // source was the member; the new source is not, but OTC already blocks
    // its raw slot so RFC 7947 cannot subtract that slot again.
    let mut blocked = tagged(OTHER1);
    AttrSet::edit(&mut blocked.attributes, |attrs| {
        attrs.push(PathAttribute::OnlyToCustomer(64_496));
    });
    group.apply_delta(&announce_route_delta(blocked));
    group.seal_prestaged_rs_index(&[(prefix(1), 0)], &mut || {});
    group.add_rs_member(MEMBER, ctx, &mut || {});
    assert_eq!(group.rs_adjust_for(MEMBER), [0; 2]);
    group.remove_rs_member(MEMBER, true, &mut || {});
    group.apply_delta(&withdraw_delta(prefix(1), Some(OTHER1)));
    assert!(
        group.rs_member_visits(MEMBER, ctx) >= crate::manager::POLICY_TRANSITION_ROUTE_SLICE,
        "discarding a stale index consumes the stride even when the table is empty"
    );
    group.add_rs_member(MEMBER, ctx, &mut || {});
    assert_eq!(group.advertised_count_for(MEMBER), 0);
    assert!(group.rs_counts.0.is_empty() && group.rs_tagged.is_empty());
}

/// Count the install itself, not the one shared build. Five percent of
/// all rows are announce-only; a second five percent deny one heavy ASN.
#[test]
fn rs_suppressed_member_install_work() {
    const MEMBERS: u32 = 700;
    let mut cells = Vec::new();
    for rows in [400, 1_600] {
        let mut group = empty_group();
        for i in 0..rows {
            let mut candidate = route(growth_prefix(i), OTHER1);
            match i % 20 {
                0 => {
                    let mut attrs = candidate.attributes.to_vec();
                    attrs.push(PathAttribute::LargeCommunities(vec![
                        LargeCommunity::new(RS_ASN, 0, 0),
                        LargeCommunity::new(RS_ASN, 1, 1),
                    ]));
                    candidate.attributes = AttrSet::new(attrs);
                }
                1 => candidate = route_with_comm(growth_prefix(i), OTHER1, 2),
                _ => {}
            }
            group.apply_delta(&announce_route_delta(candidate));
        }
        let mut shared = 0;
        group.index_prestaged_rs_slots(0..group.table.unicast_slot_count(), &mut || shared += 1);
        group.seal_prestaged_rs_index(&[], &mut || shared += 1);
        let (mut visits, mut heavy, mut charged) = (0, 0, 0);
        for member in 1..=MEMBERS {
            let peer = peer_v4(Ipv4Addr::from(0xc000_0000 + member));
            let context = (RS_ASN, member);
            charged += group.rs_member_visits(peer, context);
            let mut this = 0;
            group.add_rs_member(peer, context, &mut || this += 1);
            visits += this;
            if member == 2 {
                heavy = this;
            }
            let suppressed = match member {
                1 => 0,
                2 => rows / 10,
                _ => rows / 20,
            };
            assert_eq!(
                group.advertised_count_for(peer),
                (rows - suppressed) as usize
            );
        }
        println!(
            "members={MEMBERS} rows={rows} shared={shared} install_checkpoints={visits} heavy={heavy} projected_visits={charged}"
        );
        cells.push((visits, heavy, charged));
    }
    assert_eq!(
        cells,
        [(0, 0, 0); 2],
        "suppressed rows must not be visited at member install"
    );
}

/// A standard `RS:T` allow alone undoes the `0:RS` announce-to-none for T.
#[test]
fn rs_suppressed_counts_honor_standard_allow_for_late_joiner() {
    let mut group = empty_group();
    let v6 = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128));
    let tags = vec![RS_ASN, (RS_ASN << 16) | TARGET_ASN];
    for src in [
        control_route(prefix(1), OTHER1, tags.clone(), vec![]),
        control_route(v6, OTHER2, tags, vec![]),
    ] {
        group.apply_delta(&announce_route_delta(src));
    }
    // The first member builds the index; the later ones are seeded from counts.
    group.add_rs_member(FOURTH, (RS_ASN, 64_399), &mut || {});
    let joiners = [
        (MEMBER, (RS_ASN, TARGET_ASN), [1, 1]),
        (OTHER1, (RS_ASN, TARGET_ASN), [0, 1]),
        (peer_v4(Ipv4Addr::LOCALHOST), (RS_ASN, 64_399), [0, 0]),
    ];
    for (member, ctx, expected) in joiners {
        assert_eq!(group.rs_member_visits(member, ctx), 0, "{member}");
        group.add_rs_member(member, ctx, &mut || {});
        let wire = group.member_view_snapshot(member, Some(ctx), &HashSet::new());
        let mut delivered = [0_u64; 2];
        for (key, _) in wire.keys() {
            delivered[GroupRibOut::count_slot(key)] += 1;
        }
        assert_eq!(delivered, expected, "{member}");
        assert_eq!(group.advertised_count_for(member), wire.len(), "{member}");
        let families: Vec<_> = [Afi::Ipv4, Afi::Ipv6]
            .into_iter()
            .zip(delivered)
            .filter(|(_, n)| *n != 0)
            .map(|(afi, n)| ((afi, Safi::Unicast), n))
            .collect();
        assert_eq!(group.family_counts_for(member), families, "{member}");
    }
}
