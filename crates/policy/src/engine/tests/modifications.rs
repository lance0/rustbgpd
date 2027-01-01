use super::*;

// -----------------------------------------------------------------------
// Policy with modifications
// -----------------------------------------------------------------------

#[test]
fn evaluate_returns_modifications() {
    let pl = Policy {
        entries: vec![PolicyStatement {
            prefix: None,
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
        }],
        default_action: PolicyAction::Deny,
    };
    let r = evaluate_policy(
        Some(&pl),
        v4_prefix([10, 0, 0, 0], 8),
        &[],
        &[],
        &[],
        "",
        0,
        RpkiValidation::NotFound,
    );
    assert_eq!(r.action, PolicyAction::Permit);
    assert_eq!(r.modifications.set_local_pref, Some(200));
}
// -----------------------------------------------------------------------
// apply_modifications
// -----------------------------------------------------------------------
use rustbgpd_wire::{AsPath, AsPathSegment, PathAttribute};

#[test]
fn apply_set_local_pref_absent() {
    let mut attrs = vec![PathAttribute::Origin(rustbgpd_wire::Origin::Igp)];
    let mods = RouteModifications {
        set_local_pref: Some(200),
        ..Default::default()
    };
    apply_modifications(&mut attrs, &mods);
    assert!(
        attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::LocalPref(200)))
    );
}

#[test]
fn apply_set_local_pref_present() {
    let mut attrs = vec![PathAttribute::LocalPref(100)];
    let mods = RouteModifications {
        set_local_pref: Some(200),
        ..Default::default()
    };
    apply_modifications(&mut attrs, &mods);
    assert_eq!(
        attrs
            .iter()
            .filter(|a| matches!(a, PathAttribute::LocalPref(_)))
            .count(),
        1
    );
    assert!(
        attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::LocalPref(200)))
    );
}

#[test]
fn apply_set_med() {
    let mut attrs = vec![];
    let mods = RouteModifications {
        set_med: Some(50),
        ..Default::default()
    };
    apply_modifications(&mut attrs, &mods);
    assert!(attrs.iter().any(|a| matches!(a, PathAttribute::Med(50))));
}

#[test]
fn apply_community_add_remove() {
    let c1 = (65001u32 << 16) | 0x0064;
    let c2 = (65001u32 << 16) | 0x00C8;
    let mut attrs = vec![PathAttribute::Communities(vec![c1])];
    let mods = RouteModifications {
        communities_add: vec![c2],
        communities_remove: vec![c1],
        ..Default::default()
    };
    apply_modifications(&mut attrs, &mods);
    let comms = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::Communities(c) => Some(c),
            _ => None,
        })
        .unwrap();
    assert!(!comms.contains(&c1));
    assert!(comms.contains(&c2));
}

#[test]
fn apply_community_add_remove_preserves_order_and_legacy_attr_position() {
    let c1 = (65001u32 << 16) | 0x0064;
    let c2 = (65001u32 << 16) | 0x00C8;
    let c3 = (65001u32 << 16) | 0x012C;
    let mut attrs = vec![
        PathAttribute::Communities(vec![c1, c2]),
        PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
    ];
    let mods = RouteModifications {
        communities_add: vec![c2, c3, c3],
        communities_remove: vec![c1],
        ..Default::default()
    };

    apply_modifications(&mut attrs, &mods);

    assert!(matches!(
        attrs.as_slice(),
        [
            PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
            PathAttribute::Communities(_)
        ]
    ));
    let comms = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::Communities(c) => Some(c),
            _ => None,
        })
        .unwrap();
    assert_eq!(comms, &[c2, c3]);
}

#[test]
fn apply_community_mods_collapses_duplicate_attributes() {
    // A route carrying two Communities attributes (malformed but
    // wire-reachable): the merged match+extract closure removes every
    // matching attribute and keeps the first's values, with no panic
    // from a predicate/extractor disagreement (LAN-175).
    let c1 = (65001u32 << 16) | 0x0064;
    let c2 = (65001u32 << 16) | 0x00C8;
    let c3 = (65001u32 << 16) | 0x012C;
    let mut attrs = vec![
        PathAttribute::Communities(vec![c1]),
        PathAttribute::Communities(vec![c2]),
    ];
    let mods = RouteModifications {
        communities_add: vec![c3],
        ..Default::default()
    };

    apply_modifications(&mut attrs, &mods);

    let comms: Vec<&Vec<u32>> = attrs
        .iter()
        .filter_map(|a| match a {
            PathAttribute::Communities(c) => Some(c),
            _ => None,
        })
        .collect();
    assert_eq!(comms.len(), 1, "duplicate community attributes collapsed");
    // First attribute's value survives (first-attr-wins), plus the add;
    // the second attribute's value is dropped.
    assert_eq!(comms[0], &vec![c1, c3]);
}

#[test]
fn merge_exact_community_lists_preserves_later_wins_order() {
    let c1 = (65001u32 << 16) | 0x0064;
    let c2 = (65001u32 << 16) | 0x00C8;
    let c3 = (65001u32 << 16) | 0x012C;
    let c4 = (65001u32 << 16) | 0x0190;
    let c5 = (65001u32 << 16) | 0x01F4;
    let mut merged = RouteModifications {
        communities_add: vec![c1, c2],
        communities_remove: vec![c3],
        ..Default::default()
    };
    merged.merge_from(RouteModifications {
        communities_add: vec![c3, c4, c4],
        communities_remove: vec![c2, c5],
        ..Default::default()
    });

    assert_eq!(merged.communities_add, vec![c1, c3, c4, c4]);
    assert_eq!(merged.communities_remove, vec![c2, c5]);
}

#[test]
fn merge_exact_large_community_lists_preserves_later_wins_order() {
    let lc1 = LargeCommunity::new(65001, 1, 100);
    let lc2 = LargeCommunity::new(65001, 1, 200);
    let lc3 = LargeCommunity::new(65001, 1, 300);
    let lc4 = LargeCommunity::new(65001, 1, 400);
    let lc5 = LargeCommunity::new(65001, 1, 500);
    let mut merged = RouteModifications {
        large_communities_add: vec![lc1, lc2],
        large_communities_remove: vec![lc3],
        ..Default::default()
    };
    merged.merge_from(RouteModifications {
        large_communities_add: vec![lc3, lc4, lc4],
        large_communities_remove: vec![lc2, lc5],
        ..Default::default()
    });

    assert_eq!(merged.large_communities_add, vec![lc1, lc3, lc4, lc4]);
    assert_eq!(merged.large_communities_remove, vec![lc2, lc5]);
}

#[test]
fn merge_exact_community_lists_set_path_preserves_later_wins_order() {
    // Drive merge_from with >4-element add/remove lists on both sides so the
    // adaptive set-backed conflict check (use_exact_list_set: each len > 4 and
    // product > 32) runs instead of the small-input linear scan. The output
    // must be byte-identical to the linear path: retain_without keeps surviving
    // items in original order, a later add cancels an earlier remove (and vice
    // versa), and the trailing un-deduped extend is preserved.
    let c = |n: u16| (65001u32 << 16) | u32::from(n);
    let mut merged = RouteModifications {
        communities_add: vec![c(1), c(2), c(3), c(4), c(5), c(6)],
        communities_remove: vec![c(20), c(21), c(22), c(10), c(11), c(12)],
        ..Default::default()
    };
    merged.merge_from(RouteModifications {
        communities_add: vec![c(10), c(11), c(12), c(13), c(14), c(15)],
        communities_remove: vec![c(2), c(4), c(6), c(7), c(8), c(9)],
        ..Default::default()
    });

    // add = retain_without([1..=6], new_remove=[2,4,6,7,8,9]) ++ new_add
    assert_eq!(
        merged.communities_add,
        vec![c(1), c(3), c(5), c(10), c(11), c(12), c(13), c(14), c(15)]
    );
    // remove = retain_without([20,21,22,10,11,12], new_add=[10..=15]) ++ new_remove;
    // the later add of c(10..12) cancels their earlier removal (later-wins).
    assert_eq!(
        merged.communities_remove,
        vec![c(20), c(21), c(22), c(2), c(4), c(6), c(7), c(8), c(9)]
    );
}

#[test]
fn apply_extended_community_remove_matches_semantic_equivalent() {
    let mut attrs = vec![PathAttribute::ExtendedCommunities(vec![make_rt_as4(
        65001, 100,
    )])];
    let mods = RouteModifications {
        extended_communities_remove: vec![make_rt(65001, 100)],
        ..Default::default()
    };
    apply_modifications(&mut attrs, &mods);
    assert!(
        !attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::ExtendedCommunities(_)))
    );
}

#[test]
fn apply_extended_community_add_avoids_semantic_duplicate() {
    let existing = make_rt_as4(65001, 100);
    let mut attrs = vec![PathAttribute::ExtendedCommunities(vec![existing])];
    let mods = RouteModifications {
        extended_communities_add: vec![make_rt(65001, 100)],
        ..Default::default()
    };
    apply_modifications(&mut attrs, &mods);
    let ecs = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::ExtendedCommunities(c) => Some(c),
            _ => None,
        })
        .unwrap();
    assert_eq!(ecs, &[existing]);
}

#[test]
fn apply_large_community_add_remove() {
    let lc1 = LargeCommunity::new(65001, 100, 200);
    let lc2 = LargeCommunity::new(65001, 300, 400);
    let mut attrs = vec![PathAttribute::LargeCommunities(vec![lc1])];
    let mods = RouteModifications {
        large_communities_add: vec![lc2],
        large_communities_remove: vec![lc1],
        ..Default::default()
    };
    apply_modifications(&mut attrs, &mods);
    let lcs = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::LargeCommunities(c) => Some(c),
            _ => None,
        })
        .unwrap();
    assert!(!lcs.contains(&lc1));
    assert!(lcs.contains(&lc2));
}

#[test]
fn no_op_modifications_preserve_all_partial_variants() {
    let attrs = vec![
        PathAttribute::CommunitiesPartial(vec![1]),
        PathAttribute::ExtendedCommunitiesPartial(vec![make_rt(65_001, 100)]),
        PathAttribute::LargeCommunitiesPartial(vec![LargeCommunity::new(65_001, 1, 100)]),
        PathAttribute::PmsiTunnelPartial(rustbgpd_wire::PmsiTunnel::for_evpn_ingress_replication(
            100,
            "192.0.2.1".parse().unwrap(),
        )),
    ];
    let mut modified = attrs.clone();
    apply_modifications(&mut modified, &RouteModifications::default());
    assert_eq!(modified, attrs);
}

#[test]
fn community_modifications_retain_partial_on_existing_attributes() {
    let c1 = (65_001u32 << 16) | 0x0064;
    let c2 = (65_001u32 << 16) | 0x00c8;
    let ec1 = make_rt(65_001, 100);
    let ec2 = make_rt(65_001, 200);
    let lc1 = LargeCommunity::new(65_001, 1, 100);
    let lc2 = LargeCommunity::new(65_001, 1, 200);
    let mut attrs = vec![
        PathAttribute::CommunitiesPartial(vec![c1]),
        PathAttribute::ExtendedCommunitiesPartial(vec![ec1]),
        PathAttribute::LargeCommunitiesPartial(vec![lc1]),
    ];

    apply_modifications(
        &mut attrs,
        &RouteModifications {
            communities_add: vec![c2],
            communities_remove: vec![c1],
            extended_communities_add: vec![ec2],
            extended_communities_remove: vec![ec1],
            large_communities_add: vec![lc2],
            large_communities_remove: vec![lc1],
            ..Default::default()
        },
    );

    assert!(matches!(
        attrs.as_slice(),
        [
            PathAttribute::CommunitiesPartial(values),
            PathAttribute::ExtendedCommunitiesPartial(extended),
            PathAttribute::LargeCommunitiesPartial(large),
        ] if values == &[c2] && extended == &[ec2] && large == &[lc2]
    ));
}

#[test]
fn removing_all_community_values_removes_partial_attributes() {
    let community = (65_001u32 << 16) | 0x0064;
    let extended = make_rt(65_001, 100);
    let large = LargeCommunity::new(65_001, 1, 100);
    let mut attrs = vec![
        PathAttribute::CommunitiesPartial(vec![community]),
        PathAttribute::ExtendedCommunitiesPartial(vec![extended]),
        PathAttribute::LargeCommunitiesPartial(vec![large]),
    ];

    apply_modifications(
        &mut attrs,
        &RouteModifications {
            communities_remove: vec![community],
            extended_communities_remove: vec![extended],
            large_communities_remove: vec![large],
            ..Default::default()
        },
    );

    assert_eq!(attrs.len(), 0);
}

#[test]
fn absent_community_synthesis_is_canonical() {
    let community = (65_001u32 << 16) | 0x0064;
    let extended = make_rt(65_001, 100);
    let large = LargeCommunity::new(65_001, 1, 100);
    let mut attrs = Vec::new();

    apply_modifications(
        &mut attrs,
        &RouteModifications {
            communities_add: vec![community],
            extended_communities_add: vec![extended],
            large_communities_add: vec![large],
            ..Default::default()
        },
    );

    assert!(
        attrs.iter().any(
            |attr| matches!(attr, PathAttribute::Communities(values) if values == &[community])
        )
    );
    assert!(attrs.iter().any(
        |attr| matches!(attr, PathAttribute::ExtendedCommunities(values) if values == &[extended])
    ));
    assert!(
        attrs.iter().any(
            |attr| matches!(attr, PathAttribute::LargeCommunities(values) if values == &[large])
        )
    );
}

#[test]
fn apply_as_path_prepend_existing() {
    let mut attrs = vec![PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![65002, 65003])],
    })];
    let mods = RouteModifications {
        as_path_prepend: vec![crate::AsPathPrepend::asn(65001, 2)],
        ..Default::default()
    };
    apply_modifications(&mut attrs, &mods);
    let path = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    match &path.segments[0] {
        AsPathSegment::AsSequence(seq) => {
            assert_eq!(seq, &[65001, 65001, 65002, 65003]);
        }
        AsPathSegment::AsSet(_) => panic!("expected AS_SEQUENCE"),
    }
}

#[test]
fn apply_as_path_prepend_empty() {
    let mut attrs = vec![];
    let mods = RouteModifications {
        as_path_prepend: vec![crate::AsPathPrepend::asn(65001, 3)],
        ..Default::default()
    };
    apply_modifications(&mut attrs, &mods);
    let path = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    match &path.segments[0] {
        AsPathSegment::AsSequence(seq) => {
            assert_eq!(seq, &[65001, 65001, 65001]);
        }
        AsPathSegment::AsSet(_) => panic!("expected AS_SEQUENCE"),
    }
}

#[test]
fn apply_as_path_prepend_avoids_first_segment_overflow() {
    let long_seq: Vec<u32> = (0..250).map(|i| 65002 + i).collect();
    let mut attrs = vec![PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(long_seq.clone())],
    })];
    let mods = RouteModifications {
        as_path_prepend: vec![crate::AsPathPrepend::asn(65001, 10)],
        ..Default::default()
    };
    apply_modifications(&mut attrs, &mods);
    let path = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    assert_eq!(path.segments.len(), 2);
    match &path.segments[0] {
        AsPathSegment::AsSequence(seq) => {
            assert_eq!(seq.len(), 10);
            assert!(seq.iter().all(|asn| *asn == 65001));
        }
        AsPathSegment::AsSet(_) => panic!("expected AS_SEQUENCE"),
    }
    match &path.segments[1] {
        AsPathSegment::AsSequence(seq) => assert_eq!(seq, &long_seq),
        AsPathSegment::AsSet(_) => panic!("expected AS_SEQUENCE"),
    }
}

#[test]
fn apply_next_hop_self() {
    let mut attrs = vec![];
    let mods = RouteModifications {
        set_next_hop: Some(NextHopAction::Self_),
        ..Default::default()
    };
    let nh = apply_modifications(&mut attrs, &mods);
    assert_eq!(nh, Some(NextHopAction::Self_));
}

#[test]
fn apply_noop_default() {
    let orig = vec![PathAttribute::Origin(rustbgpd_wire::Origin::Igp)];
    let mut attrs = orig.clone();
    let mods = RouteModifications::default();
    let nh = apply_modifications(&mut attrs, &mods);
    assert!(nh.is_none());
    assert_eq!(attrs, orig);
}

/// LAN-296 wire-boundary pins for the prepend mutation site: the
/// leading `AS_SEQUENCE` length field is a u8 (RFC 4271 §4.3), so a
/// prepend that would push it past 255 must open a new segment —
/// exactly at the boundary, not just far past it.
#[test]
fn apply_as_path_prepend_segment_boundary_254_plus_3() {
    let long_seq: Vec<u32> = (0..254).map(|i| 64000 + i).collect();
    let mut attrs = vec![PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(long_seq.clone())],
    })];
    let mods = RouteModifications {
        as_path_prepend: vec![crate::AsPathPrepend::asn(65001, 3)],
        ..Default::default()
    };
    apply_modifications(&mut attrs, &mods);
    let path = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    // 254 + 3 = 257 > 255: a fresh leading segment of exactly the
    // prepended ASNs, original segment untouched.
    assert_eq!(path.segments.len(), 2);
    assert_eq!(
        path.segments[0],
        AsPathSegment::AsSequence(vec![65001, 65001, 65001])
    );
    assert_eq!(path.segments[1], AsPathSegment::AsSequence(long_seq));
}

#[test]
fn apply_as_path_prepend_segment_boundary_255_plus_1() {
    let full_seq: Vec<u32> = (0..255).map(|i| 64000 + i).collect();
    let mut attrs = vec![PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(full_seq.clone())],
    })];
    let mods = RouteModifications {
        as_path_prepend: vec![crate::AsPathPrepend::asn(65001, 1)],
        ..Default::default()
    };
    apply_modifications(&mut attrs, &mods);
    let path = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    assert_eq!(path.segments.len(), 2);
    assert_eq!(path.segments[0], AsPathSegment::AsSequence(vec![65001]));
    assert_eq!(path.segments[1], AsPathSegment::AsSequence(full_seq));
}

/// 254 + 1 = 255 still fits: no new segment.
#[test]
fn apply_as_path_prepend_segment_boundary_254_plus_1_fits() {
    let long_seq: Vec<u32> = (0..254).map(|i| 64000 + i).collect();
    let mut attrs = vec![PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(long_seq)],
    })];
    let mods = RouteModifications {
        as_path_prepend: vec![crate::AsPathPrepend::asn(65001, 1)],
        ..Default::default()
    };
    apply_modifications(&mut attrs, &mods);
    let path = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    assert_eq!(path.segments.len(), 1);
    match &path.segments[0] {
        AsPathSegment::AsSequence(seq) => {
            assert_eq!(seq.len(), 255);
            assert_eq!(seq[0], 65001);
        }
        AsPathSegment::AsSet(_) => panic!("expected AS_SEQUENCE"),
    }
}

/// Prepends accumulate across merges, literal and computed alike: the
/// later merge's actions run after the earlier one's, and an empty merge
/// leaves them alone.
#[test]
fn merge_accumulates_prepends_in_order() {
    use crate::engine::PrependAs;
    use crate::{AsPathPrepend, PrependAsn};

    let origin = AsPathPrepend {
        asn: PrependAsn::Computed(PrependAs::OriginAs),
        count: 2,
    };
    let mut mods = RouteModifications {
        as_path_prepend: vec![origin],
        ..Default::default()
    };
    mods.merge_from(RouteModifications {
        as_path_prepend: vec![AsPathPrepend::asn(65001, 1)],
        ..Default::default()
    });
    mods.merge_from(RouteModifications::default());
    assert_eq!(mods.as_path_prepend, [origin, AsPathPrepend::asn(65001, 1)]);
}

/// The later prepend lands to the left: IOS-XR's documented
/// `prepend as-path 2.5 3` then `prepend as-path 666.5 2` places
/// `666.5 666.5 2.5 2.5 2.5` in front of the path.
#[test]
fn later_prepends_land_to_the_left() {
    use crate::AsPathPrepend;
    let asdot = |high: u32, low: u32| (high << 16) | low;
    let mods = RouteModifications {
        as_path_prepend: vec![
            AsPathPrepend::asn(asdot(2, 5), 3),
            AsPathPrepend::asn(asdot(666, 5), 2),
        ],
        ..Default::default()
    };
    let expected = [
        asdot(666, 5),
        asdot(666, 5),
        asdot(2, 5),
        asdot(2, 5),
        asdot(2, 5),
    ];
    assert_eq!(mods.prepended_asns(), expected);
    assert_eq!(mods.prepend_len(), 5);
    let mut attrs = vec![PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![64500])],
    })];
    apply_modifications(&mut attrs, &mods);
    let PathAttribute::AsPath(path) = &attrs[0] else {
        panic!("AS_PATH kept");
    };
    let mut leading = expected.to_vec();
    leading.push(64500);
    assert_eq!(path.segments, [AsPathSegment::AsSequence(leading)]);
}

#[test]
fn same_as_matches_derived_equality() {
    let lp = |v| RouteModifications {
        set_local_pref: Some(v),
        ..RouteModifications::default()
    };
    let comm = |add: Vec<u32>, remove: Vec<u32>| RouteModifications {
        communities_add: add,
        communities_remove: remove,
        ..RouteModifications::default()
    };
    let variants = [
        RouteModifications::default(),
        lp(100),
        lp(200),
        comm(vec![], vec![]),
        comm(vec![1], vec![]),
        comm(vec![2], vec![]),
        comm(vec![], vec![1]),
        comm(vec![1, 2], vec![]),
        RouteModifications {
            large_communities_add: vec![LargeCommunity::new(1, 2, 3)],
            ..RouteModifications::default()
        },
        RouteModifications {
            as_path_prepend: vec![crate::AsPathPrepend::asn(65_000, 2)],
            ..RouteModifications::default()
        },
    ];
    // Two distinct values per field, so dropping any one comparison
    // from `same_as` makes a pair that `==` separates compare equal.
    let per_field: [fn(u32) -> RouteModifications; 13] = [
        |v: u32| RouteModifications {
            set_local_pref: Some(v),
            ..RouteModifications::default()
        },
        |v: u32| RouteModifications {
            set_med: Some(v),
            ..RouteModifications::default()
        },
        |v: u32| RouteModifications {
            set_next_hop: Some(NextHopAction::Specific(IpAddr::V4(Ipv4Addr::from(v)))),
            ..RouteModifications::default()
        },
        |v: u32| RouteModifications {
            communities_add: vec![v],
            ..RouteModifications::default()
        },
        |v: u32| RouteModifications {
            communities_remove: vec![v],
            ..RouteModifications::default()
        },
        |v: u32| RouteModifications {
            extended_communities_add: vec![ExtendedCommunity::new(u64::from(v))],
            ..RouteModifications::default()
        },
        |v: u32| RouteModifications {
            extended_communities_remove: vec![ExtendedCommunity::new(u64::from(v))],
            ..RouteModifications::default()
        },
        |v: u32| RouteModifications {
            large_communities_add: vec![LargeCommunity::new(v, 0, 0)],
            ..RouteModifications::default()
        },
        |v: u32| RouteModifications {
            large_communities_remove: vec![LargeCommunity::new(v, 0, 0)],
            ..RouteModifications::default()
        },
        |v: u32| RouteModifications {
            as_path_prepend: vec![crate::AsPathPrepend::asn(v, 1)],
            ..RouteModifications::default()
        },
        |v: u32| RouteModifications {
            as_path_prepend: vec![crate::AsPathPrepend {
                asn: crate::PrependAsn::Computed(PrependAs::PeerAs),
                count: u8::try_from(v).unwrap(),
            }],
            ..RouteModifications::default()
        },
        |v: u32| RouteModifications {
            set_local_pref_computed: Some(Arc::new(crate::ir::ValueExpr::Const(v))),
            ..RouteModifications::default()
        },
        |v: u32| RouteModifications {
            set_med_computed: Some(Arc::new(crate::ir::ValueExpr::Const(v))),
            ..RouteModifications::default()
        },
    ];
    let variants: Vec<RouteModifications> = variants
        .into_iter()
        .chain(per_field.iter().flat_map(|make| [make(1), make(2)]))
        .collect();
    for a in &variants {
        for b in &variants {
            assert_eq!(a.same_as(b), a == b, "{a:?} vs {b:?}");
        }
    }
}

/// An IPv4 `set next-hop` does not apply to an IPv6-NLRI route: unicast
/// (RFC 2545 §3), labeled unicast (RFC 8277) or `VPNv6` (RFC 4659 §3.2.1). An
/// IPv6 one on an IPv4-NLRI route stays (RFC 8950). Both the chain and the
/// single-policy evaluators agree.
#[test]
fn set_next_hop_applies_by_family() {
    let ipv4 = NextHopAction::Specific(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)));
    let ipv6 = NextHopAction::Specific("2001:db8::9".parse().unwrap());
    let self_ = NextHopAction::Self_;
    let v6_route = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
        "2001:db8:1::".parse().unwrap(),
        48,
    ));
    let v4_route = v4_prefix([10, 0, 0, 0], 8);
    for (prefix, family, action, applies) in [
        (v6_route, RouteFamily::Ipv6Unicast, &ipv4, false),
        (v6_route, RouteFamily::Ipv6Unicast, &ipv6, true),
        (v6_route, RouteFamily::Ipv6Unicast, &self_, true),
        (v4_route, RouteFamily::Ipv4Unicast, &ipv4, true),
        (v4_route, RouteFamily::Ipv4Unicast, &ipv6, true),
        (v4_route, RouteFamily::Ipv4Unicast, &self_, true),
        // Labeled-unicast and VPN routes keep their received next hop: the
        // labels are bound there (RFC 8277 §3.2.2), so no action applies.
        (v6_route, RouteFamily::Ipv6LabeledUnicast, &ipv4, false),
        (v6_route, RouteFamily::Ipv6LabeledUnicast, &ipv6, false),
        (v6_route, RouteFamily::Ipv6LabeledUnicast, &self_, false),
        (v6_route, RouteFamily::Vpnv6, &ipv4, false),
        (v6_route, RouteFamily::Vpnv6, &ipv6, false),
        (v6_route, RouteFamily::Vpnv6, &self_, false),
        (v4_route, RouteFamily::Ipv4LabeledUnicast, &ipv4, false),
        (v4_route, RouteFamily::Ipv4LabeledUnicast, &ipv6, false),
        (v4_route, RouteFamily::Ipv4LabeledUnicast, &self_, false),
        (v4_route, RouteFamily::Vpnv4, &ipv4, false),
        (v4_route, RouteFamily::Vpnv4, &ipv6, false),
        (v4_route, RouteFamily::Vpnv4, &self_, false),
        // EVPN routes carry VNI/MPLS labels bound to the advertising PE/VTEP
        // (RFC 7432 §7, RFC 8365 §5.1.3), so no next-hop action applies.
        (v4_route, RouteFamily::Evpn, &ipv4, false),
        (v4_route, RouteFamily::Evpn, &ipv6, false),
        (v4_route, RouteFamily::Evpn, &self_, false),
        // RTC and BGP-LS honor explicit next-hop overrides but do not resolve
        // next-hop self on export.
        (v4_route, RouteFamily::RtConstrain, &ipv4, true),
        (v4_route, RouteFamily::RtConstrain, &ipv6, true),
        (v4_route, RouteFamily::RtConstrain, &self_, false),
        (v4_route, RouteFamily::BgpLs, &ipv4, true),
        (v4_route, RouteFamily::BgpLs, &ipv6, true),
        (v4_route, RouteFamily::BgpLs, &self_, false),
        (v4_route, RouteFamily::BgpLsVpn, &ipv4, true),
        (v4_route, RouteFamily::BgpLsVpn, &ipv6, true),
        (v4_route, RouteFamily::BgpLsVpn, &self_, false),
        // FlowSpec routes carry no wire next hop (NH-Len 0, RFC 8955/8956).
        (v4_route, RouteFamily::Ipv4Flowspec, &ipv4, false),
        (v4_route, RouteFamily::Ipv4Flowspec, &ipv6, false),
        (v4_route, RouteFamily::Ipv4Flowspec, &self_, false),
        (v6_route, RouteFamily::Ipv6Flowspec, &ipv4, false),
        (v6_route, RouteFamily::Ipv6Flowspec, &ipv6, false),
        (v6_route, RouteFamily::Ipv6Flowspec, &self_, false),
        (v4_route, RouteFamily::Vpnv4Flowspec, &ipv4, false),
        (v4_route, RouteFamily::Vpnv4Flowspec, &ipv6, false),
        (v4_route, RouteFamily::Vpnv4Flowspec, &self_, false),
        (v6_route, RouteFamily::Vpnv6Flowspec, &ipv4, false),
        (v6_route, RouteFamily::Vpnv6Flowspec, &ipv6, false),
        (v6_route, RouteFamily::Vpnv6Flowspec, &self_, false),
    ] {
        let mut statement = stmt(None, PolicyAction::Permit, vec![]);
        statement.modifications.set_next_hop = Some(action.clone());
        let policy = Policy {
            entries: vec![statement],
            default_action: PolicyAction::Deny,
        };
        let mut route = ctx(prefix, &[], &[], &[], "", 0, RpkiValidation::NotFound);
        route.family = Some(family);
        assert_eq!(
            action.applies_to(&route),
            applies,
            "applies_to {family:?} {action:?}"
        );
        let expected = applies.then(|| action.clone());
        let chain = PolicyChain::new(vec![policy.clone()]);
        assert_eq!(
            chain.evaluate(&route).modifications.set_next_hop,
            expected,
            "chain {family:?} {action:?}"
        );
    }
}

/// The pairwise extended-community equivalence the identity replaced:
/// Route Target and Route Origin by decoded pair, everything else raw.
fn pairwise_equivalent(a: ExtendedCommunity, b: ExtendedCommunity) -> bool {
    match (a.route_target(), b.route_target()) {
        (Some(x), Some(y)) => x == y,
        _ => match (a.route_origin(), b.route_origin()) {
            (Some(x), Some(y)) => x == y,
            _ => a == b,
        },
    }
}

#[test]
fn ext_community_identity_matches_pairwise_equivalence() {
    let values = [
        // RT 65000:1 as 2-octet AS, 4-octet AS and IPv4 (0.0.253.232).
        0x0002_FDE8_0000_0001,
        0x0202_0000_FDE8_0001,
        0x0102_0000_FDE8_0001,
        // RO with the same pair, and the RT with another local value.
        0x0003_FDE8_0000_0001,
        0x0103_0000_FDE8_0001,
        0x0002_FDE8_0000_0002,
        // Non-RT/RO values, including one sharing the RT's value bytes.
        0x0006_FDE8_0000_0001,
        0x4300_0000_0000_0000,
        0x4300_0000_0000_0002,
        0x0302_0000_0000_000C,
    ]
    .map(ExtendedCommunity::new);
    let mut equivalent_pairs = 0;
    for a in values {
        for b in values {
            let pairwise = pairwise_equivalent(a, b);
            assert_eq!(
                ext_community_identity(a) == ext_community_identity(b),
                pairwise,
                "{a} vs {b}"
            );
            equivalent_pairs += usize::from(pairwise && a != b);
        }
    }
    assert!(equivalent_pairs >= 6, "{equivalent_pairs}");
}

/// A strip-all stages one removal per arrived value, up to 8,191 extended
/// communities. Applying and merging those removals derives each value's
/// identity a constant number of times; a pairwise scan would derive it
/// about 2 x 8,191^2 times.
#[test]
fn extended_strip_apply_and_merge_are_linear_at_the_wire_bound() {
    let n: u64 = 8_191;
    let arrived: Vec<ExtendedCommunity> = (0..n)
        .map(|i| ExtendedCommunity::new(0x0002_FDE8_0000_0000 | i))
        .collect();
    let calls = || EXT_IDENTITY_CALLS.with(std::cell::Cell::get);
    let bound = 3 * n;

    let mut attrs = vec![PathAttribute::ExtendedCommunities(arrived.clone())];
    let strip = RouteModifications {
        extended_communities_remove: arrived.clone(),
        ..RouteModifications::default()
    };
    let before = calls();
    apply_modifications(&mut attrs, &strip);
    assert!(
        calls() - before <= bound,
        "{} identity derivations",
        calls() - before
    );
    assert!(attrs.is_empty(), "{attrs:?}");

    // A later add of an arrived value cancels its staged removal; the
    // IPv4-administrator encoding of the same RT is the same community.
    let same_rt_ipv4 = ExtendedCommunity::new(0x0102_0000_FDE8_0007);
    let mut merged = strip.clone();
    let before = calls();
    merged.merge_from(RouteModifications {
        extended_communities_add: vec![same_rt_ipv4],
        ..RouteModifications::default()
    });
    assert!(
        calls() - before <= bound,
        "{} identity derivations",
        calls() - before
    );
    assert_eq!(merged.extended_communities_remove.len(), arrived.len() - 1);
    let mut attrs = vec![PathAttribute::ExtendedCommunities(arrived)];
    apply_modifications(&mut attrs, &merged);
    assert_eq!(
        attrs,
        vec![PathAttribute::ExtendedCommunities(vec![
            ExtendedCommunity::new(0x0002_FDE8_0000_0007)
        ])]
    );
}
