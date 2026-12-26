use super::*;

const SOURCES: u8 = 8;

fn work_prefix(index: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x0a40_0000 + (index << 8)), 24)
}

fn work_policy(tag: u32) -> PolicyChain {
    let mut term = retention_statement(None, PolicyAction::Permit);
    term.modifications.communities_add.push(tag);
    PolicyChain::new(vec![Policy {
        entries: vec![term],
        default_action: PolicyAction::Deny,
    }])
}

async fn seed_probe_routes(primary: &mpsc::Sender<RibUpdate>, rows_per_source: u32) {
    for n in 0..SOURCES {
        let source = Ipv4Addr::new(192, 0, 2, n + 1);
        let peer = PeerId::from_ipv4(source);
        register_test_source(primary, peer, 0).await;
        let start = u32::from(n) * rows_per_source;
        // One pinned source attribute allocation per origin, just as for a
        // packed UPDATE. Every source has a distinct next hop and AS_PATH.
        let route = make_sourced_route(source, work_prefix(start), 65_100 + u32::from(n));
        let announced = (start..start + rows_per_source)
            .map(|index| Route {
                prefix: Prefix::V4(work_prefix(index)),
                ..route.clone()
            })
            .collect();
        primary
            .send(RibUpdate::RoutesReceived {
                session_id: 0,
                peer,
                announced,
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .await
            .unwrap();
    }
    let (reply, count) = oneshot::channel();
    primary
        .send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    let rows = u32::from(SOURCES) * rows_per_source;
    assert_eq!(count.await.unwrap(), usize::try_from(rows).unwrap());
}

async fn probe_member(
    primary: &mpsc::Sender<RibUpdate>,
    n: u8,
    expected_rows: u32,
) -> (PeerId, u64, mpsc::Receiver<OutboundRouteUpdate>) {
    use rustbgpd_rib::ExactExportSnapshot;

    let (mut session, _) = make_test_session_with_rib(65001, 65002);
    let peer = PeerId::from_ipv4(Ipv4Addr::new(10, 0, 0, n + 1));
    session.rib_tx = primary.clone();
    session.peer_ip = peer.addr();
    session.config.route_server_client = true;
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    session.publish_export_profile();
    let owner = session.export_encoder.snapshot().owner_id();
    primary
        .send(RibUpdate::SetPeerRsControl {
            peer,
            session_id: 1,
            rs_control_asn: Some(65_001),
        })
        .await
        .unwrap();
    let mut exports = register_export_session(&session, 1, Some(work_policy(OLD))).await;
    let mut rows = 0;
    loop {
        let update = exports.recv().await.unwrap();
        assert!(
            update
                .announce
                .iter()
                .all(|route| route.communities() == [OLD])
        );
        rows += update.announce.len();
        if !update.end_of_rib.is_empty() {
            assert_eq!(update.end_of_rib, [(Afi::Ipv4, Safi::Unicast)]);
            break;
        }
    }
    assert_eq!(rows, usize::try_from(expected_rows).unwrap());
    (peer, owner, exports)
}

fn take_probe_work() -> [usize; 4] {
    [
        export::PREPARED_UNICAST_BUNDLES.take(),
        export::UNICAST_PROBE_BUILDS.take(),
        export::EXACT_BATCH_ROWS.take(),
        export::REUSED_EXACT_LENGTHS.take(),
    ]
}

// Pack the actor's retained payload once, just as the elected producer does:
// one preparation cache across source-grouped windows, one physical UPDATE
// per returned chunk. Decode the bytes independently of RIB table inspection.
fn packed_source_frames(
    update: &OutboundRouteUpdate,
    expected_rows: &BTreeSet<(Prefix, PeerId)>,
) -> [usize; SOURCES as usize] {
    let profile = update
        .exact_export_snapshot
        .as_ref()
        .unwrap()
        .as_any()
        .downcast_ref::<export::SessionExportProfile>()
        .unwrap();
    let mut cache = export::PreparedAttrCache::default();
    let order = shared_group::source_grouped_order(&update.announce);
    let mut seen = BTreeSet::new();
    let mut frames = [0; SOURCES as usize];
    for indices in order.chunks(shared_group::PROGRESSIVE_SLICE_ROUTES) {
        let chunks = shared_group::encode_shared_unicast_slice(
            profile,
            &mut cache,
            &update.announce,
            &update.next_hop_override,
            &[],
            indices,
        )
        .expect("authoritative shared payload must encode");
        for mut chunk in chunks {
            assert_eq!((chunk.afi, chunk.safi), (Afi::Ipv4, Safi::Unicast));
            let IpAddr::V4(source) = chunk.source.addr() else {
                panic!("unexpected source address");
            };
            let n = source.octets()[3] - 1;
            frames[usize::from(n)] += 1;
            let Message::Update(message) =
                rustbgpd_wire::decode_message(&mut chunk.bytes, rustbgpd_wire::MAX_MESSAGE_LEN)
                    .unwrap()
            else {
                panic!("expected one BGP UPDATE per chunk");
            };
            assert!(chunk.bytes.is_empty());
            let parsed = message.parse(true, false, &[]).unwrap();
            assert!(parsed.withdrawn.is_empty() && !parsed.announced.is_empty());
            let expected_attrs = [
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65_100 + u32::from(n)])],
                }),
                PathAttribute::NextHop(source),
                PathAttribute::Communities(vec![NEW]),
            ];
            assert_eq!(parsed.attributes.len(), expected_attrs.len());
            assert!(expected_attrs.iter().all(|a| parsed.attributes.contains(a)));
            for entry in parsed.announced {
                assert_eq!(entry.path_id, 0);
                assert!(seen.insert((Prefix::V4(entry.prefix), chunk.source)));
            }
        }
    }
    assert_eq!(&seen, expected_rows);
    frames
}

async fn authoritative_probe_work(
    member_count: u8,
    rows_per_source: u32,
) -> ([usize; 4], [usize; SOURCES as usize]) {
    let rows = u32::from(SOURCES) * rows_per_source;
    let (primary, rx) = mpsc::channel(64);
    let (query, queries) = mpsc::channel(8);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new()).run(),
    );
    seed_probe_routes(&primary, rows_per_source).await;
    let mut members = Vec::new();
    let mut owners = BTreeSet::new();
    for n in 0..member_count {
        let member = probe_member(&primary, n, rows).await;
        assert!(owners.insert(member.1), "distinct session encoder owner");
        members.push(member);
    }
    let replacements = members
        .iter()
        .map(|&(peer, _, _)| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(work_policy(NEW)),
        })
        .collect();
    let (reply, applied) = oneshot::channel();
    let pages = rustbgpd_rib::authoritative_reload_build_pages();
    // This current-thread runtime also polls the actor. Exclude initial
    // exports and measure only the authoritative command through its reply.
    take_probe_work();
    primary
        .try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        })
        .unwrap();
    assert_eq!(applied.await.unwrap().unwrap(), Vec::<PeerId>::new());
    let work = take_probe_work();
    assert!(rustbgpd_rib::authoritative_reload_build_pages() - pages > 1);
    let mut payload = None;
    let mut frames = None;
    for (peer, owner, mut exports) in members {
        let update = exports.try_recv().unwrap();
        assert_eq!(
            update.exact_export_snapshot.as_ref().unwrap().owner_id(),
            owner
        );
        assert_eq!(update.announce_source_exclusion, Some(peer));
        assert_eq!(update.unicast_withdrawals().count(), 0);
        assert!(exports.try_recv().is_err());
        let cell = update.shared_group_encode.as_ref().unwrap();
        if let Some((first, first_cell)) = &payload {
            assert!(Arc::ptr_eq(first, &update.announce));
            assert!(Arc::ptr_eq(first_cell, cell));
        } else {
            assert_eq!(update.announce.len(), usize::try_from(rows).unwrap());
            let expected: BTreeSet<_> = (0..rows)
                .map(|index| {
                    let n = u8::try_from(index / rows_per_source).unwrap();
                    let source = PeerId::from_ipv4(Ipv4Addr::new(192, 0, 2, n + 1));
                    (Prefix::V4(work_prefix(index)), source)
                })
                .collect();
            let actual: BTreeSet<_> = update
                .announce
                .iter()
                .map(|route| {
                    assert_eq!(route.communities(), [NEW]);
                    (route.prefix, route.peer)
                })
                .collect();
            assert_eq!(expected, actual);
            frames = Some(packed_source_frames(&update, &expected));
            payload = Some((Arc::clone(&update.announce), Arc::clone(cell)));
        }
    }
    drop((primary, query));
    actor.await.unwrap();
    (work, frames.unwrap())
}

#[tokio::test]
async fn authoritative_reload_exact_probe_work_is_bounded_by_source_shapes() {
    let before = rustbgpd_rib::authoritative_reload_build_pages();
    let small = Box::pin(authoritative_probe_work(8, 2_048)).await;
    let pages = rustbgpd_rib::authoritative_reload_build_pages() - before;
    let large = Box::pin(authoritative_probe_work(32, 2_048)).await;
    // The pages of the reload encode each row once, however many members there
    // are. Each page prepares and builds one message per source. The members
    // then prove only their own ceiling against the maximum message size.
    let sources = usize::from(SOURCES);
    let rows = sources * 2_048;
    let built = |rows: usize| sources * rows.div_ceil(512);
    // Each source fills a 2,048-route production slice. Its /24 NLRI
    // occupies four bytes per row, so it packs into three standard 4 KiB
    // UPDATEs with the source's small, fixed path attributes.
    let frames = [3; SOURCES as usize];
    assert_eq!(
        [small, large],
        [
            ([built(rows), built(rows), rows, 8], frames),
            ([built(rows), built(rows), rows, 32], frames),
        ]
    );
    // Still above 10,000 winners, with fewer build pages and the same eight
    // source attribute values. Only source boundaries relative to the fixed
    // encode slices move: 1,536 / (512 + 1,024) / (1,024 + 512) / 1,536.
    let before = rustbgpd_rib::authoritative_reload_build_pages();
    let shorter = Box::pin(authoritative_probe_work(8, 1_536)).await;
    let fewer_pages = rustbgpd_rib::authoritative_reload_build_pages() - before;
    assert!(fewer_pages < pages, "build pages {fewer_pages} vs {pages}");
    let rows = sources * 1_536;
    assert_eq!(
        shorter,
        (
            [built(rows), built(rows), rows, 8],
            [2, 3, 3, 2, 2, 3, 3, 2]
        )
    );
}

async fn change_proof_rows(
    primary: &mpsc::Sender<RibUpdate>,
    indices: std::ops::Range<u32>,
    asn: u32,
) {
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let route = make_sourced_route(source, work_prefix(0), asn);
    primary
        .send(RibUpdate::RoutesReceived {
            peer: PeerId::from_ipv4(source),
            session_id: 0,
            announced: indices
                .map(|index| Route {
                    prefix: Prefix::V4(work_prefix(index)),
                    ..route.clone()
                })
                .collect(),
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn dirty_proof_repair_counts_one_retirement_at_the_production_slice() {
    use super::dirty_prestage::{prepare, replace, settle};
    use crate::session::tests::rib_park::counter;

    for grow in [false, true] {
        for changed in [1024_u32, 1025] {
            let metrics = BgpMetrics::new();
            let (primary, rx) = mpsc::channel(16);
            let (query, queries) = mpsc::channel(8);
            let actor = tokio::spawn(
                rustbgpd_rib::RibManager::new(rx, queries, None, None, metrics.clone()).run(),
            );
            let source = PeerId::from_ipv4(Ipv4Addr::new(192, 0, 2, 1));
            register_test_source(&primary, source, 0).await;
            let initial = if grow { 1 } else { 1026 };
            change_proof_rows(&primary, 0..initial, 65100).await;
            settle(&primary, initial as usize).await;
            let mut members = Vec::new();
            for n in 0..2 {
                members.push(probe_member(&primary, n, initial).await);
            }
            let peers = [members[0].0, members[1].0];
            take_probe_work();
            prepare(&primary, peers[0], NEW, true).await;
            assert_eq!(
                take_probe_work()[2],
                initial as usize,
                "complete unfenced proof"
            );
            let start = if grow { initial } else { 0 };
            change_proof_rows(&primary, start..start + changed, 65101).await;
            let rows = if grow { initial + changed } else { initial };
            settle(&primary, rows as usize).await;
            for (_, _, updates) in &mut members {
                while updates.try_recv().is_ok() {}
            }

            take_probe_work();
            replace(&primary, peers, NEW, true).await;
            let retired = changed > 1024;
            let expected_probes = if retired { rows } else { changed };
            assert_eq!(
                take_probe_work()[2],
                expected_probes as usize,
                "grow={grow} changed={changed}"
            );
            assert_eq!(
                counter(
                    &metrics,
                    "bgp_rib_paced_fallback_total",
                    &[
                        ("job", "policy_inventory"),
                        ("cause", "dirty_proof_retired")
                    ]
                ),
                f64::from(u8::from(retired))
            );
            assert_eq!(
                counter(
                    &metrics,
                    "bgp_rib_policy_transition_total",
                    &[("outcome", "committed")]
                ),
                1.0
            );
            for (_, _, mut updates) in members {
                let update = updates.try_recv().unwrap();
                assert_eq!(update.announce.len(), rows as usize);
                assert!(
                    update
                        .announce
                        .iter()
                        .all(|route| route.communities() == [NEW])
                );
                assert!(updates.try_recv().is_err());
            }
            drop((primary, query));
            actor.await.unwrap();
        }
    }
}

async fn probe_member_with_profile(
    primary: &mpsc::Sender<RibUpdate>,
    n: u8,
    profile_id: usize,
    expected_rows: u32,
) -> (
    PeerId,
    Arc<export::SessionExportProfile>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let (mut session, _) = make_test_session_with_rib(65001, 65002);
    let peer = PeerId::from_ipv4(Ipv4Addr::new(10, 0, 0, n + 1));
    session.rib_tx = primary.clone();
    session.peer_ip = peer.addr();
    session.config.route_server_client = true;
    session.config.remove_private_as = match profile_id & 3 {
        0 => crate::config::RemovePrivateAs::Disabled,
        1 => crate::config::RemovePrivateAs::Remove,
        2 => crate::config::RemovePrivateAs::All,
        3 => crate::config::RemovePrivateAs::Replace,
        _ => unreachable!(),
    };
    session.config.send_non_transitive_extended_communities = (profile_id & 4) != 0;
    session.advertise_graceful_shutdown = (profile_id & 16) != 0;
    let mut neg = negotiated_session(65002, false);
    neg.four_octet_as = (profile_id & 8) != 0;
    neg.link_local_next_hop = (profile_id & 32) != 0;
    if (profile_id & 64) != 0 {
        neg.extended_nexthop_families
            .insert((Afi::Ipv4, Safi::MplsVpn), Afi::Ipv6);
    }
    if (profile_id & 128) != 0 {
        neg.extended_nexthop_families
            .insert((Afi::Ipv4, Safi::LabeledUnicast), Afi::Ipv6);
    }
    install_test_negotiated_session(&mut session, neg);
    session.publish_export_profile();
    let profile = session.export_encoder.snapshot();
    primary
        .send(RibUpdate::SetPeerRsControl {
            peer,
            session_id: 1,
            rs_control_asn: Some(65_001),
        })
        .await
        .unwrap();
    let mut exports = register_export_session(&session, 1, Some(work_policy(OLD))).await;
    let mut rows = 0;
    loop {
        let update = exports.recv().await.unwrap();
        assert!(
            update
                .announce
                .iter()
                .all(|route| route.communities() == [OLD])
        );
        rows += update.announce.len();
        if !update.end_of_rib.is_empty() {
            assert_eq!(update.end_of_rib, [(Afi::Ipv4, Safi::Unicast)]);
            break;
        }
    }
    assert_eq!(rows, usize::try_from(expected_rows).unwrap());
    (peer, profile, exports)
}

fn count_distinct_wire_profiles(profiles: &[Arc<export::SessionExportProfile>]) -> usize {
    let mut representatives: Vec<&export::SessionExportProfile> = Vec::new();
    for profile in profiles {
        if !representatives
            .iter()
            .any(|seen| seen.has_same_wire_encoding(profile))
        {
            representatives.push(profile.as_ref());
        }
    }
    representatives.len()
}

async fn run_clean_real_profile_cohort(
    member_profiles: &[usize],
    expected_distinct_profiles: usize,
    rows_per_source: u32,
) -> ([usize; 4], f64) {
    use crate::session::tests::rib_park::counter;

    let rows = u32::from(SOURCES) * rows_per_source;
    let metrics = BgpMetrics::new();
    let (primary, rx) = mpsc::channel(64);
    let (query, queries) = mpsc::channel(8);
    let actor =
        tokio::spawn(rustbgpd_rib::RibManager::new(rx, queries, None, None, metrics.clone()).run());
    seed_probe_routes(&primary, rows_per_source).await;

    let mut members = Vec::with_capacity(member_profiles.len());
    let mut captured_profiles = Vec::with_capacity(member_profiles.len());
    for (idx, &profile_id) in member_profiles.iter().enumerate() {
        let (peer, profile, exports) =
            probe_member_with_profile(&primary, u8::try_from(idx).unwrap(), profile_id, rows).await;
        captured_profiles.push(profile);
        members.push((peer, exports));
    }
    assert_eq!(
        count_distinct_wire_profiles(&captured_profiles),
        expected_distinct_profiles,
        "test fixture must construct genuinely distinct SessionExportProfile wire encodings"
    );

    let replacements = members
        .iter()
        .map(|(peer, _)| PeerExportPolicyReplacement {
            original_registration: None,
            peer: *peer,
            export_policy: Some(work_policy(NEW)),
        })
        .collect();
    let (reply, applied) = oneshot::channel();
    take_probe_work();
    primary
        .send(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements,
            reply,
        })
        .await
        .unwrap();
    assert_eq!(
        applied.await.unwrap().unwrap(),
        rustbgpd_rib::ExportPolicyCohortOutcome::Committed
    );
    let work = take_probe_work();
    let cap_fallbacks = counter(
        &metrics,
        "bgp_rib_paced_fallback_total",
        &[("job", "clean_transition"), ("cause", "probe_cache_cap")],
    );
    assert_eq!(
        counter(
            &metrics,
            "bgp_rib_policy_transition_total",
            &[("outcome", "committed")]
        ),
        1.0
    );

    let expected_prefixes: BTreeSet<Prefix> = (0..rows)
        .map(|index| Prefix::V4(work_prefix(index)))
        .collect();
    for (peer, mut exports) in members {
        let update = exports.try_recv().unwrap();
        assert_eq!(update.announce_source_exclusion, Some(peer));
        assert_eq!(update.unicast_withdrawals().count(), 0);
        let actual_prefixes: BTreeSet<Prefix> = update
            .announce
            .iter()
            .map(|route| {
                assert_eq!(route.communities(), [NEW]);
                route.prefix
            })
            .collect();
        assert_eq!(actual_prefixes, expected_prefixes);
        assert!(exports.try_recv().is_err());
    }

    drop((primary, query));
    actor.await.unwrap();
    (work, cap_fallbacks)
}

#[tokio::test]
async fn clean_transition_ninth_profile_rare_first_reuses_repeated_profiles() {
    // 32 members in one staging group across 9 real SessionExportProfiles:
    // 8 rare singleton profiles appear before 24 members sharing the 9th
    // dominant profile. Under the old 8-entry cap, all 24 dominant members
    // overflowed and re-probed (32 full checks, 0 reuses, 24 probe_cache_cap).
    let mut member_profiles: Vec<usize> = (1..=8).collect();
    member_profiles.extend(std::iter::repeat_n(0, 24));
    assert_eq!(member_profiles.len(), 32);

    for rows_per_source in [8_u32, 32] {
        let rows = usize::try_from(u32::from(SOURCES) * rows_per_source).unwrap();
        let ([_, _, exact_batch_rows, reused_exact_lengths], cap_fallbacks) = Box::pin(
            run_clean_real_profile_cohort(&member_profiles, 9, rows_per_source),
        )
        .await;
        assert_eq!(
            exact_batch_rows,
            9 * rows,
            "rows={rows}: expected 9 full checks, not per-member re-probes"
        );
        assert_eq!(
            reused_exact_lengths, 23,
            "rows={rows}: expected all 23 repeated members to reuse the cached 9th profile"
        );
        assert_eq!(
            cap_fallbacks, 0.0,
            "rows={rows}: 9 real profiles must not overflow the clean-transition probe cache"
        );
    }
}

#[tokio::test]
async fn clean_transition_129th_profile_refuses_cache_and_delivers_routes() {
    // 131 members across 129 distinct real SessionExportProfiles:
    // members 0..128 fill the 128-profile per-variant maximum-only cap,
    // member 128 (the 129th profile) is refused storage and checked in full,
    // member 129 repeats profile 0 and reuses the cache, and member 130
    // repeats profile 128 and must check in full again.
    let mut member_profiles: Vec<usize> = (0..129).collect();
    member_profiles.push(0);
    member_profiles.push(128);
    let rows_per_source = 1_u32;
    let rows = usize::try_from(u32::from(SOURCES) * rows_per_source).unwrap();

    let ([_, _, exact_batch_rows, reused_exact_lengths], cap_fallbacks) = Box::pin(
        run_clean_real_profile_cohort(&member_profiles, 129, rows_per_source),
    )
    .await;
    assert_eq!(
        exact_batch_rows,
        130 * rows,
        "profiles 0..128 check once each and the refused 129th profile checks in full for both of its members"
    );
    assert_eq!(
        reused_exact_lengths, 1,
        "member 129 repeating cached profile 0 must still reuse the cache"
    );
    assert_eq!(
        cap_fallbacks, 2.0,
        "both members in the 129th profile must count probe_cache_cap"
    );
}

#[tokio::test]
async fn authoritative_reload_mixed_nine_profiles_reuses_and_avoids_probe_cache_cap() {
    use crate::session::tests::rib_park::counter;

    // 18 members across 9 distinct real SessionExportProfiles (2 members each)
    // going through ReplacePeerExportPoliciesAuthoritatively: each profile
    // checks in full once and its second member reuses the folded-maximum cache
    // with zero probe_cache_cap fallbacks.
    let member_profiles: Vec<usize> = (0..9).chain(0..9).collect();
    let rows_per_source = 8_u32;
    let rows = u32::from(SOURCES) * rows_per_source;
    let metrics = BgpMetrics::new();
    let (primary, rx) = mpsc::channel(64);
    let (query, queries) = mpsc::channel(8);
    let actor =
        tokio::spawn(rustbgpd_rib::RibManager::new(rx, queries, None, None, metrics.clone()).run());
    seed_probe_routes(&primary, rows_per_source).await;

    let mut members = Vec::with_capacity(member_profiles.len());
    let mut captured_profiles = Vec::with_capacity(member_profiles.len());
    for (idx, &profile_id) in member_profiles.iter().enumerate() {
        let (peer, profile, exports) =
            probe_member_with_profile(&primary, u8::try_from(idx).unwrap(), profile_id, rows).await;
        captured_profiles.push(profile);
        members.push((peer, exports));
    }
    assert_eq!(count_distinct_wire_profiles(&captured_profiles), 9);

    let replacements = members
        .iter()
        .map(|(peer, _)| PeerExportPolicyReplacement {
            original_registration: None,
            peer: *peer,
            export_policy: Some(work_policy(NEW)),
        })
        .collect();
    let (reply, applied) = oneshot::channel();
    take_probe_work();
    primary
        .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        })
        .await
        .unwrap();
    assert_eq!(applied.await.unwrap().unwrap(), Vec::<PeerId>::new());
    let [_, _, exact_batch_rows, reused_exact_lengths] = take_probe_work();
    let cap_fallbacks = counter(
        &metrics,
        "bgp_rib_paced_fallback_total",
        &[
            ("job", "authoritative_cohort"),
            ("cause", "probe_cache_cap"),
        ],
    );
    assert_eq!(
        exact_batch_rows,
        9 * usize::try_from(rows).unwrap(),
        "9 distinct profiles must run exactly 9 full probes"
    );
    assert_eq!(
        reused_exact_lengths, 9,
        "all 9 second members must reuse the cached folded maximum"
    );
    assert_eq!(
        cap_fallbacks, 0.0,
        "9 profiles must not overflow the authoritative-cohort probe cache"
    );

    let expected_prefixes: BTreeSet<Prefix> = (0..rows)
        .map(|index| Prefix::V4(work_prefix(index)))
        .collect();
    for (peer, mut exports) in members {
        let update = exports.try_recv().unwrap();
        assert_eq!(update.announce_source_exclusion, Some(peer));
        assert_eq!(update.unicast_withdrawals().count(), 0);
        let actual_prefixes: BTreeSet<Prefix> = update
            .announce
            .iter()
            .map(|route| {
                assert_eq!(route.communities(), [NEW]);
                route.prefix
            })
            .collect();
        assert_eq!(actual_prefixes, expected_prefixes);
        assert!(exports.try_recv().is_err());
    }

    drop((primary, query));
    actor.await.unwrap();
}
