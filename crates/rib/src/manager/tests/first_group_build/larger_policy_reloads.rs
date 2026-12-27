//! Verification suite for accepting larger export policies in the paged reload build:
//! - Check 2: dataset changes during build (old policy, new policy, both, and undone).
//! - Check 3: policy evaluation errors (`eval_errors`) during build vs one-step.
//! - Check 4: random reload histories with 5-term and 20-term policies vs one-step & fresh manager.
//! - Check 5: attribute rewrites (MED, LP, prepend, community removal, next-hop) attribute-for-attribute.
//! - Check 7: policy hit counters and `policy_filtered` events vs one-step.

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use rustbgpd_policy::datasets::{DatasetBindings, DatasetHandle, DatasetKind};
use rustbgpd_policy::rpol::RpolFile;
use rustbgpd_policy::sets::SetStore;
use rustbgpd_policy::{NamedPolicy, PolicyChain};
use rustbgpd_wire::{Afi, AsPathSegment, Ipv4Prefix, PathAttribute, Prefix, Safi};
use tokio::sync::{mpsc, oneshot};

use super::*;
use crate::attr_set::AttrSet;
use crate::manager::first_group_build::authoritative_reload_build_pages;
use crate::manager::tests::cursor_presize::prefix_dataset;
use crate::manager::tests::lifecycle::test_session_routes_received;
use crate::manager::tests::outbound_prefix_limits::limit_config;
use crate::update::{DatasetSwap, PeerExportPolicyReplacement};

type FullWire = BTreeMap<Prefix, (PeerId, IpAddr, Arc<AttrSet>)>;

fn fold_full(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, wire: &mut FullWire) -> usize {
    let mut events = 0usize;
    while let Ok(update) = rx.try_recv().map(delivered) {
        for &(prefix, path_id) in update.unicast_withdrawals() {
            assert_eq!(path_id, 0);
            wire.remove(&prefix);
            events += 1;
        }
        for row in update.announce.iter() {
            assert_eq!(row.path_id, 0);
            wire.insert(
                row.prefix,
                (row.peer, row.next_hop, Arc::clone(&row.attributes)),
            );
            events += 1;
        }
    }
    events
}

fn prefix_v4(i: u32) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(
        Ipv4Addr::new(
            10,
            u8::try_from((i >> 8) & 0xff).unwrap(),
            u8::try_from(i & 0xff).unwrap(),
            0,
        ),
        24,
    ))
}

fn ds_prefixes(
    prefixes: impl IntoIterator<Item = Prefix>,
) -> rustbgpd_policy::datasets::DatasetData {
    prefix_dataset(prefixes)
}

fn compile_rpol_bound(src: &str, names: &[&str], bindings: &DatasetBindings) -> PolicyChain {
    let parsed = RpolFile::parse(src).expect("valid rpol");
    let mut store = SetStore::new();
    let policies = names
        .iter()
        .map(|&name| {
            let compiled = parsed
                .compile_policy_bound(name, &[], &mut store, bindings)
                .unwrap_or_else(|err| panic!("compile {name}: {err:?}"))
                .unwrap_or_else(|err| panic!("bind {name}: {err:?}"));
            NamedPolicy::from_rpol(name.to_string(), Arc::new(compiled))
        })
        .collect();
    PolicyChain::from_named(policies)
}

fn make_route(
    prefix: Prefix,
    source: Ipv4Addr,
    asn: u32,
    lp: u32,
    med: u32,
    comms: &[u32],
) -> Route {
    let mut r = route(prefix, source, lp);
    AttrSet::edit(&mut r.attributes, |attrs| {
        attrs.retain(|a| {
            !matches!(
                a,
                PathAttribute::AsPath(_) | PathAttribute::Med(_) | PathAttribute::Communities(_)
            )
        });
        attrs.push(PathAttribute::AsPath(rustbgpd_wire::AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![asn])],
        }));
        attrs.push(PathAttribute::Med(med));
        if !comms.is_empty() {
            attrs.push(PathAttribute::Communities(comms.to_vec()));
        }
    });
    r
}

fn route_without_origin_as(prefix: Prefix, source: Ipv4Addr, lp: u32) -> Route {
    let mut r = route(prefix, source, lp);
    AttrSet::edit(&mut r.attributes, |attrs| {
        let path = attrs
            .iter_mut()
            .find_map(|a| match a {
                PathAttribute::AsPath(p) => Some(p),
                _ => None,
            })
            .unwrap();
        path.segments = vec![AsPathSegment::AsSet(vec![65001])];
    });
    r
}

fn fallback_counts(metrics: &rustbgpd_telemetry::BgpMetrics) -> Vec<(String, String, u64)> {
    let mut out = Vec::new();
    for mf in metrics.registry().gather() {
        if mf.name() != "bgp_rib_paced_fallback_total" {
            continue;
        }
        for metric in mf.get_metric() {
            let count = metric.get_counter().get_value();
            if count > 0.0 {
                let job = metric
                    .get_label()
                    .iter()
                    .find(|l| l.name() == "job")
                    .map(|l| l.value().to_string())
                    .unwrap_or_default();
                let cause = metric
                    .get_label()
                    .iter()
                    .find(|l| l.name() == "cause")
                    .map(|l| l.value().to_string())
                    .unwrap_or_default();
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "Prometheus counter value is a small non-negative integer"
                )]
                out.push((job, cause, count as u64));
            }
        }
    }
    out.sort();
    out
}

/// `deny_extra` also denies route 8, which `deny-slice` does not cover.
fn five_term_policy(tag: u32, deny_extra: bool) -> PolicyChain {
    let extra = if deny_extra { ", 10.0.8.0/24" } else { "" };
    let src = format!(
        r"
prefix-set bogons {{ 192.0.2.0/24, 198.51.100.0/24{extra} }}
prefix-set deny-slice {{ 10.0.0.0/21 ge 24 le 24 }}
community-set blocked-c {{ 65500:666, 65500:999 }}
community-set cust-c {{ 65101:100, 65102:200 }}
policy rs-out {{
    term t1-bogon {{ if route.prefix in bogons {{ reject }} }}
    term t2-blocked-c {{ if route.communities in blocked-c {{ reject }} }}
    term t3-deny {{ if route.prefix in deny-slice {{ reject }} }}
    term t4-cust {{ if route.communities in cust-c {{ add community 65500:{tag}; accept }} }}
    term t5-default {{ add community 65500:{tag}; accept }}
}}
"
    );
    compile_rpol_bound(&src, &["rs-out"], &DatasetBindings::new())
}

/// `deny_extra` also denies route 9, which `deny-slice` does not cover.
fn twenty_term_policy(tag: u32, deny_extra: bool) -> PolicyChain {
    let extra = if deny_extra { ", 10.0.9.0/24" } else { "" };
    let src = format!(
        r"
prefix-set bogons {{ 192.0.2.0/24, 198.51.100.0/24{extra} }}
prefix-set ixp-lan {{ 203.0.113.0/24 }}
prefix-set deny-slice {{ 10.0.0.0/21 ge 24 le 24 }}
community-set blackhole-c {{ 65535:666 }}
community-set cust-c {{ 65101:100, 65102:200 }}
community-set peer-c {{ 65103:300 }}
asn-set bogon-as {{ 64496, 64497 }}
asn-set cust-as {{ 65101, 65102 }}
asn-set transit-as {{ 65190 }}
policy rs-out {{
    term t01 {{ if route.prefix in bogons {{ reject }} }}
    term t02 {{ if route.prefix in ixp-lan {{ reject }} }}
    term t03 {{ if route.origin-as in bogon-as {{ reject }} }}
    term t04 {{ if route.prefix in deny-slice {{ reject }} }}
    term t05 {{ if route.communities in blackhole-c {{ reject }} }}
    term t06 {{ if route.med >= 9000 {{ reject }} }}
    term t07 {{ if route.med >= 8000 {{ reject }} }}
    term t08 {{ if route.local-pref <= 10 {{ reject }} }}
    term t09 {{ if route.origin-as in transit-as {{ add community 65500:710; accept }} }}
    term t10 {{ if route.communities in peer-c && route.local-pref >= 250 {{ add community 65500:711; accept }} }}
    term t11 {{ if route.communities in peer-c && route.med >= 500 {{ add community 65500:712; accept }} }}
    term t12 {{ if route.communities in cust-c && route.local-pref >= 250 {{ add community 65500:713; accept }} }}
    term t13 {{ if route.communities in cust-c && route.med >= 500 {{ add community 65500:714; accept }} }}
    term t14 {{ if route.origin-as in cust-as && route.local-pref >= 250 {{ add community 65500:715; accept }} }}
    term t15 {{ if route.origin-as in cust-as && route.med >= 500 {{ add community 65500:716; accept }} }}
    term t16 {{ if route.local-pref >= 220 {{ add community 65500:717; accept }} }}
    term t17 {{ if route.med >= 300 {{ add community 65500:718; accept }} }}
    term t18 {{ if route.communities in cust-c && route.origin-as in cust-as {{ set med 50; add community 65500:{tag}; accept }} }}
    term t19 {{ if route.origin-as in cust-as {{ add community 65500:{tag}; accept }} }}
    term t20 {{ add community 65500:{tag}; accept }}
}}
"
    );
    compile_rpol_bound(&src, &["rs-out"], &DatasetBindings::new())
}

/// Check 2: Probe what happens when a dataset used by the OLD policy, NEW policy,
/// BOTH, or changed-and-undone changes during a paged reload build.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises all eight old/new/both/undone dataset-swap modes through the paged reload build"
)]
fn check2_dataset_change_during_paged_reload() {
    #[derive(Clone, Copy, Debug)]
    enum Mode {
        OldOnlyNoUpdate,
        OldOnlyWithUpdate,
        OldOnlyPcbThirdPathUpdate,
        OldOnlyToNone,
        NewOnly,
        Both,
        NewUndone,
        OldUndone,
    }

    for mode in [
        Mode::OldOnlyNoUpdate,
        Mode::OldOnlyWithUpdate,
        Mode::OldOnlyPcbThirdPathUpdate,
        Mode::OldOnlyToNone,
        Mode::NewOnly,
        Mode::Both,
        Mode::NewUndone,
        Mode::OldUndone,
    ] {
        let pcb = matches!(mode, Mode::OldOnlyPcbThirdPathUpdate);
        let (mut manager, _tx, _) = fixture(0);
        manager.first_group_build_min_routes = 1;
        manager.initial_member_replays.min_routes = Some(usize::MAX);
        manager.outbound_row_credit_override = None;

        let rows = 1_500u32;
        let target_pfx = prefix_v4(0);
        register_test_peer(&mut manager, peer_v4(SOURCE), 0);
        let primary: Vec<_> = (0..rows)
            .map(|i| make_route(prefix_v4(i), SOURCE, 65101, 120, 10, &[(65101 << 16) + 100]))
            .collect();
        manager.handle_update(test_routes_received(peer_v4(SOURCE), primary));
        drain_route_chunks(&mut manager);

        let third_src = Ipv4Addr::new(192, 0, 2, 3);
        if pcb {
            register_test_peer(&mut manager, peer_v4(OTHER), 0);
            register_test_peer(&mut manager, peer_v4(third_src), 0);
            let backup2: Vec<_> = (0..rows)
                .map(|i| make_route(prefix_v4(i), OTHER, 65102, 100, 10, &[(65102 << 16) + 200]))
                .collect();
            let backup3: Vec<_> = (0..rows)
                .map(|i| {
                    make_route(
                        prefix_v4(i),
                        third_src,
                        65103,
                        80,
                        10,
                        &[(65103 << 16) + 300],
                    )
                })
                .collect();
            manager.handle_update(test_routes_received(peer_v4(OTHER), backup2));
            drain_route_chunks(&mut manager);
            manager.handle_update(test_routes_received(peer_v4(third_src), backup3));
            drain_route_chunks(&mut manager);
        }

        let ds_old = Arc::new(DatasetHandle::new(
            "ds-old",
            DatasetKind::Prefix,
            ds_prefixes([]),
        ));
        let ds_new = Arc::new(DatasetHandle::new(
            "ds-new",
            DatasetKind::Prefix,
            ds_prefixes([]),
        ));
        let mut bindings = DatasetBindings::new();
        bindings.insert(Arc::clone(&ds_old));
        bindings.insert(Arc::clone(&ds_new));

        let old_policy = match mode {
            Mode::OldOnlyPcbThirdPathUpdate => compile_rpol_bound(
                "dataset prefix-set ds-old\n\
                 policy old {\n\
                   term d { if route.prefix in ds-old && route.origin-as == 65103 { reject } }\n\
                   term ok { add community 65500:1; accept }\n\
                 }",
                &["old"],
                &bindings,
            ),
            Mode::NewOnly | Mode::NewUndone => compile_rpol_bound(
                "policy old { term ok { add community 65500:1; accept } }",
                &["old"],
                &bindings,
            ),
            _ => compile_rpol_bound(
                "dataset prefix-set ds-old\n\
                 policy old {\n\
                   term d { if route.prefix in ds-old { reject } }\n\
                   term ok { add community 65500:1; accept }\n\
                 }",
                &["old"],
                &bindings,
            ),
        };
        let new_policy: Option<PolicyChain> = match mode {
            Mode::OldOnlyToNone => None,
            Mode::NewOnly | Mode::NewUndone => Some(compile_rpol_bound(
                "dataset prefix-set ds-new\n\
                 policy new {\n\
                   term d { if route.prefix in ds-new { reject } }\n\
                   term ok { add community 65500:2; accept }\n\
                 }",
                &["new"],
                &bindings,
            )),
            Mode::Both => Some(compile_rpol_bound(
                "dataset prefix-set ds-old\n\
                 dataset prefix-set ds-new\n\
                 policy new {\n\
                   term d1 { if route.prefix in ds-old { reject } }\n\
                   term d2 { if route.prefix in ds-new { reject } }\n\
                   term ok { add community 65500:2; accept }\n\
                 }",
                &["new"],
                &bindings,
            )),
            _ => Some(compile_rpol_bound(
                "policy new { term ok { add community 65500:2; accept } }",
                &["new"],
                &bindings,
            )),
        };

        let mut feeds = Vec::new();
        let mut wires = Vec::new();
        let clients = [receiver(1), receiver(2)];
        for (idx, &peer) in clients.iter().enumerate() {
            let (out, mut rx) = mpsc::channel(256);
            let mut up = test_peer_up(peer, 1, out);
            let RibUpdate::PeerUp {
                peer_asn,
                export_policy,
                per_client_best,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            *peer_asn = 65201 + u32::try_from(idx).unwrap();
            *export_policy = Some(old_policy.share());
            *per_client_best = pcb;
            manager.handle_update(up);
            finish(&mut manager);
            let mut wire = FullWire::new();
            fold_full(&mut rx, &mut wire);
            assert_eq!(wire.len(), rows as usize);
            feeds.push(rx);
            wires.push(wire);
        }

        let pages_before = authoritative_reload_build_pages();
        let fb_before = fallback_counts(&manager.metrics);

        let replacements: Vec<_> = clients
            .iter()
            .map(|&peer| PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: new_policy.as_ref().map(PolicyChain::share),
            })
            .collect();
        let (reply, mut ack) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        });
        assert!(
            manager.first_group_build.is_some(),
            "{mode:?}: reload build must start paged"
        );
        // Advance 1 page (1,024 of 1,500 rows).
        manager.advance_first_group_build();
        assert!(
            manager.first_group_build.is_some(),
            "{mode:?}: still mid-build after 1 page"
        );

        let prior_old = ds_old.pin();
        let prior_new = ds_new.pin();
        let mut mid_wire_events = 0usize;

        match mode {
            Mode::OldOnlyNoUpdate | Mode::OldOnlyToNone => {
                ds_old.refresh(ds_prefixes([target_pfx]));
            }
            Mode::OldOnlyWithUpdate => {
                ds_old.refresh(ds_prefixes([target_pfx]));
                manager.handle_update(test_routes_received(
                    peer_v4(SOURCE),
                    vec![make_route(
                        target_pfx,
                        SOURCE,
                        65101,
                        125,
                        10,
                        &[(65101 << 16) + 100],
                    )],
                ));
                drain_route_chunks(&mut manager);
                for (rx, wire) in feeds.iter_mut().zip(&mut wires) {
                    mid_wire_events += fold_full(rx, wire);
                }
            }
            Mode::OldOnlyPcbThirdPathUpdate => {
                ds_old.refresh(ds_prefixes([target_pfx]));
                manager.handle_update(test_routes_received(
                    peer_v4(third_src),
                    vec![make_route(
                        target_pfx,
                        third_src,
                        65103,
                        81,
                        10,
                        &[(65103 << 16) + 300],
                    )],
                ));
                drain_route_chunks(&mut manager);
                for (rx, wire) in feeds.iter_mut().zip(&mut wires) {
                    mid_wire_events += fold_full(rx, wire);
                }
            }
            Mode::NewOnly => {
                ds_new.refresh(ds_prefixes([target_pfx]));
            }
            Mode::Both => {
                ds_old.refresh(ds_prefixes([target_pfx]));
                ds_new.refresh(ds_prefixes([prefix_v4(1)]));
            }
            Mode::NewUndone => {
                ds_new.refresh(ds_prefixes([target_pfx]));
                ds_new.refresh(ds_prefixes([]));
            }
            Mode::OldUndone => {
                ds_old.refresh(ds_prefixes([target_pfx]));
                ds_old.refresh(ds_prefixes([]));
            }
        }

        // Complete the build.
        for _ in 0..256 {
            if manager.first_group_build.is_none()
                && !manager.optional_destination_retirement_active()
            {
                break;
            }
            if manager.first_group_build.is_some() {
                manager.advance_first_group_build();
            } else {
                manager.advance_optional_destination_retirement();
            }
            for (rx, wire) in feeds.iter_mut().zip(&mut wires) {
                fold_full(rx, wire);
            }
        }
        assert_eq!(ack.try_recv().unwrap().unwrap(), Vec::<PeerId>::new());

        // Deliver the deferred ReevaluatePeerExportPolicies that follows a dataset swap.
        let mut swaps = Vec::new();
        if !Arc::ptr_eq(&prior_old, &ds_old.pin()) {
            swaps.push(DatasetSwap {
                handle: Arc::clone(&ds_old),
                prior: prior_old,
            });
        }
        if !Arc::ptr_eq(&prior_new, &ds_new.pin()) {
            swaps.push(DatasetSwap {
                handle: Arc::clone(&ds_new),
                prior: prior_new,
            });
        }
        let (reeval_reply, mut reeval_rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
            peers: clients.to_vec(),
            swaps: Some(swaps),
            reply: reeval_reply,
        });
        reeval_rx.try_recv().unwrap().unwrap();
        for (rx, wire) in feeds.iter_mut().zip(&mut wires) {
            fold_full(rx, wire);
        }

        let pages = authoritative_reload_build_pages() - pages_before;
        let fb_after = fallback_counts(&manager.metrics);
        let fb_delta: Vec<_> = fb_after
            .into_iter()
            .filter(|e| !fb_before.contains(e))
            .collect();
        let denials = retained_policy_rejection_keys(&manager, clients[0]);
        eprintln!(
            "CHECK2 | mode={mode:?} | pages={pages} | mid_wire={mid_wire_events} | wire_len={} | denials={} | fb={fb_delta:?}",
            wires[0].len(),
            denials.len()
        );

        // Verify exact final table & wire against live dataset state.
        let expected_len = match mode {
            Mode::NewOnly => rows as usize - 1,
            Mode::Both => rows as usize - 2,
            _ => rows as usize,
        };
        for wire in &wires {
            assert_eq!(wire.len(), expected_len, "{mode:?}: wrong wire len");
            if matches!(mode, Mode::NewOnly | Mode::Both) {
                assert!(
                    !wire.contains_key(&target_pfx),
                    "{mode:?}: missed withdrawal"
                );
            } else {
                assert!(
                    wire.contains_key(&target_pfx),
                    "{mode:?}: missing target_pfx"
                );
            }
            if matches!(mode, Mode::Both) {
                assert!(
                    !wire.contains_key(&prefix_v4(1)),
                    "{mode:?}: missed ds_new withdrawal"
                );
            }
        }
        assert_eq!(
            denials.len(),
            rows as usize - expected_len,
            "{mode:?}: stale policy_filtered_routes"
        );
        if matches!(mode, Mode::NewOnly | Mode::Both | Mode::NewUndone) {
            assert_eq!(pages, 1, "{mode:?}: must stop before staging page 2");
            assert!(
                fb_delta
                    .iter()
                    .any(|(j, c, _)| j == "reload_build" && c == "policy_evaluation"),
                "{mode:?}: expected reload_build/policy_evaluation, got {fb_delta:?}"
            );
        } else {
            // Refreshing a dataset referenced only by the old policy does not
            // invalidate the new table; ReloadComparison tracks the live old
            // rows, so the build stays paged without a fallback.
            assert!(
                pages >= 2,
                "{mode:?}: expected paged completion, got {pages}"
            );
            assert!(
                !fb_delta
                    .iter()
                    .any(|(j, c, _)| j == "reload_build" && c == "policy_evaluation"),
                "{mode:?}: unexpected reload_build/policy_evaluation: {fb_delta:?}"
            );
        }
    }
}

/// Check 3: Policy evaluation errors (`eval_errors`) during a paged reload build
/// produce the exact same table, error count, and `last_error` as one-step.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "compares surviving, superseded, and multi-error policy reload paths against one-step"
)]
fn check3_eval_errors_during_paged_reload_match_one_step() {
    #[derive(Clone, Copy, Debug)]
    enum ErrCase {
        OneSurviving,
        OneSuperseded,
        TwoErrors,
    }

    for case in [
        ErrCase::OneSurviving,
        ErrCase::OneSuperseded,
        ErrCase::TwoErrors,
    ] {
        let mut results = Vec::new();
        for paced in [false, true] {
            let (mut manager, _tx, _) = fixture(0);
            manager.first_group_build_min_routes = if paced { 1 } else { usize::MAX };
            manager.initial_member_replays.min_routes = Some(usize::MAX);
            manager.outbound_row_credit_override = None;

            let rows = 1_500u32;
            register_test_peer(&mut manager, peer_v4(SOURCE), 0);
            register_test_peer(&mut manager, peer_v4(OTHER), 0);
            let mut batch: Vec<_> = (0..rows)
                .map(|i| make_route(prefix_v4(i), SOURCE, 65101, 100, 10, &[]))
                .collect();
            match case {
                ErrCase::OneSurviving | ErrCase::OneSuperseded => {
                    batch[0] = route_without_origin_as(prefix_v4(0), SOURCE, 100);
                }
                ErrCase::TwoErrors => {
                    batch[0] = route_without_origin_as(prefix_v4(0), SOURCE, 100);
                    batch[1] = route_without_origin_as(prefix_v4(1), SOURCE, 100);
                }
            }
            manager.handle_update(test_routes_received(peer_v4(SOURCE), batch));
            drain_route_chunks(&mut manager);

            let old_pol = compile_rpol_bound(
                "policy old { term ok { add community 65500:1; accept } }",
                &["old"],
                &DatasetBindings::new(),
            );
            // Triggers an eval error on AS_SET-only routes (no origin AS).
            let new_pol = compile_rpol_bound(
                "policy new { term t { set med route.origin-as; add community 65500:2; accept } }",
                &["new"],
                &DatasetBindings::new(),
            );

            let peer = receiver(1);
            let (out, mut rx) = mpsc::channel(256);
            let mut up = test_peer_up(peer, 1, out);
            let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
                unreachable!()
            };
            *export_policy = Some(old_pol.share());
            manager.handle_update(up);
            finish(&mut manager);
            let mut wire = FullWire::new();
            fold_full(&mut rx, &mut wire);

            let fb_before = fallback_counts(&manager.metrics);
            if !paced && matches!(case, ErrCase::OneSuperseded) {
                // One-step commits immediately, so apply the superseding route before
                // reloading to match the commit-time Loc-RIB seen by the paged build.
                manager.handle_update(test_routes_received(
                    peer_v4(OTHER),
                    vec![make_route(prefix_v4(0), OTHER, 65102, 150, 10, &[])],
                ));
                drain_route_chunks(&mut manager);
            }
            let (reply, mut ack) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: vec![PeerExportPolicyReplacement {
                    original_registration: None,
                    peer,
                    export_policy: Some(new_pol.share()),
                }],
                reply,
            });
            if paced {
                assert!(manager.first_group_build.is_some());
                manager.advance_first_group_build();
                if matches!(case, ErrCase::OneSuperseded) {
                    // Supersede prefix 0 with a valid route (origin-as present) mid-build.
                    manager.handle_update(test_routes_received(
                        peer_v4(OTHER),
                        vec![make_route(prefix_v4(0), OTHER, 65102, 150, 10, &[])],
                    ));
                    drain_route_chunks(&mut manager);
                }
            }
            for _ in 0..256 {
                if manager.first_group_build.is_none()
                    && !manager.optional_destination_retirement_active()
                {
                    break;
                }
                if manager.first_group_build.is_some() {
                    manager.advance_first_group_build();
                } else {
                    manager.advance_optional_destination_retirement();
                }
                fold_full(&mut rx, &mut wire);
            }
            assert_eq!(ack.try_recv().unwrap().unwrap(), Vec::<PeerId>::new());
            fold_full(&mut rx, &mut wire);

            let hits = manager.export_policy_for(peer).unwrap().hit_counters();
            assert_eq!(
                counter_metric_value(
                    &manager.metrics,
                    "bgp_policy_eval_errors_total",
                    &[("direction", "export"), ("kind", "absent-operand")],
                ),
                f64::from(u32::try_from(hits.eval_errors()).unwrap()),
                "{case:?}, paced={paced}"
            );
            let fb_after = fallback_counts(&manager.metrics);
            let fb_delta: Vec<_> = fb_after
                .into_iter()
                .filter(|e| !fb_before.contains(e))
                .collect();
            let denials = retained_policy_rejection_keys(&manager, peer);
            results.push((
                wire,
                hits.eval_errors(),
                hits.last_error().map(|e| format!("{e:?}")),
                denials,
                fb_delta,
            ));
        }
        let (sync_wire, sync_errs, sync_last, sync_denials, _) = &results[0];
        let (paged_wire, paged_errs, paged_last, paged_denials, paged_fb) = &results[1];
        assert_eq!(paged_wire, sync_wire, "{case:?}: wire mismatch");
        assert_eq!(paged_errs, sync_errs, "{case:?}: eval_errors mismatch");
        assert_eq!(paged_last, sync_last, "{case:?}: last_error mismatch");
        assert_eq!(paged_denials, sync_denials, "{case:?}: denials mismatch");
        match case {
            ErrCase::OneSurviving => {
                assert_eq!(*paged_errs, 1);
                assert_eq!(paged_fb, &[], "1 surviving error stays paged: {paged_fb:?}");
            }
            ErrCase::OneSuperseded => {
                assert_eq!(*paged_errs, 0);
            }
            ErrCase::TwoErrors => {
                assert_eq!(*paged_errs, 2);
                assert!(
                    paged_fb
                        .iter()
                        .any(|(j, c, _)| j == "reload_build" && c == "policy_evaluation"),
                    "2+ errors must fall back with policy_evaluation: {paged_fb:?}"
                );
            }
        }
    }
}

/// Check 5: Policies modifying MED, local-pref, AS-path prepend, community removal,
/// and next-hop (both NH+attr and NH-only) match one-step attribute-for-attribute.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies full attribute and next-hop rewrite parity across single-best and per-client-best"
)]
fn check5_attribute_rewrites_match_one_step_attribute_for_attribute() {
    let old_pol = compile_rpol_bound(
        "policy old { term ok { add community 65500:1; accept } }",
        &["old"],
        &DatasetBindings::new(),
    );
    let attr_rewrite_pol = compile_rpol_bound(
        r"
prefix-set special { 10.0.0.0/22 ge 24 le 24 }
community-set scrub { 65101:100 }
policy new {
    term t1 {
        if route.prefix in special {
            set local-pref 180;
            set med 42;
            prepend as 65500 2;
            remove community in scrub;
            add community 65500:99;
            set next-hop self;
            accept
        }
    }
    term t2 {
        set med 7;
        prepend as 65501 1;
        remove community 65101:100;
        add community 65500:88;
        set next-hop 198.51.100.77;
        accept
    }
}
",
        &["new"],
        &DatasetBindings::new(),
    );
    let nh_only_pol = compile_rpol_bound(
        "policy new { term ok { add community 65500:1; set next-hop self; accept } }",
        &["new"],
        &DatasetBindings::new(),
    );

    for (label, new_pol, pcb) in [
        ("full_attr_rewrite_single_best", &attr_rewrite_pol, false),
        ("full_attr_rewrite_pcb", &attr_rewrite_pol, true),
        ("nh_only_single_best", &nh_only_pol, false),
    ] {
        let mut wires_by_mode = Vec::new();
        let mut nh_overrides_by_mode = Vec::new();
        for paced in [false, true] {
            let (mut manager, _tx, _) = fixture(0);
            manager.first_group_build_min_routes = if paced { 1 } else { usize::MAX };
            manager.initial_member_replays.min_routes = Some(usize::MAX);
            manager.outbound_row_credit_override = None;

            let rows = 1_400u32;
            register_test_peer(&mut manager, peer_v4(SOURCE), 0);
            let batch: Vec<_> = (0..rows)
                .map(|i| {
                    make_route(
                        prefix_v4(i),
                        SOURCE,
                        65101,
                        100,
                        10,
                        &[(65101 << 16) + 100, (65101 << 16) + 200],
                    )
                })
                .collect();
            manager.handle_update(test_routes_received(peer_v4(SOURCE), batch));
            drain_route_chunks(&mut manager);
            if pcb {
                register_test_peer(&mut manager, peer_v4(OTHER), 0);
                let backup: Vec<_> = (0..rows)
                    .map(|i| make_route(prefix_v4(i), OTHER, 65102, 90, 20, &[(65102 << 16) + 300]))
                    .collect();
                manager.handle_update(test_routes_received(peer_v4(OTHER), backup));
                drain_route_chunks(&mut manager);
            }

            let clients = [receiver(1), receiver(2)];
            let mut feeds = Vec::new();
            let mut wires = Vec::new();
            for (idx, &peer) in clients.iter().enumerate() {
                let (out, mut rx) = mpsc::channel(512);
                let mut up = test_peer_up(peer, 1, out);
                let RibUpdate::PeerUp {
                    peer_asn,
                    export_policy,
                    per_client_best,
                    ..
                } = &mut up
                else {
                    unreachable!()
                };
                *peer_asn = 65201 + u32::try_from(idx).unwrap();
                *export_policy = Some(old_pol.share());
                *per_client_best = pcb;
                manager.handle_update(up);
                finish(&mut manager);
                let mut wire = FullWire::new();
                fold_full(&mut rx, &mut wire);
                feeds.push(rx);
                wires.push(wire);
            }

            let pages_before = authoritative_reload_build_pages();
            let (reply, mut ack) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: clients
                    .iter()
                    .map(|&peer| PeerExportPolicyReplacement {
                        original_registration: None,
                        peer,
                        export_policy: Some(new_pol.share()),
                    })
                    .collect(),
                reply,
            });
            if paced {
                assert!(manager.first_group_build.is_some(), "{label}: must pace");
            }
            for _ in 0..256 {
                if manager.first_group_build.is_none()
                    && !manager.optional_destination_retirement_active()
                    && manager.dirty_peers.is_empty()
                {
                    break;
                }
                if manager.first_group_build.is_some() {
                    manager.advance_first_group_build();
                } else if manager.optional_destination_retirement_active() {
                    manager.advance_optional_destination_retirement();
                } else {
                    manager.resync_dirty_peers_bounded();
                }
                for (rx, wire) in feeds.iter_mut().zip(&mut wires) {
                    fold_full(rx, wire);
                }
            }
            let deferred = ack.try_recv().unwrap().unwrap();
            for peer in deferred {
                let (peer_reply, mut peer_rx) = oneshot::channel();
                manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer,
                    export_policy: Some(new_pol.share()),
                    reply: peer_reply,
                });
                peer_rx.try_recv().unwrap().unwrap();
            }
            while !manager.dirty_peers.is_empty() {
                manager.resync_dirty_peers_bounded();
            }
            for (rx, wire) in feeds.iter_mut().zip(&mut wires) {
                fold_full(rx, wire);
            }
            if paced {
                assert!(
                    authoritative_reload_build_pages() - pages_before >= 2,
                    "{label}: expected >= 2 paged build pages"
                );
            }

            let gid = manager.grouped_member_of(clients[0]).unwrap();
            let group = &manager.group_ribs[&gid];
            let nh_map: BTreeMap<Prefix, Option<rustbgpd_policy::NextHopAction>> = (0..rows)
                .map(|i| {
                    let p = prefix_v4(i);
                    (p, group.nh_override((p, 0)))
                })
                .collect();
            wires_by_mode.push(wires);
            nh_overrides_by_mode.push(nh_map);
        }

        assert_eq!(
            wires_by_mode[1], wires_by_mode[0],
            "{label}: wire attrs differ"
        );
        assert_eq!(
            nh_overrides_by_mode[1], nh_overrides_by_mode[0],
            "{label}: next_hop_override differs"
        );
    }
}

struct CounterSnapshot {
    wire: FullWire,
    evals: u64,
    term_rows: Vec<(usize, usize, u64)>,
    policy_stats: (u64, u64),
    denials: std::collections::HashSet<PolicyFilteredRouteKey>,
    filtered_events: Vec<(Prefix, Option<IpAddr>, u32, String)>,
}

/// Check 7: Policy hit counters, `policy_stats`, Prometheus metrics, and
/// `policy_filtered` events match one-step exactly for 5-term and 20-term policies.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "compares hit counters, policy stats, denials, and filtered events across 5-term and 20-term policies"
)]
fn check7_policy_counters_and_filtered_events_match_one_step() {
    for (label, old_pol, new_pol, newly_denied, mid_update) in [
        (
            "5t_quiet",
            five_term_policy(1, false),
            five_term_policy(2, true),
            8,
            false,
        ),
        (
            "5t_mid_update",
            five_term_policy(1, false),
            five_term_policy(2, true),
            8,
            true,
        ),
        (
            "20t_quiet",
            twenty_term_policy(1, false),
            twenty_term_policy(2, true),
            9,
            false,
        ),
    ] {
        let mut results = Vec::new();
        for paced in [false, true] {
            let (mut manager, _tx, _) = fixture(0);
            manager.first_group_build_min_routes = if paced { 1 } else { usize::MAX };
            manager.initial_member_replays.min_routes = Some(usize::MAX);
            manager.outbound_row_credit_override = None;

            let rows = 1_500u32;
            register_test_peer(&mut manager, peer_v4(SOURCE), 0);
            let batch: Vec<_> = (0..rows)
                .map(|i| make_route(prefix_v4(i), SOURCE, 65101, 100, 10, &[(65101 << 16) + 100]))
                .collect();
            manager.handle_update(test_routes_received(peer_v4(SOURCE), batch));
            drain_route_chunks(&mut manager);

            let peer = receiver(1);
            let (out, mut rx) = mpsc::channel(512);
            let mut up = test_peer_up(peer, 1, out);
            let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
                unreachable!()
            };
            *export_policy = Some(old_pol.share());
            manager.handle_update(up);
            finish(&mut manager);
            let mut wire = FullWire::new();
            fold_full(&mut rx, &mut wire);
            let sent = wire.contains_key(&prefix_v4(newly_denied));

            let (reply, mut ack) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: vec![PeerExportPolicyReplacement {
                    original_registration: None,
                    peer,
                    export_policy: Some(new_pol.share()),
                }],
                reply,
            });
            if paced {
                assert!(manager.first_group_build.is_some());
                manager.advance_first_group_build();
            }
            if mid_update {
                // Update an already-discovered route and a denied route mid-build.
                manager.handle_update(test_routes_received(
                    peer_v4(SOURCE),
                    vec![
                        make_route(prefix_v4(0), SOURCE, 65101, 110, 10, &[(65101 << 16) + 100]),
                        make_route(
                            prefix_v4(1_200),
                            SOURCE,
                            65101,
                            110,
                            10,
                            &[(65101 << 16) + 100],
                        ),
                    ],
                ));
                drain_route_chunks(&mut manager);
            }
            for _ in 0..256 {
                if manager.first_group_build.is_none()
                    && !manager.optional_destination_retirement_active()
                {
                    break;
                }
                if manager.first_group_build.is_some() {
                    manager.advance_first_group_build();
                } else {
                    manager.advance_optional_destination_retirement();
                }
                fold_full(&mut rx, &mut wire);
            }
            assert_eq!(ack.try_recv().unwrap().unwrap(), Vec::<PeerId>::new());
            fold_full(&mut rx, &mut wire);
            assert!(
                sent && !wire.contains_key(&prefix_v4(newly_denied)),
                "{label} paced={paced}: the reload must withdraw a sent route"
            );

            let hits = manager.export_policy_for(peer).unwrap().hit_counters();
            let evals = hits.evals();
            let term_rows: Vec<_> = manager
                .export_policy_for(peer)
                .unwrap()
                .term_hit_rows()
                .into_iter()
                .map(|r| (r.policy_index, r.term_index, r.hits))
                .collect();
            let stats = manager.neighbor_rib_snapshot(peer).policy_stats;
            let denials = retained_policy_rejection_keys(&manager, peer);
            let mut filtered_events: Vec<_> = manager
                .route_event_history
                .iter()
                .filter(|e| {
                    e.event_type == RouteEventType::PolicyFiltered
                        && e.target_peer == Some(peer.addr())
                })
                .map(|e| (e.prefix, e.peer, e.path_id, e.reason.clone()))
                .collect();
            filtered_events.sort();
            filtered_events.dedup();
            results.push(CounterSnapshot {
                wire,
                evals,
                term_rows,
                policy_stats: (
                    stats.export_policy_routes_permitted,
                    stats.export_policy_routes_denied,
                ),
                denials,
                filtered_events,
            });
        }

        let sync = &results[0];
        let paged = &results[1];
        assert_eq!(paged.wire, sync.wire, "{label}: wire mismatch");
        if mid_update {
            assert_eq!(
                paged.evals, 1_500,
                "{label}: paged build must exclude displaced winners"
            );
        } else {
            // In mid_update, the sync path runs the update AFTER commit (+2 evals on new),
            // whereas the paged build excludes displaced winners so final evals == rows.
            assert_eq!(paged.evals, sync.evals, "{label}: evals mismatch");
            assert_eq!(
                paged.term_rows, sync.term_rows,
                "{label}: term_hit_rows mismatch"
            );
        }
        assert_eq!(
            paged.policy_stats, sync.policy_stats,
            "{label}: policy_stats mismatch"
        );
        assert_eq!(
            paged.denials, sync.denials,
            "{label}: retained denials mismatch"
        );
        assert_eq!(
            paged.filtered_events, sync.filtered_events,
            "{label}: PolicyFiltered events mismatch"
        );
    }
}

/// Deterministic splitmix64 PRNG for Check 4 random reload histories.
struct HistRng(u64);

impl HistRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(bound).unwrap()).unwrap()
    }
}

#[derive(Clone, Debug)]
enum HistEvent {
    NewRoute {
        src: usize,
        idx: u32,
        lp: u32,
    },
    ChangeRoute {
        src: usize,
        idx: u32,
        lp: u32,
        med: u32,
    },
    WithdrawRoute {
        src: usize,
        idx: u32,
    },
    SourceDown {
        src: usize,
    },
    SourceReturn {
        src: usize,
    },
    ClientLeave {
        client: usize,
    },
    ClientJoin {
        client: usize,
    },
    LimitSet {
        client: usize,
        limit: Option<u32>,
    },
    RouteRefresh {
        client: usize,
    },
    Reload {
        pol_idx: usize,
    },
    Rollback {
        pol_idx: usize,
    },
}

#[expect(
    clippy::too_many_lines,
    reason = "builds a deterministic history containing every required mid-build event class"
)]
fn gen_history(seed: u64) -> Vec<HistEvent> {
    let mut rng = HistRng(seed);
    // Start with a reload so the following events land mid-build.
    let mut events = vec![HistEvent::Reload { pol_idx: 1 }];
    let mut source_up = [true, true];
    let mut client_up = [true, true, true];
    let mut limited = false;
    let mut next_new = 1_400u32;

    // Guarantee every required event class appears at least once per seed, in random order.
    let mandatory = [
        HistEvent::NewRoute {
            src: 0,
            idx: next_new,
            lp: 115,
        },
        HistEvent::ChangeRoute {
            src: 0,
            idx: 5,
            lp: 140,
            med: 350,
        },
        HistEvent::WithdrawRoute { src: 0, idx: 9 },
        HistEvent::SourceDown { src: 1 },
        HistEvent::ClientLeave { client: 2 },
        HistEvent::LimitSet {
            client: 1,
            limit: Some(65_535),
        },
        HistEvent::RouteRefresh { client: 0 },
        HistEvent::Reload { pol_idx: 2 },
        HistEvent::Rollback { pol_idx: 1 },
    ];
    next_new += 1;
    let mut order: Vec<usize> = (0..mandatory.len()).collect();
    for i in (1..order.len()).rev() {
        let j = rng.below(i + 1);
        order.swap(i, j);
    }
    for idx in order {
        let ev = mandatory[idx].clone();
        match &ev {
            HistEvent::SourceDown { src } => source_up[*src] = false,
            HistEvent::ClientLeave { client } => client_up[*client] = false,
            HistEvent::LimitSet { limit, .. } => limited = limit.is_some(),
            _ => {}
        }
        events.push(ev);
        // Bring back downed source/client shortly after so later events hit live peers too.
        if !source_up[1] && rng.below(2) == 0 {
            source_up[1] = true;
            events.push(HistEvent::SourceReturn { src: 1 });
        }
        if !client_up[2] && rng.below(2) == 0 {
            client_up[2] = true;
            events.push(HistEvent::ClientJoin { client: 2 });
        }
    }
    // Add 8 more random interleaved events.
    for _ in 0..8 {
        let ev = match rng.below(9) {
            0 => {
                let idx = next_new;
                next_new += 1;
                HistEvent::NewRoute {
                    src: usize::from(source_up[1] && rng.below(2) == 1),
                    idx,
                    lp: 90 + u32::try_from(rng.below(4) * 20).unwrap(),
                }
            }
            1 => HistEvent::ChangeRoute {
                src: usize::from(source_up[1] && rng.below(2) == 1),
                idx: u32::try_from(rng.below(1_400)).unwrap(),
                lp: 80 + u32::try_from(rng.below(5) * 30).unwrap(),
                med: u32::try_from(rng.below(4) * 200).unwrap(),
            },
            2 => HistEvent::WithdrawRoute {
                src: usize::from(source_up[1] && rng.below(2) == 1),
                idx: u32::try_from(rng.below(1_400)).unwrap(),
            },
            3 => {
                if source_up[1] {
                    source_up[1] = false;
                    HistEvent::SourceDown { src: 1 }
                } else {
                    source_up[1] = true;
                    HistEvent::SourceReturn { src: 1 }
                }
            }
            4 => {
                if client_up[2] {
                    client_up[2] = false;
                    HistEvent::ClientLeave { client: 2 }
                } else {
                    client_up[2] = true;
                    HistEvent::ClientJoin { client: 2 }
                }
            }
            5 => {
                limited = !limited;
                HistEvent::LimitSet {
                    client: 1,
                    limit: limited.then_some(65_535),
                }
            }
            6 => HistEvent::RouteRefresh { client: 0 },
            7 => HistEvent::Reload {
                pol_idx: 1 + rng.below(2),
            },
            _ => HistEvent::Rollback {
                pol_idx: rng.below(2),
            },
        };
        events.push(ev);
    }
    if limited {
        events.push(HistEvent::LimitSet {
            client: 1,
            limit: None,
        });
    }
    if !client_up[2] {
        events.push(HistEvent::ClientJoin { client: 2 });
    }
    events
}

struct HistOutcome {
    wires: Vec<FullWire>,
    denials: Vec<std::collections::HashSet<PolicyFilteredRouteKey>>,
    final_policies: Vec<Option<PolicyChain>>,
    source_routes: Vec<(Ipv4Addr, Vec<Route>)>,
    reload_pages: usize,
}

type ForwardRx = oneshot::Receiver<Result<Vec<PeerId>, crate::update::RibCommandError>>;
type RestoreRx = oneshot::Receiver<
    Result<Vec<crate::update::PeerExportPolicyRestoreReceipt>, crate::update::RibCommandError>,
>;
type LimitPrepRx = oneshot::Receiver<Result<(), Vec<crate::update::OutboundPrefixLimitViolation>>>;

#[expect(
    clippy::too_many_lines,
    reason = "actor history driver replays every event class across paged and one-step modes"
)]
async fn run_history(
    events: &[HistEvent],
    policies: &[PolicyChain; 3],
    pcb: bool,
    paged: bool,
) -> HistOutcome {
    let (mut manager, tx, _) = fixture(0);
    manager.first_group_build_min_routes = if paged { 1 } else { usize::MAX };
    manager.initial_member_replays.min_routes = Some(usize::MAX);
    manager.outbound_row_credit_override = None;

    let sources = [SOURCE, OTHER];
    let rows = 1_400u32;
    // `fixture(0)` registers SOURCE and OTHER at session_id 0.
    let mut source_sessions = [0u64, 0u64];
    for (s_idx, &sip) in sources.iter().enumerate() {
        let asn = 65101 + u32::try_from(s_idx).unwrap();
        let lp = if s_idx == 0 { 120 } else { 100 };
        let comm = (asn << 16) + if s_idx == 0 { 100 } else { 200 };
        let batch: Vec<_> = (0..rows)
            .map(|i| make_route(prefix_v4(i), sip, asn, lp, 10, &[comm]))
            .collect();
        manager.handle_update(test_session_routes_received(
            peer_v4(sip),
            source_sessions[s_idx],
            batch,
        ));
        drain_route_chunks(&mut manager);
    }
    assert_eq!(manager.loc_rib.len(), usize::try_from(rows).unwrap());

    let clients = [receiver(1), receiver(2), receiver(3)];
    let mut client_sessions = [1u64; 3];
    let mut client_pol = [0usize; 3];
    let mut client_pol_seq = [0u64; 3];
    let mut next_pol_seq = 0u64;
    let mut feeds = Vec::new();
    let mut wires = Vec::new();
    for (c_idx, &peer) in clients.iter().enumerate() {
        let (out, mut rx) = mpsc::channel(1024);
        let mut up = test_peer_up(peer, client_sessions[c_idx], out);
        let RibUpdate::PeerUp {
            peer_asn,
            export_policy,
            per_client_best,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *peer_asn = 65201 + u32::try_from(c_idx).unwrap();
        *export_policy = Some(policies[0].share());
        *per_client_best = pcb;
        manager.handle_update(up);
        finish(&mut manager);
        let mut wire = FullWire::new();
        fold_full(&mut rx, &mut wire);
        feeds.push(Some(rx));
        wires.push(wire);
    }

    let pages_before = authoritative_reload_build_pages();
    let mut actor = Box::pin(manager.run_actor());
    let mut tx_opt = Some(tx);
    let mut txn_id = 1u64;
    let mut pending_forward: Vec<(ForwardRx, usize, u64)> = Vec::new();
    let mut pending_restore: Vec<(RestoreRx, usize, u64)> = Vec::new();
    let mut pending_prep: Vec<(u64, LimitPrepRx)> = Vec::new();
    let mut pending_apply: Vec<oneshot::Receiver<Result<(), String>>> = Vec::new();
    let mut pending_per_peer: Vec<oneshot::Receiver<Result<(), crate::update::RibCommandError>>> =
        Vec::new();
    let mut event_idx = 0usize;
    let mut gap_turns = 0usize;
    let mut closing = false;

    let manager = poll_fn(|cx| {
        let res = actor.as_mut().poll(cx);
        for (feed, wire) in feeds.iter_mut().zip(&mut wires) {
            if let Some(rx) = feed.as_mut() {
                fold_full(rx, wire);
            }
        }

        // Complete any prepared limit txn by sending Apply.
        let mut still_prep = Vec::new();
        for (txn, mut rx) in pending_prep.drain(..) {
            match rx.try_recv() {
                Ok(Ok(())) => {
                    let (apply_reply, apply_rx) = oneshot::channel();
                    tx_opt
                        .as_ref()
                        .unwrap()
                        .try_send(RibUpdate::ApplyOutboundPrefixLimits {
                            txn,
                            activate: true,
                            reply: apply_reply,
                        })
                        .unwrap();
                    pending_apply.push(apply_rx);
                }
                Ok(Err(v)) => panic!("limit prepare rejected: {v:?}"),
                Err(oneshot::error::TryRecvError::Empty) => still_prep.push((txn, rx)),
                Err(oneshot::error::TryRecvError::Closed) => panic!("limit prepare closed"),
            }
        }
        pending_prep = still_prep;
        pending_apply.retain_mut(|rx| match rx.try_recv() {
            Ok(Ok(())) => false,
            Ok(Err(e)) => panic!("limit apply failed: {e}"),
            Err(oneshot::error::TryRecvError::Empty) => true,
            Err(oneshot::error::TryRecvError::Closed) => panic!("limit apply closed"),
        });

        // Follow up any deferred peers from authoritative forward/restore with per-peer Replace,
        // skipping stale deferrals already superseded by a newer queued Reload/Rollback.
        let mut still_fwd = Vec::new();
        for (mut rx, pol_idx, seq) in pending_forward.drain(..) {
            match rx.try_recv() {
                Ok(Ok(deferred)) => {
                    for peer in deferred {
                        let idx = clients.iter().position(|&c| c == peer).unwrap();
                        if client_pol_seq[idx] != seq {
                            continue;
                        }
                        let (peer_reply, peer_rx) = oneshot::channel();
                        tx_opt
                            .as_ref()
                            .unwrap()
                            .try_send(RibUpdate::ReplacePeerExportPolicy {
                                expected_registration: None,
                                peer,
                                export_policy: Some(policies[pol_idx].share()),
                                reply: peer_reply,
                            })
                            .unwrap();
                        pending_per_peer.push(peer_rx);
                    }
                }
                Ok(Err(e)) => panic!("forward reload failed: {e}"),
                Err(oneshot::error::TryRecvError::Empty) => still_fwd.push((rx, pol_idx, seq)),
                Err(oneshot::error::TryRecvError::Closed) => panic!("forward reload closed"),
            }
        }
        pending_forward = still_fwd;

        let mut still_rst = Vec::new();
        for (mut rx, pol_idx, seq) in pending_restore.drain(..) {
            match rx.try_recv() {
                Ok(Ok(receipts)) => {
                    for receipt in receipts {
                        if let crate::update::PeerExportPolicyRestoreReceipt::Deferred { peer } =
                            receipt
                        {
                            let idx = clients.iter().position(|&c| c == peer).unwrap();
                            if client_pol_seq[idx] != seq {
                                continue;
                            }
                            let (peer_reply, peer_rx) = oneshot::channel();
                            tx_opt
                                .as_ref()
                                .unwrap()
                                .try_send(RibUpdate::ReplacePeerExportPolicy {
                                    expected_registration: None,
                                    peer,
                                    export_policy: Some(policies[pol_idx].share()),
                                    reply: peer_reply,
                                })
                                .unwrap();
                            pending_per_peer.push(peer_rx);
                        }
                    }
                }
                Ok(Err(e)) => panic!("restore reload failed: {e}"),
                Err(oneshot::error::TryRecvError::Empty) => still_rst.push((rx, pol_idx, seq)),
                Err(oneshot::error::TryRecvError::Closed) => panic!("restore reload closed"),
            }
        }
        pending_restore = still_rst;

        pending_per_peer
            .retain_mut(|rx| matches!(rx.try_recv(), Err(oneshot::error::TryRecvError::Empty)));

        let pending_cmds = !pending_forward.is_empty()
            || !pending_restore.is_empty()
            || !pending_prep.is_empty()
            || !pending_apply.is_empty()
            || !pending_per_peer.is_empty();

        let can_send = if paged {
            if gap_turns > 0 {
                gap_turns -= 1;
                false
            } else {
                true
            }
        } else {
            !pending_cmds
        };

        if let Some(tx) = tx_opt.as_ref()
            && event_idx < events.len()
            && can_send
            && !(matches!(events[event_idx], HistEvent::LimitSet { .. })
                && !(pending_prep.is_empty() && pending_apply.is_empty()))
        {
            match &events[event_idx] {
                HistEvent::NewRoute { src, idx, lp } => {
                    let sip = sources[*src];
                    let asn = 65101 + u32::try_from(*src).unwrap();
                    let comm = (asn << 16) + if *src == 0 { 100 } else { 200 };
                    tx.try_send(test_session_routes_received(
                        peer_v4(sip),
                        source_sessions[*src],
                        vec![make_route(prefix_v4(*idx), sip, asn, *lp, 10, &[comm])],
                    ))
                    .unwrap();
                }
                HistEvent::ChangeRoute { src, idx, lp, med } => {
                    let sip = sources[*src];
                    let asn = 65101 + u32::try_from(*src).unwrap();
                    let comm = (asn << 16) + if *src == 0 { 100 } else { 200 };
                    tx.try_send(test_session_routes_received(
                        peer_v4(sip),
                        source_sessions[*src],
                        vec![make_route(prefix_v4(*idx), sip, asn, *lp, *med, &[comm])],
                    ))
                    .unwrap();
                }
                HistEvent::WithdrawRoute { src, idx } => {
                    let sip = sources[*src];
                    let mut u =
                        test_session_routes_received(peer_v4(sip), source_sessions[*src], vec![]);
                    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut u else {
                        unreachable!()
                    };
                    withdrawn.push((prefix_v4(*idx), 0));
                    tx.try_send(u).unwrap();
                }
                HistEvent::SourceDown { src } => {
                    tx.try_send(RibUpdate::PeerDown {
                        peer: peer_v4(sources[*src]),
                        session_id: source_sessions[*src],
                    })
                    .unwrap();
                }
                HistEvent::SourceReturn { src } => {
                    source_sessions[*src] += 1;
                    let sip = sources[*src];
                    let (out, _rx) = mpsc::channel(16);
                    let mut up = test_peer_up(peer_v4(sip), source_sessions[*src], out);
                    if let RibUpdate::PeerUp {
                        sendable_families, ..
                    } = &mut up
                    {
                        sendable_families.clear();
                    }
                    tx.try_send(up).unwrap();
                    let asn = 65101 + u32::try_from(*src).unwrap();
                    let comm = (asn << 16) + if *src == 0 { 100 } else { 200 };
                    let batch: Vec<_> = (0..200u32)
                        .map(|i| make_route(prefix_v4(i * 5), sip, asn, 105, 10, &[comm]))
                        .collect();
                    tx.try_send(test_session_routes_received(
                        peer_v4(sip),
                        source_sessions[*src],
                        batch,
                    ))
                    .unwrap();
                }
                HistEvent::ClientLeave { client } => {
                    tx.try_send(RibUpdate::PeerDown {
                        peer: clients[*client],
                        session_id: client_sessions[*client],
                    })
                    .unwrap();
                    feeds[*client] = None;
                    wires[*client].clear();
                }
                HistEvent::ClientJoin { client } => {
                    client_sessions[*client] += 1;
                    let (out, rx) = mpsc::channel(1024);
                    let mut up = test_peer_up(clients[*client], client_sessions[*client], out);
                    let RibUpdate::PeerUp {
                        peer_asn,
                        export_policy,
                        per_client_best,
                        ..
                    } = &mut up
                    else {
                        unreachable!()
                    };
                    *peer_asn = 65201 + u32::try_from(*client).unwrap();
                    *export_policy = Some(policies[client_pol[*client]].share());
                    *per_client_best = pcb;
                    tx.try_send(up).unwrap();
                    feeds[*client] = Some(rx);
                    wires[*client].clear();
                }
                HistEvent::LimitSet { client, limit } => {
                    let txn = txn_id;
                    txn_id += 1;
                    let cfg = match limit {
                        Some(lim) => limit_config(&[(clients[*client], Some(*lim), None)], &[]),
                        None => limit_config(&[], &[]),
                    };
                    let (prep_reply, prep_rx) = oneshot::channel();
                    tx.try_send(RibUpdate::PrepareOutboundPrefixLimits {
                        txn,
                        config: cfg,
                        reply: prep_reply,
                    })
                    .unwrap();
                    pending_prep.push((txn, prep_rx));
                }
                HistEvent::RouteRefresh { client } => {
                    if feeds[*client].is_some() {
                        tx.try_send(RibUpdate::RouteRefreshRequest {
                            peer: clients[*client],
                            session_id: client_sessions[*client],
                            afi: Afi::Ipv4,
                            safi: Safi::Unicast,
                            queued: Arc::new(AtomicBool::new(true)),
                        })
                        .unwrap();
                    }
                }
                HistEvent::Reload { pol_idx } => {
                    next_pol_seq += 1;
                    let seq = next_pol_seq;
                    let active: Vec<_> = clients
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| feeds[*i].is_some())
                        .map(|(i, &peer)| {
                            client_pol[i] = *pol_idx;
                            client_pol_seq[i] = seq;
                            PeerExportPolicyReplacement {
                                original_registration: None,
                                peer,
                                export_policy: Some(policies[*pol_idx].share()),
                            }
                        })
                        .collect();
                    let (fwd_reply, fwd_rx) = oneshot::channel();
                    tx.try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                        replacements: active,
                        reply: fwd_reply,
                    })
                    .unwrap();
                    pending_forward.push((fwd_rx, *pol_idx, seq));
                }
                HistEvent::Rollback { pol_idx } => {
                    next_pol_seq += 1;
                    let seq = next_pol_seq;
                    let active: Vec<_> = clients
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| feeds[*i].is_some())
                        .map(|(i, &peer)| {
                            client_pol[i] = *pol_idx;
                            client_pol_seq[i] = seq;
                            PeerExportPolicyReplacement {
                                original_registration: None,
                                peer,
                                export_policy: Some(policies[*pol_idx].share()),
                            }
                        })
                        .collect();
                    let (rst_reply, rst_rx) = oneshot::channel();
                    tx.try_send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                        replacements: active,
                        reply: rst_reply,
                    })
                    .unwrap();
                    pending_restore.push((rst_rx, *pol_idx, seq));
                }
            }
            event_idx += 1;
            gap_turns = 1;
            cx.waker().wake_by_ref();
        } else if event_idx == events.len() && !pending_cmds && !closing {
            closing = true;
            tx_opt.take();
            cx.waker().wake_by_ref();
        } else if res.is_pending() {
            cx.waker().wake_by_ref();
        }
        res
    })
    .await;

    for (feed, wire) in feeds.iter_mut().zip(&mut wires) {
        if let Some(rx) = feed.as_mut() {
            fold_full(rx, wire);
        }
    }

    let denials = clients
        .iter()
        .map(|&peer| retained_policy_rejection_keys(&manager, peer))
        .collect();
    let final_policies = clients
        .iter()
        .map(|&peer| manager.export_policy_for(peer).cloned())
        .collect();
    let source_routes = sources
        .iter()
        .map(|&sip| {
            let routes = manager
                .ribs
                .get(&peer_v4(sip))
                .map(|rib| rib.iter().cloned().collect())
                .unwrap_or_default();
            (sip, routes)
        })
        .collect();
    HistOutcome {
        wires,
        denials,
        final_policies,
        source_routes,
        reload_pages: authoritative_reload_build_pages() - pages_before,
    }
}

/// Check 4: Randomized reload histories with 5-term and 20-term policies (single-best
/// and per-client-best) interleaving route adds/changes/withdrawals, source departures,
/// client joins/leaves, outbound prefix-limit changes, route refreshes, second reloads,
/// and rollbacks match both one-step and a brand-new manager.
#[tokio::test(start_paused = true)]
async fn check4_random_reload_histories_with_larger_policies() {
    let pol5 = [
        five_term_policy(1, false),
        five_term_policy(2, true),
        five_term_policy(3, false),
    ];
    let pol20 = [
        twenty_term_policy(1, false),
        twenty_term_policy(2, true),
        twenty_term_policy(3, false),
    ];

    for (label, policies, pcb, seed) in [
        ("5t_single_best_s1", &pol5, false, 101u64),
        ("5t_single_best_s2", &pol5, false, 202u64),
        ("5t_pcb_s1", &pol5, true, 303u64),
        ("5t_pcb_s2", &pol5, true, 404u64),
        ("20t_single_best_s1", &pol20, false, 505u64),
        ("20t_single_best_s2", &pol20, false, 606u64),
        ("20t_pcb_s1", &pol20, true, 707u64),
        ("20t_pcb_s2", &pol20, true, 808u64),
    ] {
        let events = gen_history(seed);
        let one_step = run_history(&events, policies, pcb, false).await;
        let paged = run_history(&events, policies, pcb, true).await;

        assert!(
            paged.reload_pages >= 1,
            "{label}: expected at least 1 paged reload build page"
        );
        assert_eq!(
            paged.final_policies, one_step.final_policies,
            "{label}: final policies differ from one-step"
        );
        assert_eq!(
            paged.wires, one_step.wires,
            "{label}: final wire tables differ from one-step"
        );
        assert_eq!(
            paged.denials, one_step.denials,
            "{label}: final denials differ from one-step"
        );

        // Compare against a brand-new manager constructed from final source routes and policies.
        let (mut fresh, _tx, _) = fixture(0);
        fresh.first_group_build_min_routes = usize::MAX;
        fresh.initial_member_replays.min_routes = Some(usize::MAX);
        fresh.outbound_row_credit_override = None;
        for (sip, routes) in &paged.source_routes {
            if !routes.is_empty() {
                register_test_peer(&mut fresh, peer_v4(*sip), 1);
                fresh.handle_update(test_routes_received(peer_v4(*sip), routes.clone()));
                drain_route_chunks(&mut fresh);
            }
        }
        let clients = [receiver(1), receiver(2), receiver(3)];
        for (idx, &peer) in clients.iter().enumerate() {
            let (out, mut rx) = mpsc::channel(1024);
            let mut up = test_peer_up(peer, 1, out);
            let RibUpdate::PeerUp {
                peer_asn,
                export_policy,
                per_client_best,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            *peer_asn = 65201 + u32::try_from(idx).unwrap();
            *export_policy = paged.final_policies[idx].as_ref().map(PolicyChain::share);
            *per_client_best = pcb;
            fresh.handle_update(up);
            finish(&mut fresh);
            let mut fresh_wire = FullWire::new();
            fold_full(&mut rx, &mut fresh_wire);
            assert_eq!(
                paged.wires[idx], fresh_wire,
                "{label}: client {idx} wire differs from fresh manager"
            );
            assert_eq!(
                paged.denials[idx],
                retained_policy_rejection_keys(&fresh, peer),
                "{label}: client {idx} denials differ from fresh manager"
            );
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies dataset-rebind, rollback, and aborted-build hit counter continuation across paged and one-step reloads"
)]
fn check8_paged_dataset_rebind_and_rollback_continue_hit_counters() {
    use rustbgpd_policy::datasets::{DatasetHandle, DatasetKind};

    let drive = |m: &mut RibManager| -> usize {
        let mut pages = 0;
        for _ in 0..512 {
            if m.first_group_build.is_some() {
                pages += 1;
                m.advance_first_group_build();
            } else if m.optional_destination_retirement_active() {
                m.advance_optional_destination_retirement();
            } else {
                break;
            }
        }
        while m.advance_denial_scans() {}
        pages
    };
    let counters = |m: &RibManager, peer: PeerId| -> (u64, u64) {
        let h = m.export_policy_for(peer).unwrap().hit_counters();
        (h.id(), h.evals())
    };
    let v4 = |i: u16| prefixes(i)[0];

    // 1) Dataset rebind with unchanged policy continues counter id and evals
    //    (1,500 -> 3,000) for both single-best and per-client-best.
    for pcb in [false, true] {
        let mut results = Vec::new();
        for paced in [false, true] {
            let (mut m, _tx, _) = fixture(1_500);
            m.first_group_build_min_routes = usize::MAX;
            let live = Arc::new(DatasetHandle::new(
                "allowed",
                DatasetKind::Prefix,
                crate::manager::tests::cursor_presize::prefix_dataset((1..1_500).map(v4)),
            ));
            let old = crate::manager::tests::cursor_presize::dataset_chain(&live);
            let peers = [receiver(1), receiver(2)];
            let mut feeds = Vec::new();
            for peer in peers {
                let (out, rx) = mpsc::channel(512);
                let mut up = test_peer_up(peer, 1, out);
                let RibUpdate::PeerUp {
                    export_policy,
                    per_client_best,
                    ..
                } = &mut up
                else {
                    unreachable!()
                };
                *export_policy = Some(old.share());
                *per_client_best = pcb;
                m.handle_update(up);
                finish(&mut m);
                feeds.push(rx);
            }
            m.first_group_build_min_routes = if paced { 1 } else { usize::MAX };
            let before = counters(&m, peers[0]);
            let next =
                crate::manager::tests::cursor_presize::dataset_chain(&Arc::new(live.successor(
                    crate::manager::tests::cursor_presize::prefix_dataset((2..1_500).map(v4)),
                )));
            let (reply, mut ack) = oneshot::channel();
            m.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: peers
                    .iter()
                    .map(|&peer| PeerExportPolicyReplacement {
                        original_registration: None,
                        peer,
                        export_policy: Some(next.share()),
                    })
                    .collect(),
                reply,
            });
            let pages = drive(&mut m);
            assert_eq!(ack.try_recv().unwrap().unwrap(), Vec::<PeerId>::new());
            if paced {
                assert!(pages >= 2, "pcb={pcb}: expected paged rebind");
            }
            let after = counters(&m, peers[0]);
            assert_eq!(
                after.0, before.0,
                "pcb={pcb} paced={paced}: counter id reset"
            );
            assert!(
                after.1 > before.1,
                "pcb={pcb} paced={paced}: evals did not grow ({before:?} -> {after:?})"
            );
            assert_eq!(
                counters(&m, peers[1]),
                after,
                "pcb={pcb} paced={paced}: cohort members must share continued counters"
            );
            results.push((after.0 == before.0, after.1 - before.1));
        }
        assert_eq!(
            results[0], results[1],
            "pcb={pcb}: paged dataset rebind counters diverged from one-step"
        );
    }

    // 2) Rollback (`RestorePeerExportPoliciesAuthoritatively`) matches one-step
    //    counter behavior (both id-continuity and evaluation count).
    let mut rollback_results = Vec::new();
    for paced in [false, true] {
        let (mut m, _tx, _) = fixture(1_500);
        m.first_group_build_min_routes = usize::MAX;
        let a = twenty_term_policy(1, false);
        let b = twenty_term_policy(2, true);
        let peers = [receiver(1), receiver(2)];
        let mut feeds = Vec::new();
        for peer in peers {
            let (out, rx) = mpsc::channel(512);
            let mut up = test_peer_up(peer, 1, out);
            let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
                unreachable!()
            };
            *export_policy = Some(a.share());
            m.handle_update(up);
            finish(&mut m);
            feeds.push(rx);
        }
        m.first_group_build_min_routes = if paced { 1 } else { usize::MAX };
        let installed_a = m.export_policy_for(peers[0]).unwrap().share();
        let before_a = counters(&m, peers[0]);
        let (reply, mut ack) = oneshot::channel();
        m.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: peers
                .iter()
                .map(|&peer| PeerExportPolicyReplacement {
                    original_registration: None,
                    peer,
                    export_policy: Some(b.share()),
                })
                .collect(),
            reply,
        });
        let fwd_pages = drive(&mut m);
        if paced {
            assert!(fwd_pages >= 2);
        }
        assert_eq!(ack.try_recv().unwrap().unwrap(), Vec::<PeerId>::new());

        let (reply, mut ack) = oneshot::channel();
        m.handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements: peers
                .iter()
                .map(|&peer| PeerExportPolicyReplacement {
                    original_registration: None,
                    peer,
                    export_policy: Some(installed_a.share()),
                })
                .collect(),
            reply,
        });
        let rb_pages = drive(&mut m);
        if paced {
            assert!(rb_pages >= 2);
        }
        ack.try_recv().unwrap().unwrap();
        let after_a = counters(&m, peers[0]);
        assert_eq!(counters(&m, peers[1]), after_a);
        rollback_results.push((after_a.0 == before_a.0, after_a.1));
    }
    assert_eq!(
        rollback_results[0], rollback_results[1],
        "paged rollback counters diverged from one-step: {rollback_results:?}"
    );
    let peers = [receiver(1), receiver(2)];

    // 3) An aborted paged rebind (e.g., new dataset refreshed after page 1)
    //    must leave the old counters untouched during the abort and not double
    //    count when the synchronous fallback runs.
    let (mut m, _tx, _) = fixture(1_500);
    m.first_group_build_min_routes = usize::MAX;
    let live = Arc::new(DatasetHandle::new(
        "allowed",
        DatasetKind::Prefix,
        crate::manager::tests::cursor_presize::prefix_dataset((1..1_500).map(v4)),
    ));
    let old = crate::manager::tests::cursor_presize::dataset_chain(&live);
    let mut feeds = Vec::new();
    for peer in peers {
        let (out, rx) = mpsc::channel(512);
        let mut up = test_peer_up(peer, 1, out);
        let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
            unreachable!()
        };
        *export_policy = Some(old.share());
        m.handle_update(up);
        finish(&mut m);
        feeds.push(rx);
    }
    m.first_group_build_min_routes = 1;
    let before = counters(&m, peers[0]);
    let next_handle = Arc::new(live.successor(
        crate::manager::tests::cursor_presize::prefix_dataset((2..1_500).map(v4)),
    ));
    let next = crate::manager::tests::cursor_presize::dataset_chain(&next_handle);
    let (reply, mut ack) = oneshot::channel();
    m.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: peers
            .iter()
            .map(|&peer| PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(next.share()),
            })
            .collect(),
        reply,
    });
    assert!(m.first_group_build.is_some());
    m.advance_first_group_build();
    // After page 1, old counters must still be completely untouched.
    assert_eq!(counters(&m, peers[0]), before);
    // Refresh the new dataset mid-build to force abort + synchronous fallback.
    next_handle.refresh(crate::manager::tests::cursor_presize::prefix_dataset(
        (3..1_500).map(v4),
    ));
    drive(&mut m);
    assert_eq!(ack.try_recv().unwrap().unwrap(), Vec::<PeerId>::new());
    let after = counters(&m, peers[0]);
    assert_eq!(after.0, before.0);
    assert_eq!(
        after.1,
        before.1 + 1_500,
        "aborted paged build must not leak page-1 evals into continued counters"
    );
}

/// Why a reload batch cannot move all of its two clients.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Refusal {
    /// The writers of the first clients are full. This many are returned.
    Writers(usize),
    /// A route changes only its next hop, so the two cannot share a move.
    /// Both are returned.
    NextHop,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    /// Other contents of the policy's dataset.
    Contents,
    /// Other rules.
    Rules,
    /// Other rules, and a clean transition prepared their table.
    PreparedRules,
}

#[derive(Clone, Copy, Debug)]
struct RefusedReload {
    refusal: Refusal,
    change: Change,
    per_client_best: bool,
    /// Another client joins with the new policy during the paged build.
    founder: bool,
}

/// Evaluations, term hits, and whether they are in the counter instance from
/// before the reload.
type Counted = Option<(u64, Vec<Vec<u64>>, bool)>;

#[derive(Debug, PartialEq)]
struct RefusedCounts {
    returned: usize,
    /// What both clients' installed policies counted, after the batch and
    /// after each returned client's own command.
    steps: Vec<[Counted; 2]>,
    /// The table counts in the instance that its clients read.
    table_shares: bool,
    /// `PolicyFiltered` events for each client.
    denied: Vec<usize>,
}

/// Reload two clients in a batch that cannot move all of them, then move the
/// returned ones on their own. The table has 1,500 routes.
#[expect(
    clippy::too_many_lines,
    reason = "one batch, its refusal and the returned clients' own commands"
)]
fn refused_reload(case: RefusedReload, paced: bool) -> RefusedCounts {
    let label = format!("{case:?} paced={paced}");
    let live = Arc::new(DatasetHandle::new(
        "allowed",
        DatasetKind::Prefix,
        ds_prefixes((1..1_500).map(|i| prefixes(i)[0])),
    ));
    let policy = |handle: &Arc<DatasetHandle>, hop: &str| {
        let mut bindings = DatasetBindings::new();
        bindings.insert(Arc::clone(handle));
        let src = match (case.refusal, case.change) {
            (Refusal::NextHop, Change::Contents) => "dataset prefix-set allowed
                 policy p {
                     term via { if route.prefix in allowed { set next-hop self; accept } }
                     term rest { accept }
                 }"
            .to_string(),
            (Refusal::NextHop, _) => {
                format!("policy p {{ term all {{ {hop} accept }} }}")
            }
            (Refusal::Writers(_), _) => "dataset prefix-set allowed
                 policy p { term pass { if route.prefix in allowed { accept } reject } }"
                .to_string(),
        };
        compile_rpol_bound(&src, &["p"], &bindings)
    };
    let old = policy(&live, "");
    let next = if case.change == Change::Contents {
        // Route 1 leaves the dataset.
        let next = ds_prefixes((2..1_500).map(|i| prefixes(i)[0]));
        policy(&Arc::new(live.successor(next)), "")
    } else {
        policy(&live, "set next-hop self;")
    };
    let (mut m, _tx, _) = fixture(1_500);
    m.first_group_build_min_routes = usize::MAX;
    let up = |peer, chain: &PolicyChain, out| {
        let mut up = test_peer_up(peer, 1, out);
        let RibUpdate::PeerUp {
            export_policy,
            per_client_best,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *export_policy = Some(chain.share());
        *per_client_best = case.per_client_best;
        up
    };
    let peers = [receiver(1), receiver(2)];
    let mut feeds = Vec::new();
    let mut writers = Vec::new();
    for peer in peers {
        let (out, rx) = mpsc::channel(512);
        m.handle_update(up(peer, &old, out.clone()));
        finish(&mut m);
        feeds.push(rx);
        writers.push(out);
    }
    let settle = |m: &mut RibManager| {
        let mut pages = 0;
        for _ in 0..512 {
            if m.first_group_build.is_some() {
                pages += 1;
                m.advance_first_group_build();
            } else if m.optional_destination_retirement_active() {
                m.advance_optional_destination_retirement();
            } else if !m.pending_initial_registrations.is_empty() {
                m.advance_pending_initial_registration();
            } else {
                break;
            }
        }
        while m.advance_denial_scans() {}
        pages
    };
    let past = m.route_event_history.len();
    let installed = m.export_policy_for(peers[0]).unwrap().hit_counters().id();
    let counted = |m: &RibManager| {
        peers.map(|peer| {
            let hits = m.export_policy_for(peer)?.installed_hit_counters()?;
            Some((hits.evals(), hits.snapshot(), hits.id() == installed))
        })
    };
    // At this size a client that cannot take the batch is handed back.
    m.initial_member_replays.min_routes = Some(1);
    m.first_group_build_min_routes = if paced { 1 } else { usize::MAX };
    let prepared = case.change == Change::PreparedRules;
    if prepared {
        let batch = std::num::NonZeroU64::new(7);
        let (reply, mut ack) = oneshot::channel();
        m.prepare_export_policy_destination(batch, peers[0], Some(&next), reply);
        while m.pending_destination_prestage.is_some() {
            m.advance_destination_prestage();
        }
        ack.try_recv().unwrap().unwrap();
        assert!(m.prepared_destination.is_some(), "{label}");
    }
    let replacement = |peer| PeerExportPolicyReplacement {
        original_registration: None,
        peer,
        export_policy: Some(next.share()),
    };
    let full = match case.refusal {
        Refusal::Writers(full) => full,
        Refusal::NextHop => 0,
    };
    let held: Vec<_> = writers[..full]
        .iter()
        .flat_map(|writer| std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()))
        .collect();
    let replacements = peers.map(replacement).to_vec();
    let (reply, mut ack) = oneshot::channel();
    m.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements,
        reply,
    });
    if case.founder {
        assert_eq!(m.first_group_build.is_some(), paced, "{label}");
        let (out, rx) = mpsc::channel(512);
        m.handle_update(up(receiver(3), &next, out));
        feeds.push(rx);
    }
    assert_eq!(settle(&mut m) >= 2, paced && !prepared, "{label}");
    let returned = ack.try_recv().unwrap().unwrap();
    drop(held);
    let mut steps = vec![counted(&m)];
    for &peer in &returned {
        let (reply, mut ack) = oneshot::channel();
        m.handle_update(RibUpdate::ApplyPacedExportPolicies {
            replacements: vec![replacement(peer)],
            cost: None,
            reply,
        });
        settle(&mut m);
        drain_resync_ticks(&mut m);
        let _ = ack.try_recv().unwrap().unwrap();
        steps.push(counted(&m));
    }
    let group = &m.group_ribs[&m.grouped_member_of(peers[0]).unwrap()];
    assert_eq!(
        group.members.len(),
        2 + usize::from(case.founder),
        "{label}"
    );
    let id = |chain: &PolicyChain| chain.installed_hit_counters().map(|hits| hits.id());
    let table = group.export_chain.as_ref().and_then(id);
    let table_shares = peers
        .iter()
        .all(|&peer| m.export_policy_for(peer).and_then(id) == table);
    let denied = |peer: &PeerId| {
        let events = m.route_event_history.iter().skip(past);
        events
            .filter(|e| {
                e.event_type == RouteEventType::PolicyFiltered && e.target_peer == Some(peer.addr())
            })
            .count()
    };
    RefusedCounts {
        returned: returned.len(),
        steps,
        table_shares,
        denied: peers.iter().map(denied).collect(),
    }
}

/// A finished build counts its table once, before the batch compares the
/// tables and checks the writers. If the table is then thrown away, the next
/// one counts again, in pages as in one turn.
#[test]
fn check9_refused_batches_count_like_the_one_turn_build() {
    use Refusal::{NextHop, Writers};
    for per_client_best in [false, true] {
        let case = |refusal| RefusedReload {
            refusal,
            change: Change::Contents,
            per_client_best,
            founder: false,
        };
        // Evaluations of 1,500 routes: the old table's, then the reload's.
        for (refusal, evals, denied) in [
            (Writers(0), vec![3_000], [1, 1]),
            (Writers(1), vec![3_000, 3_000], [1, 1]),
            (Writers(2), vec![3_000, 4_500, 4_500], [1, 1]),
            (NextHop, vec![3_000, 4_500, 4_500], [0, 0]),
        ] {
            let case = case(refusal);
            let one_turn = refused_reload(case, false);
            assert_eq!(refused_reload(case, true), one_turn, "{case:?}");
            for (step, evals) in one_turn.steps.iter().zip(&evals) {
                for (counted, _, same_instance) in step.iter().flatten() {
                    assert_eq!((counted, same_instance), (evals, &true), "{case:?}");
                }
            }
            assert_eq!(one_turn.steps.len(), evals.len(), "{case:?}");
            assert!(one_turn.table_shares, "{case:?}");
            assert_eq!(one_turn.denied, denied, "{case:?}");
        }
        // A waiting founder keeps the table that no client could take. The
        // returned clients join it, and nothing counts it again.
        let kept = RefusedReload {
            founder: true,
            ..case(Writers(2))
        };
        let got = refused_reload(kept, true);
        assert!(got.table_shares, "{kept:?}");
        for (evals, _, same_instance) in got.steps.iter().flatten().flatten() {
            assert_eq!((evals, same_instance), (&3_000, &true), "{kept:?}");
        }
        // Other rules start new counters, and may find a prepared table.
        for change in [Change::Rules, Change::PreparedRules] {
            // A clean transition prepares no per-client-best table.
            if change == Change::PreparedRules && per_client_best {
                continue;
            }
            let case = RefusedReload {
                change,
                ..case(NextHop)
            };
            let one_turn = refused_reload(case, false);
            assert_eq!(refused_reload(case, true), one_turn, "{case:?}");
            for (evals, _, _) in one_turn.steps.iter().flatten().flatten() {
                assert_eq!(evals, &1_500, "{case:?}");
            }
        }
    }
}
