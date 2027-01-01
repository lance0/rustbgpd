use super::*;
use crate::peer_manager::tests::reload_generation::scoped_honor_work::{begin_counts, end_counts};
use std::fmt::Write as _;

#[track_caller]
fn assert_marker(chain: &rustbgpd_policy::PolicyChain, expected_med: u32) {
    let route = rustbgpd_policy::RouteContext {
        prefix: Some(rustbgpd_wire::Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            "2001:db8::".parse().unwrap(),
            64,
        ))),
        next_hop: None,
        extended_communities: &[],
        communities: &[],
        large_communities: &[],
        as_path_str: "",
        as_path: None,
        as_path_len: 0,
        origin_asn: None,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        peer_address: None,
        peer_asn: None,
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: None,
        med: None,
    };
    let result = chain.evaluate(&route);
    assert_eq!(result.action, rustbgpd_policy::PolicyAction::Permit);
    assert_eq!(
        result.modifications.set_med,
        Some(expected_med),
        "retained policy members: {:?}",
        chain.policies.iter().map(|p| &p.name).collect::<Vec<_>>(),
    );
}

fn scoped_policy_config() -> String {
    let mut config =
        String::from("[[neighbors]]\naddress='fe80::2'\ninterface='eth9'\nremote_asn=65002\n");
    for (name, marker) in [("bound", 10), ("addressed", 20), ("unbound", 30)] {
        for (direction, med) in [("in", marker + 1), ("out", marker + 2)] {
            writeln!(
                config,
                "[policy.definitions.{name}-{direction}]\ndefault_action='permit'\n\
                 [[policy.definitions.{name}-{direction}.statements]]\n\
                 action='permit'\nprefix='2001:db8::/64'\nset_med={med}"
            )
            .unwrap();
        }
    }
    config
}

#[tokio::test]
async fn scoped_honor_keeps_named_policy_for_exact_address_and_bound_interface_only() {
    let config = scoped_policy_config();
    for graceful_shutdown in [true, false] {
        let mut h = harness_with(
            &["swp1", "swp2"],
            &[("swp1", 7, true), ("swp2", 8, true)],
            "",
            &config,
            None,
        );
        h.bind("swp1", Some(endpoint(2, 7))).await;
        let bound = swp1_key(2);
        assert_eq!(h.mgr.unnumbered_bound_peer("swp1"), Some(bound.clone()));
        assert_eq!(h.mgr.unnumbered_bound_peer("swp2"), None);
        h.replace_session(
            &bound,
            acking_policy_handle(bound.address, SessionState::Idle),
        );

        let addressed = scoped_key(bound.address, "eth9");
        let other_scope = scoped_key(bound.address, "eth10");
        let unbound = scoped_key(IpAddr::V6(ll(3)), "swp2");
        for (peer, scope) in [(&addressed, 9), (&other_scope, 10), (&unbound, 8)] {
            insert_test_scoped_managed_peer(
                &mut h.mgr,
                peer.address,
                peer.interface.as_deref().unwrap(),
                scope,
                u64::from(scope),
                acking_policy_handle(peer.address, SessionState::Idle),
            );
        }

        let mut applied = h.mgr.current_config.clone();
        if graceful_shutdown {
            applied.global.honor_graceful_shutdown = true;
        } else {
            applied.global.honor_blackhole = true;
        }
        for row in applied.neighbors.all_mut() {
            let name = match row.interface.as_deref() {
                Some("swp1") => "bound",
                Some("eth9") => "addressed",
                Some("swp2") => "unbound",
                interface => panic!("unexpected test interface {interface:?}"),
            };
            row.import_policy_chain = vec![format!("{name}-in")];
            row.export_policy_chain = vec![format!("{name}-out")];
        }
        assert_eq!(applied.neighbors.all().count(), 3);
        for row in applied.neighbors.all() {
            let marker = match row.interface.as_deref().unwrap() {
                "swp1" => 10,
                "eth9" => 20,
                "swp2" => 30,
                _ => unreachable!(),
            };
            let expected = applied.effective_policy_for_neighbor(row, false).unwrap();
            assert_marker(expected.import.as_ref().unwrap(), marker + 1);
            assert_marker(expected.export.as_ref().unwrap(), marker + 2);
        }
        let rows = crate::reload::scoped_honor_rows_for_test(&applied);
        for (port, marker) in [("swp1", "bound"), ("swp2", "unbound")] {
            let row = &rows[&(None, Some(port.to_owned()), None)];
            assert_eq!(row.import_names, [format!("{marker}-in")]);
            assert_eq!(row.export_names, [format!("{marker}-out")]);
        }
        begin_counts();
        let partial = if graceful_shutdown {
            Box::pin(h.mgr.set_honor_graceful_shutdown(true, Some(rows))).await
        } else {
            Box::pin(h.mgr.set_honor_blackhole(true, Some(rows))).await
        }
        .unwrap_err();
        let counts = end_counts();
        assert_eq!(counts.commands, 1);
        assert_eq!(counts.addressed, 4, "one direct lookup per managed peer");
        assert_eq!(counts.owner_queries, 3, "only direct misses consult a port");
        assert_eq!(counts.bound, 1, "only the real binding reads a port row");
        assert_eq!((counts.rows, counts.resolutions), (2, 2));

        assert_eq!(partial.targeted, 4);
        assert_eq!(partial.failed.len(), 2);
        for missing in [&other_scope, &unbound] {
            assert!(partial.failed.iter().any(|(peer, reason)| {
                peer == missing && reason == "no applied policy record for static peer"
            }));
            let retained = &h.mgr.peers[missing];
            assert!(retained.import_policy.is_none() && retained.export_policy.is_none());
        }
        for (peer, import, export) in [(&bound, 11, 12), (&addressed, 21, 22)] {
            let retained = &h.mgr.peers[peer];
            assert_marker(retained.import_policy.as_ref().unwrap(), import);
            assert_marker(retained.export_policy.as_ref().unwrap(), export);
        }
    }
}
