//! What a client that connects during a release costs the other clients.

use super::*;

const PER_FAMILY: u16 = 12_288;

/// Give each record `share` of its real limit at 1,000,000 routes.
fn peer_limit(rig: &mut Rig, share: usize) {
    let limit = share * (64 << 20) * usize::from(PER_FAMILY) / 1_000_000;
    rig.m.pending_group_admitted.set_test_peer_limit(limit);
}

fn refused(rig: &Rig) -> f64 {
    ["peer_limit", "daemon_limit"]
        .map(|cause| {
            counter_metric_value(
                &rig.m.metrics,
                "bgp_update_group_recovery_fallback_total",
                &[("cause", cause)],
            )
        })
        .into_iter()
        .sum()
}

/// The keys that each client noted itself.
fn own(rig: &Rig) -> Vec<Option<usize>> {
    let clients = 0..rig.clients.len();
    clients
        .map(|at| rig.noted(at).map(|[_, own]| own))
        .collect()
}

/// The clients with IPv4 alone leave, and the others have a full table.
fn finish(rig: &mut Rig, v4_only: usize) {
    for _ in 0..v4_only {
        drop(rig.down(0));
    }
    while rig.m.source_departure.is_some() {
        rig.m.advance_source_departure();
    }
    rig.check("the end", &[V4, V6]);
}

/// The clients join the IPv4 list 32 at a time. One that connects after the
/// first 32 must not link the lists so that the others cannot join.
#[test]
fn a_client_between_two_batches_leaves_the_list_open() {
    const V4_ONLY: usize = 32;
    let mut families = vec![&[V4][..]; V4_ONLY];
    families.extend([&[V4, V6][..]; 4]);
    let mut rig = Rig::held_after(vec![], PER_FAMILY.into(), &families);
    peer_limit(&mut rig, 1);
    rig.release_v6(PER_FAMILY);
    rig.settle();
    rig.m.handle_update(end_of_rib(SOURCE, V4));
    rig.m.advance_unicast_release();
    assert_eq!(rig.links(), [2, 0], "the second 32 have yet to join");
    let late = Client::up(&mut rig.m, 100, 1, &[V4, V6]);
    rig.clients.push(late);
    while rig.m.unicast_release_runnable() {
        rig.m.advance_unicast_release();
        for own in &own(&rig)[V4_ONLY..][..4] {
            // A finished client has no record any more.
            assert_eq!(own.unwrap_or(0), 0, "a client noted keys of a shared list");
        }
        rig.read();
    }
    assert_eq!(refused(&rig), 0.0);
    finish(&mut rig, V4_ONLY);
}

/// The IPv6 list went with the last client that had both families, and one
/// with IPv4 alone kept the IPv4 list. The clients that come back share one
/// pool for the IPv6 table. None notes that table itself.
#[test]
fn returning_clients_share_a_table_whose_list_is_gone() {
    for at in [1_024, 6_144, 11_000] {
        let mut families = vec![&[V4][..]];
        families.extend([&[V4, V6][..]; 7]);
        let mut rig = Rig::held_after(vec![], PER_FAMILY.into(), &families);
        peer_limit(&mut rig, 2);
        rig.release_v6(PER_FAMILY);
        rig.settle();
        rig.m.handle_update(end_of_rib(SOURCE, V4));
        rig.advance_past(at - 1);
        let gone: Vec<_> = (1..rig.clients.len()).map(|_| rig.down(1).n).collect();
        for n in gone {
            let client = Client::up(&mut rig.m, n, 2, &[V4, V6]);
            rig.clients.push(client);
        }
        rig.read();
        assert_eq!(own(&rig)[1..], [Some(0); 7], "back after {at} rows");
        drain_unicast_release(&mut rig.m);
        assert_eq!(refused(&rig), 0.0, "back after {at} rows");
        finish(&mut rig, 1);
    }
}
