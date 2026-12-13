//! The selection-hold activation hook settles every held receiver in one
//! turn. When a daemon-limit refusal leaves each clean grouped member
//! unproven, the hook walks the member's advertised view to count host
//! keys. That walk is per refused member over the whole group table
//! (split-horizon skips included), so it costs refused members x group
//! rows. This contract records that product and caps it at one full pass
//! per refused member; it does not require the walk to happen.

use super::*;

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const WAITER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
const WAITER_SESSION: u64 = 99;
const OWN_HOSTS: usize = 2;

fn deferred_manager() -> RibManager {
    let (_tx, manager) = manager();
    manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: peer_v4(WAITER).into(),
            families: vec![FAMILY],
        }],
    })
}

/// A policy no member shares, so the waiter registers as a private peer and
/// contributes no group-view work to the measured hold activation.
fn private_policy() -> rustbgpd_policy::PolicyChain {
    let mut chain = deny_prefixes_chain(&[Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))]);
    let entry = &mut chain.policies[0].policy.entries[0];
    entry.prefix = None;
    entry.match_neighbor_set = Some(rustbgpd_policy::NeighborSetMatch {
        addresses: vec![],
        remote_asns: vec![u32::MAX],
        peer_groups: vec![],
    });
    rustbgpd_policy::PolicyChain::from_named(chain.policies)
}

/// The configured waiter's GR-advertised family arms the deferral gate
/// during this registration, so the call is the whole hold activation.
fn connect_waiter(manager: &mut RibManager) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(WAITER);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id: WAITER_SESSION,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: vec![FAMILY],
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, rx) = mpsc::channel(4096);
    let mut up = test_peer_up(peer, WAITER_SESSION, tx);
    if let RibUpdate::PeerUp { export_policy, .. } = &mut up {
        *export_policy = Some(private_policy());
    }
    manager.handle_update(up);
    rx
}

/// Run one daemon-limit hold activation and return `(visits, table_rows)`.
///
/// Every fixture route is a `/32`, so a member's exact host receipt follows
/// from the topology: it advertises the whole group table except the
/// `own_hosts` rows it sources itself. That receipt is asserted for every
/// member here; the returned visit count is the `grouped_advertised_input`
/// work the activation spent.
fn hold_activation(refused_members: usize, rows: usize, own_hosts: usize) -> (usize, usize) {
    let mut manager = deferred_manager();
    let mut receivers = members(&mut manager, refused_members, false, None);
    manager.handle_update(routes_from(external(), 0, 1, rows));
    for index in 0..refused_members {
        if own_hosts > 0 {
            manager.handle_update(routes_from(member(index), 1, 100 + index, own_hosts));
        }
    }
    drain_route_chunks(&mut manager);
    let _ = drain(&mut receivers);
    assert!(
        !manager.selection_deferred(FAMILY),
        "the gate is dormant until its waiter registers"
    );
    let group = manager
        .grouped_member_of(member(0))
        .expect("members share a group");
    assert_eq!(
        manager.grouped_member_of(member(refused_members - 1)),
        Some(group),
        "the fixture stages one group"
    );
    let table_rows = manager.group_ribs[&group].table.len();
    assert_eq!(
        table_rows,
        rows + own_hosts * refused_members,
        "every fixture row is a /32 in one table"
    );

    manager.pending_group_admitted.set_test_daemon_limit(0);
    let mut waiter = None;
    let work = checkpoints_in(|| waiter = Some(connect_waiter(&mut manager)));
    let _waiter = waiter.expect("the waiter registered");
    assert!(manager.selection_deferred(FAMILY), "the hold armed");
    for index in 0..refused_members {
        let peer = member(index);
        assert!(
            manager.group_recovery_fallback(peer).is_some_and(|cause| {
                cause == crate::manager::update_groups::RecoveryFallbackCause::DaemonLimit
            }),
            "member {index} must be refused for the daemon limit, not skipped"
        );
        let stored = manager
            .initial_group_admitted_counts(peer)
            .unwrap_or_else(|| panic!("member {index} has no admission receipt"));
        assert_eq!(
            [stored[6], stored[7]],
            [table_rows - own_hosts, 0],
            "member {index} host receipt from the group topology"
        );
    }
    let visits = work.get("grouped_advertised_input").copied().unwrap_or(0);
    (visits, table_rows)
}

/// The permanent bound: the host-key walk may not exceed one full group
/// table pass per refused member. A correct O(1) or shared projection
/// passes; a second pass per member fails. The actual product at each shape
/// is recorded in the failure message and printed for the ticket.
#[test]
fn hold_activation_host_key_walk_stays_within_one_pass_per_refused_member() {
    let mut measured = Vec::new();
    for (refused_members, rows, own_hosts) in [
        (SMALL, ROUTES, 0),
        (LARGE, ROUTES, 0),
        (SMALL, ROUTES * 4, 0),
        (LARGE, ROUTES * 4, 0),
        (LARGE, ROUTES, OWN_HOSTS),
    ] {
        let (visits, table_rows) = hold_activation(refused_members, rows, own_hosts);
        let bound = refused_members * table_rows;
        assert!(
            visits <= bound,
            "{refused_members} refused members at {rows} external rows ({own_hosts} own): \
             the hold activation visited {visits} staged rows; one full advertised-view \
             pass per refused member is {bound}"
        );
        measured.push((refused_members, rows, own_hosts, table_rows, visits));
    }
    eprintln!(
        "hold activation host-key walks (refused members, external rows, own rows, \
         table rows, visits): {measured:?}"
    );
}
