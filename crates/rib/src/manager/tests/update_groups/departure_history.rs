//! A prepared group must track withdrawals even beyond the first live group page.

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Destination {
    Keep,
    Adopt,
    Discard,
}

fn departure_units(retired: usize, action: Destination) -> usize {
    const ROWS: usize = 64;
    let (mut manager, peers, mut receivers) = direct_clean_transition_manager(17, ROWS, None);
    // Keep two members together so we can prepare a destination for one.
    for (i, &peer) in peers[2..].iter().enumerate() {
        let policy = community_chain(0xfde8_3000 + u32::try_from(i).unwrap());
        manager
            .replace_peer_export_policy_synchronously(peer, Some(policy))
            .unwrap();
    }
    if retired > 0 {
        // Retire ID zero too. Even a scan that skips zero must fill its first
        // page, then resume exactly at the prepared table, not one ID later.
        manager.update_groups.add_retired_groups(retired - 1);
        for &peer in &peers[..2] {
            manager
                .replace_peer_export_policy_synchronously(peer, Some(community_chain(0xfde8_300f)))
                .unwrap();
        }
    }
    for rx in &mut receivers {
        while rx.try_recv().map(delivered).is_ok() {}
    }
    assert_eq!(manager.group_ribs.len(), 16);
    let target = community_chain(0xfde8_3100);
    let (reply, mut response) = oneshot::channel();
    manager.prepare_export_policy_destination(None, peers[0], Some(&target), reply);
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    response.try_recv().unwrap().unwrap();
    let gid = manager.prepared_destination.unwrap();
    assert_eq!(gid, retired + 16);
    assert!(manager.group_ribs.contains_key(&(gid - 1)));
    assert!(manager.group_ribs[&gid].members.is_empty());
    assert_eq!(manager.group_ribs[&gid].table.len(), ROWS);

    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 42)),
        session_id: 0,
    });
    let mut units = 0;
    let mut pages = 0;
    while manager.source_departure.is_some() {
        let delivering = manager.departure_page_open();
        manager.advance_source_departure();
        units += 1;
        if delivering && !manager.departure_page_open() {
            pages += 1;
            if pages == 1 {
                let remaining = manager.group_ribs[&gid].table.len();
                assert!((1..ROWS).contains(&remaining));
                // Exercise the table lifecycle directly at a completed key page;
                // the actor normally fences policy commands behind the departure.
                match action {
                    Destination::Keep => {}
                    Destination::Adopt => {
                        manager
                            .apply_export_policy_replacements_synchronously(batch_replacements(
                                &peers[..1],
                                &target,
                            ))
                            .unwrap();
                        assert_eq!(manager.grouped_member_of(peers[0]), Some(gid));
                    }
                    Destination::Discard => manager.discard_prepared_export_destination(),
                }
            }
        }
    }
    assert!(pages >= 2);
    if action == Destination::Discard {
        assert!(!manager.group_ribs.contains_key(&gid));
    } else {
        assert_eq!(manager.group_ribs[&gid].table.len(), 0);
    }
    let mut withdrawn = HashSet::new();
    while let Ok(update) = receivers[1].try_recv().map(delivered) {
        for &key in update.unicast_withdrawals() {
            assert!(withdrawn.insert(key));
        }
    }
    assert_eq!(withdrawn.len(), ROWS);
    units
}

#[test]
fn departure_work_ignores_retired_groups() {
    let units = [0, 1_000, 20_000].map(|n| departure_units(n, Destination::Keep));
    eprintln!("departure units at 0/1000/20000 retired IDs: {units:?}");
    assert_eq!(units, [units[0]; 3]);
}

#[test]
fn prepared_group_adopted_or_discarded_between_departure_pages() {
    for action in [Destination::Adopt, Destination::Discard] {
        departure_units(1_000, action);
    }
}
