//! A reload that binds changed dataset contents in a new handle moves the
//! whole group in one batch: one table build, whatever the group's size.
use std::sync::Arc;

use rustbgpd_policy::datasets::{DatasetData, DatasetHandle, DatasetKind};
use rustbgpd_policy::sets::{PrefixSet, PrefixSetEntry};

use super::super::cursor_presize::dataset_chain;
use super::*;

const ROWS: usize = 256;

/// Every route except number `skip`.
fn data(skip: usize) -> DatasetData {
    let allowed = (0..ROWS).filter(|&i| i != skip);
    DatasetData::Prefix(PrefixSet::new(
        allowed.map(|i| PrefixSetEntry::exact(Prefix::V4(prefix(1, i)))),
    ))
}

/// Table rows staged, then routes announced and withdrawn per member.
fn move_group(size: usize) -> (usize, usize, usize) {
    let (_tx, mut manager) = manager();
    let live = Arc::new(DatasetHandle::new("allowed", DatasetKind::Prefix, data(0)));
    let installed = dataset_chain(&live);
    let mut receivers = members(&mut manager, size, false, Some(&installed));
    manager.handle_update(routes_from(external(), 0, 1, ROWS));
    drain_route_chunks(&mut manager);
    assert_eq!(drain(&mut receivers).0, size * (ROWS - 1));
    let source = manager.grouped_member_of(member(0)).unwrap();
    let hits = |manager: &RibManager| {
        manager
            .export_policy_for(member(0))
            .unwrap()
            .hit_counters()
            .id()
    };
    let before = hits(&manager);

    let next = dataset_chain(&Arc::new(live.successor(data(1))));
    let replacements = (0..size)
        .map(|i| crate::PeerExportPolicyReplacement {
            original_registration: None,
            peer: member(i),
            export_policy: Some(next.clone()),
        })
        .collect();
    let (reply, mut done) = oneshot::channel();
    let work = checkpoints_in(|| {
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        });
    });
    assert_eq!(done.try_recv().unwrap().unwrap().len(), 0);
    assert!(manager.dirty_peers.is_empty());
    let group = manager.grouped_member_of(member(0)).unwrap();
    assert_ne!(group, source, "other contents never share a live table");
    assert!((0..size).all(|i| manager.grouped_member_of(member(i)) == Some(group)));
    assert_eq!(hits(&manager), before, "unchanged rules keep counting");
    let (announced, withdrawn) = drain(&mut receivers);
    let rows = work.get("group_table_build_row").copied().unwrap_or(0);
    (rows, announced / size, withdrawn / size)
}

#[test]
fn a_new_dataset_handle_builds_one_table_for_the_whole_group() {
    for size in [SMALL, LARGE] {
        assert_eq!(move_group(size), (ROWS, 1, 1), "K={size}");
    }
}
