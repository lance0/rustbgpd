//! Change every winner between inventory pages, then compare the UPDATEs
//! on both sockets, including the denial on apply and its release on Restore.
use super::*;
use rustbgpd_rib::{ExportPolicyCohortOutcome, ExportPolicyRestoreOutcome, RibManager};

const ROWS: u32 = 2_049;

fn write(m: &mut RibManager, asn: u32) {
    let prefixes = (0..ROWS)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::from(0x0a40_0000 + i), 32))
        .chain([v4_prefix(3)]);
    m.bench_timed_update(RibUpdate::RoutesReceived {
        peer: PeerId::from_ipv4(SOURCE),
        session_id: 0,
        announced: prefixes
            .map(|p| make_sourced_route(SOURCE, p, asn))
            .collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
}

async fn capture_pair(members: &mut [Member; 2], count: u32, withdraw: bool) -> [Delta; 2] {
    let [a, b] = members;
    let (a, b) = tokio::join!(a.read_delta(), b.read_delta());
    for delta in [&a, &b] {
        assert_eq!(delta.announce.len(), count as usize);
        assert_eq!(
            delta.withdraw,
            withdraw.then(|| v4_prefix(3)).into_iter().collect()
        );
    }
    [a, b]
}

async fn change(mut m: RibManager, clean: bool, restore: bool, target: PolicyChain) -> RibManager {
    let peers = ADDRESSES.map(PeerId::from_ipv4);
    let replacements = peers
        .map(|peer| PeerExportPolicyReplacement {
            peer,
            original_registration: None,
            export_policy: Some(target.clone()),
        })
        .into();
    if restore {
        let receipts = if clean {
            let (reply, result) = oneshot::channel();
            m.bench_timed_update(RibUpdate::RestorePeerExportPolicies {
                replacements,
                reply,
            });
            m.bench_reach_clean_seam();
            m = Box::pin(m.bench_finish_refresh_fence()).await;
            let ExportPolicyRestoreOutcome::Committed(receipts) = result.await.unwrap().unwrap()
            else {
                panic!("Restore handed off");
            };
            receipts
        } else {
            let (reply, result) = oneshot::channel();
            m.bench_timed_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            });
            result.await.unwrap().unwrap()
        };
        assert_eq!(
            receipts,
            [peers[1], peers[0]].map(|peer| PeerExportPolicyRestoreReceipt::Restored {
                peer,
                original_matched: false,
            })
        );
    } else if clean {
        let (reply, result) = oneshot::channel();
        m.bench_timed_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements,
            reply,
        });
        m.bench_reach_clean_seam();
        m = Box::pin(m.bench_finish_refresh_fence()).await;
        assert_eq!(
            result.await.unwrap().unwrap(),
            ExportPolicyCohortOutcome::Committed
        );
    } else {
        let (reply, result) = oneshot::channel();
        m.bench_timed_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        });
        assert_eq!(result.await.unwrap().unwrap(), Vec::<PeerId>::new());
    }
    m
}

async fn stream(clean: bool) -> Vec<[Delta; 2]> {
    let (primary, rx) = mpsc::channel(32);
    let (_query, queries) = mpsc::channel(8);
    let mut m = RibManager::new(rx, queries, None, None, BgpMetrics::new());
    let mut members = [
        register(&primary, ADDRESSES[0]).await,
        register(&primary, ADDRESSES[1]).await,
    ];
    register_test_source(&primary, PeerId::from_ipv4(SOURCE), 0).await;
    m.bench_drain_primary_updates();
    phase(&mut members, [Event::Eor; 2]).await;
    write(&mut m, 65100);
    let mut phases = vec![capture_pair(&mut members, ROWS + 1, false).await];
    for restore in [false, true] {
        let mut target = tagged(if restore { OLD } else { NEW });
        if !restore {
            target.policies[0].policy.entries.insert(
                0,
                retention_statement(Some(Prefix::V4(v4_prefix(3))), PolicyAction::Deny),
            );
        }
        let (reply, result) = oneshot::channel();
        if clean {
            m.bench_timed_update(RibUpdate::PrepareExportPolicyDestination {
                preparation: None,
                peer: PeerId::from_ipv4(ADDRESSES[0]),
                export_policy: Some(target.clone()),
                reply,
            });
            m.bench_reach_inventory_page();
        }
        write(&mut m, if restore { 65102 } else { 65101 });
        phases.push(capture_pair(&mut members, ROWS + u32::from(!restore), false).await);
        if clean {
            while m.bench_step_refresh_work() {}
            assert_eq!(
                result.await.unwrap().unwrap(),
                rustbgpd_rib::update::DestinationPreparation::Staged
            );
        }
        m = Box::pin(change(m, clean, restore, target)).await;
        phases.push(capture_pair(&mut members, ROWS + u32::from(restore), !restore).await);
    }
    phases
}

#[tokio::test]
async fn multi_page_mid_walk_apply_and_restore_match_authoritative_tcp() {
    let expected = Box::pin(stream(false)).await;
    let actual = Box::pin(stream(true)).await;
    for (index, (left, right)) in expected.iter().zip(&actual).enumerate() {
        assert!(left == right, "TCP delta differs in phase {index}");
    }
}
