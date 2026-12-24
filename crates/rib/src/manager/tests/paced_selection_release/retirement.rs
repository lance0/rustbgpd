use super::*;
use crate::manager::slice_timing;
use crate::update::PeerExportPolicyReplacement;
use rustbgpd_policy::{Policy, PolicyAction, PolicyChain};
use std::num::NonZeroU64;
use std::task::{Context, Waker};

fn cleanup_pages() -> usize {
    slice_timing::group_work()
        .get("optional_retirement_pages")
        .copied()
        .unwrap_or_default()
}

fn step(mut actor: std::pin::Pin<&mut impl Future<Output = RibManager>>) {
    assert!(
        actor
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
}

#[tokio::test(start_paused = true)]
async fn replacement_after_a_timed_out_preparation_runs_before_release_finishes() {
    let (mut manager, tx, mut receivers) = held_client_group(3, 4096, false);
    manager.handle_update(source_end_of_rib());
    // Start at a batch boundary with routes still to send to the third client.
    while receivers[2].is_empty() || manager.release_delivery_pending() {
        assert!(manager.unicast_release_runnable());
        manager.advance_unicast_release();
    }
    let policy = Some(PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }]));
    let preparation = NonZeroU64::new(7);
    let (reply, prepared) = oneshot::channel();
    manager.handle_update(RibUpdate::PrepareExportPolicyDestination {
        preparation,
        peer: client(0),
        export_policy: policy.clone(),
        reply,
    });
    assert!(manager.pending_destination_prestage.is_some());
    // The peer manager drops its reply on timeout, then sends both commands
    // through ordinary intake. Neither may bypass the detached table.
    drop(prepared);
    let discard = RibUpdate::DiscardPreparedExportPolicyDestination {
        peer: client(0),
        export_policy: policy.clone(),
        prepared_batch: preparation,
    };
    assert!(manager.admit_primary(discard).is_none());
    assert!(manager.optional_destination_retirement_active());
    let replacement = |peer| PeerExportPolicyReplacement {
        peer,
        export_policy: policy.clone(),
        original_registration: None,
    };
    let (reply, answer) = oneshot::channel();
    let replace = RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: vec![replacement(client(0)), replacement(client(1))],
        reply,
    };
    assert!(manager.admit_primary(replace).is_none());
    // An authoritative reply can hand members back unchanged. Complete the
    // peer manager's paced walk before declaring the policy applied.
    let mut change = std::pin::pin!(async {
        let mut pending = answer.await.unwrap().unwrap();
        let mut cost = None;
        while !pending.is_empty() {
            let (reply, result) = oneshot::channel();
            tx.try_send(RibUpdate::ApplyPacedExportPolicies {
                replacements: pending.into_iter().map(replacement).collect(),
                cost,
                reply,
            })
            .unwrap();
            let outcome = result.await.unwrap().unwrap();
            assert!(outcome.skipped.is_empty());
            assert!(outcome.applied > 0);
            pending = outcome.pending;
            cost = outcome.cost;
        }
    });
    let mut actor = std::pin::pin!(manager.run_actor());
    let mut tables = [const { BTreeSet::new() }; 3];
    let mut markers = [0; 3];
    let mut applied = false;
    for _ in 0..1000 {
        step(actor.as_mut());
        for (n, receiver) in receivers.iter_mut().enumerate() {
            while let Ok(update) = receiver.try_recv() {
                apply(&mut tables[n], &update);
                markers[n] += usize::from(update.end_of_rib.contains(&FAMILY));
            }
        }
        if !applied
            && change
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        {
            assert!(
                tables[2].len() < 4096,
                "policy waited for the whole release"
            );
            applied = true;
        }
        if applied && markers == [1; 3] {
            assert_eq!(tables.each_ref().map(BTreeSet::len), [0, 0, 4096]);
            return;
        }
        // A changed client gets End-of-RIB on the one-second retry timer.
        tokio::time::advance(Duration::from_millis(10)).await;
    }
    panic!("release did not settle: applied={applied}, markers={markers:?}");
}

#[tokio::test(start_paused = true)]
async fn cleanup_shares_release_turns_without_delaying_delivery() {
    let mut control = Vec::new();
    for cleanup in [false, true] {
        // Each batch needs three delivery steps. Keep cleanup pending across
        // the first batch so the delivery fence is exercised too.
        let (mut manager, _tx, mut receivers) = held_client_group(33, ROUTES, false);
        manager.handle_update(source_end_of_rib());
        if cleanup {
            let rows = 7 * crate::loc_rib::registration_page_rows() + 1;
            manager.retire_action_payload(vec![make_indexed_route(0, SOURCE); rows]);
        }
        let mut actor = std::pin::pin!(manager.run_actor());
        let start = cleanup_pages();
        let mut deliveries = Vec::new();
        let mut markers = 0;
        let mut rows = 0_usize;
        for _ in 0..1000 {
            let before = cleanup_pages();
            step(actor.as_mut());
            let pages = cleanup_pages() - before;
            assert!(pages <= 1);
            let mut sent = 0;
            for receiver in &mut receivers {
                while let Ok(update) = receiver.try_recv() {
                    sent += update.announce.len();
                    markers += usize::from(update.end_of_rib.contains(&FAMILY));
                }
            }
            rows += sent;
            deliveries.push(sent);
            if !rows.is_multiple_of(receivers.len()) {
                assert_eq!(pages, 0, "cleanup inside a staged delivery");
            }
            if markers == receivers.len() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(markers, receivers.len());
        assert_eq!(rows, receivers.len() * ROUTES as usize);
        if cleanup {
            assert_eq!(deliveries, control);
            assert_eq!(cleanup_pages() - start, 8);
        } else {
            control = deliveries;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn cleanup_advances_when_every_release_step_opens_a_delivery() {
    // After an overflow, a removed best route is delivered at once. With no
    // live path for any of these rows, no step leaves the batch seam open.
    let (mut manager, _tx, mut receivers) = held_client_group(3, 1, false);
    for n in 1..=8 * 1024 {
        let route = make_indexed_route(n, SOURCE);
        assert!(
            manager
                .loc_rib
                .recompute(route.prefix, std::iter::once(&route))
        );
    }
    manager.mark_deferred_selection_overflow_for_test(FAMILY);
    manager.handle_update(source_end_of_rib());
    let rows = 7 * crate::loc_rib::registration_page_rows() + 1;
    manager.retire_action_payload(vec![make_indexed_route(0, SOURCE); rows]);
    let start = cleanup_pages();
    let mut actor = std::pin::pin!(manager.run_actor());
    let mut markers = 0;
    for _ in 0..1000 {
        let before = cleanup_pages();
        step(actor.as_mut());
        assert!(cleanup_pages() - before <= 1);
        for receiver in &mut receivers {
            while let Ok(update) = receiver.try_recv() {
                markers += usize::from(update.end_of_rib.contains(&FAMILY));
            }
        }
        if cleanup_pages() - start == 8 {
            assert_eq!(markers, 0, "cleanup waited for the whole release");
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("cleanup did not finish: {} pages", cleanup_pages() - start);
}
