//! Shutdown while a step-by-step job is running. The real actor is polled by
//! hand so a job that never yields fails the turn cap instead of hanging.

use super::*;

/// Closing the main channel while the old source table still retires ends the
/// actor, and the retirement is served before it returns.
#[tokio::test(start_paused = true)]
async fn shutdown_during_source_retirement() {
    for rows in [32, 128] {
        for signal in [ShutdownSignal::ChannelClose, ShutdownSignal::BeginClose] {
            let (mut manager, peers, _receivers) = rs_fixture(2, rows);
            let new = one_prefix_chain(0xFDE8_2102);
            complete_prestage(&mut manager, peers[0], &new);
            commit_fenced(&mut manager, &peers, &new);
            assert!(manager.transition_source_retiring().is_some());
            let end = run_shutdown(manager, signal, vec![]);
            assert!(end.manager.transition_source_retiring().is_none());
            assert_eq!(
                end.manager.outbound_closing,
                matches!(signal, ShutdownSignal::BeginClose)
            );
            eprintln!(
                "rows={rows} {signal:?} polls={} work={:?}",
                end.polls,
                crate::manager::tests::nonzero_work(&end.work)
            );
        }
    }
}

/// Closing the actor during a destination build finishes the build and its
/// reply, or reports the refusal; it never leaves the build parked.
#[tokio::test(start_paused = true)]
async fn channel_close_and_begin_close_during_destination_prestage() {
    for rows in [32, 128] {
        for signal in [ShutdownSignal::ChannelClose, ShutdownSignal::BeginClose] {
            let (mut manager, peers, _receivers) = rs_fixture(2, rows);
            let new = one_prefix_chain(0xFDE8_2102);
            let (reply, mut response) = oneshot::channel();
            manager.begin_destination_prestage(peers[0], Some(&new), reply);
            let end = run_shutdown(manager, signal, vec![]);
            assert!(end.manager.pending_destination_prestage.is_none());
            let result = response.try_recv().expect("the destination reply");
            assert!(result.is_ok(), "rows={rows} {signal:?}: {result:?}");
            eprintln!(
                "rows={rows} {signal:?} polls={} work={:?}",
                end.polls,
                crate::manager::tests::nonzero_work(&end.work)
            );
        }
    }
}

/// Closing the actor during the clean reload finishes the transition and its
/// reply rather than leaving the fence behind.
#[tokio::test(start_paused = true)]
async fn channel_close_and_begin_close_during_clean_reload() {
    for rows in [32, 128] {
        for signal in [ShutdownSignal::ChannelClose, ShutdownSignal::BeginClose] {
            let (mut manager, peers, _receivers) = rs_fixture(2, rows);
            let new = one_prefix_chain(0xFDE8_2102);
            complete_prestage(&mut manager, peers[0], &new);
            let mut response = start_clean_transition(&mut manager, &peers, &new);
            let end = run_shutdown(manager, signal, vec![]);
            assert!(end.manager.pending_clean_policy_transition.is_none());
            let result = response.try_recv().expect("the transition reply");
            assert!(result.is_ok(), "rows={rows} {signal:?}: {result:?}");
            eprintln!(
                "rows={rows} {signal:?} polls={} work={:?}",
                end.polls,
                crate::manager::tests::nonzero_work(&end.work)
            );
        }
    }
}

/// The caller that asked for the destination is gone. The actor still retires
/// the build and exits without leaving it parked or fabricating a reply.
#[tokio::test(start_paused = true)]
async fn shutdown_with_a_closed_prestage_reply() {
    for rows in [32, 128] {
        for signal in [ShutdownSignal::ChannelClose, ShutdownSignal::BeginClose] {
            let (mut manager, peers, _receivers) = rs_fixture(2, rows);
            let new = one_prefix_chain(0xFDE8_2102);
            let (reply, response) = oneshot::channel();
            manager.begin_destination_prestage(peers[0], Some(&new), reply);
            drop(response);
            let end = run_shutdown(manager, signal, vec![]);
            assert!(end.manager.pending_destination_prestage.is_none());
            assert!(end.manager.prestaged_inventory.is_none());
            eprintln!(
                "rows={rows} {signal:?} polls={} work={:?}",
                end.polls,
                crate::manager::tests::nonzero_work(&end.work)
            );
        }
    }
}
