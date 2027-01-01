//! `SoftResetIn` status: send the real command through the manager's dispatch
//! against a controlled session and assert the status its caller receives.

use super::*;
use rustbgpd_api::peer_types::PeerLifecycleError;
use rustbgpd_transport::{PeerCommand, PeerCommandError, PeerHandle, RefreshAnswer};

enum Reply {
    Ok,
    /// The connection owes no replay for the family.
    Skip,
    Err(PeerCommandError),
    Drop,
    /// The session ends without answering.
    End,
}

fn manager_with_session(replies: Vec<Reply>) -> (PeerManager, PeerKey) {
    let mut mgr = test_peer_manager();
    let addr: IpAddr = "10.0.0.2".parse().unwrap();
    let peer = PeerKey::new(addr, None, None);
    let replies = Arc::new(Mutex::new(replies));
    let (commands, mut rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            if let PeerCommand::SendRouteRefresh { reply, .. } = command {
                match replies.lock().unwrap().remove(0) {
                    Reply::Ok => reply.send(Ok(RefreshAnswer::Requested)).unwrap(),
                    Reply::Skip => reply.send(Ok(RefreshAnswer::NothingToSend)).unwrap(),
                    Reply::Err(error) => reply.send(Err(error)).unwrap(),
                    Reply::Drop => drop(reply),
                    Reply::End => {
                        rx.close();
                        drop(reply);
                    }
                }
            }
        }
        Ok(())
    });
    insert_test_managed_peer(
        &mut mgr,
        addr,
        PeerHandle::from_parts(commands, task),
        false,
    );
    (mgr, peer)
}

async fn reset_status(
    mgr: &mut PeerManager,
    peer: PeerKey,
    families: Vec<(Afi, Safi)>,
) -> PeerLifecycleError {
    let (reply, response) = oneshot::channel();
    let _ = mgr
        .dispatch_command(PeerManagerCommand::SoftResetIn {
            peer,
            families,
            reply,
        })
        .await;
    response.await.unwrap().unwrap_err()
}

fn family() -> Vec<(Afi, Safi)> {
    vec![(Afi::Ipv4, Safi::Unicast)]
}

#[tokio::test]
async fn unknown_peer_stays_not_found() {
    let (mut mgr, _) = manager_with_session(vec![]);
    let status = reset_status(
        &mut mgr,
        PeerKey::new("10.0.0.9".parse().unwrap(), None, None),
        family(),
    )
    .await;
    assert!(
        matches!(status, PeerLifecycleError::NotFound(_)),
        "{status}"
    );
}

#[tokio::test]
async fn not_established_and_no_route_refresh_are_failed_precondition() {
    for error in [
        PeerCommandError::NotEstablished,
        PeerCommandError::RouteRefreshUnsupported,
    ] {
        let (mut mgr, peer) = manager_with_session(vec![Reply::Err(error)]);
        let status = reset_status(&mut mgr, peer, family()).await;
        assert!(
            matches!(status, PeerLifecycleError::Precondition(_)),
            "{status}"
        );
    }
}

#[tokio::test]
async fn a_named_family_not_negotiated_is_failed_precondition() {
    let (mut mgr, peer) =
        manager_with_session(vec![Reply::Err(PeerCommandError::FamilyNotNegotiated {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        })]);
    let status = reset_status(&mut mgr, peer, family()).await;
    assert!(
        matches!(status, PeerLifecycleError::Precondition(_)),
        "{status}"
    );
}

#[tokio::test]
async fn a_lost_reply_is_deadline_exceeded() {
    let (mut mgr, peer) = manager_with_session(vec![Reply::Drop]);
    let status = reset_status(&mut mgr, peer, family()).await;
    assert!(
        matches!(status, PeerLifecycleError::DeadlineExceeded(_)),
        "{status}"
    );
}

/// The session took the request, so its end does not prove that nothing was
/// sent.
#[tokio::test]
async fn a_session_that_ends_without_answering_is_deadline_exceeded() {
    let (mut mgr, peer) = manager_with_session(vec![Reply::End]);
    let status = reset_status(&mut mgr, peer, family()).await;
    assert!(
        matches!(status, PeerLifecycleError::DeadlineExceeded(_)),
        "{status}"
    );
}

#[tokio::test]
async fn a_later_named_family_refused_after_delivery_is_internal() {
    let (mut mgr, peer) = manager_with_session(vec![
        Reply::Ok,
        Reply::Err(PeerCommandError::FamilyNotNegotiated {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        }),
    ]);
    let status = reset_status(
        &mut mgr,
        peer,
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
    )
    .await;
    assert!(
        matches!(status, PeerLifecycleError::Internal(_)),
        "{status}"
    );
}

/// A family the session skipped is not delivery: the first real refusal is
/// still a failed precondition.
#[tokio::test]
async fn a_later_family_refused_after_a_skip_is_precondition() {
    let (mut mgr, peer) = manager_with_session(vec![
        Reply::Skip,
        Reply::Err(PeerCommandError::FamilyNotNegotiated {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        }),
    ]);
    let status = reset_status(
        &mut mgr,
        peer,
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
    )
    .await;
    assert!(
        matches!(status, PeerLifecycleError::Precondition(_)),
        "{status}"
    );
}

#[tokio::test]
async fn a_later_family_refused_after_delivery_is_internal() {
    let (mut mgr, peer) = manager_with_session(vec![
        Reply::Ok,
        Reply::Err(PeerCommandError::SendFailed("writer closed".to_string())),
    ]);
    let status = reset_status(
        &mut mgr,
        peer,
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
    )
    .await;
    assert!(
        matches!(status, PeerLifecycleError::Internal(_)),
        "{status}"
    );
}
