//! The source is down under graceful restart, and the session that replaced it
//! crashes before its OPEN. The next session still has to end the retained
//! routes wherever a session that replaced the source directly would.

use super::restart_reconnect::accept_reconnect;
use super::staged_commit::{commit, stage};
use super::*;
use crate::peer_manager::tests::collision::deny_one_prefix_chain;
use crate::peer_manager::tests::session_crash::crash_behind_deferred_cleanup;
use rustbgpd_wire::{AsPath, AsPathSegment, Ipv4NlriEntry, PathAttribute};

/// The retained route again, with our own AS in its path.
pub(super) fn looped_route() -> Message {
    let Message::Update(update) = peer_update([198, 51, 100, 0], None) else {
        unreachable!("peer_update builds an UPDATE")
    };
    let mut attributes = update.parse(true, false, &[]).unwrap().attributes;
    for attribute in &mut attributes {
        if let PathAttribute::AsPath(path) = attribute {
            *path = AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![SOURCE_ASN, 65001])],
            };
        }
    }
    Message::Update(UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        }],
        &[],
        &attributes,
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

/// The replacement of the crashed session cannot connect, so only its own
/// record of the retained routes can end them.
async fn crashed_replacement() -> Retained {
    let mut fixture = retained_source().await;
    let first = fixture.mgr.peers[&key(SOURCE)].session_id();
    fixture
        .mgr
        .peers
        .get_mut(&key(SOURCE))
        .unwrap()
        .transport_config
        .remote_addr = SocketAddr::new(SOURCE, 9);
    let _second = accept_reconnect(&mut fixture.mgr).await;
    assert_ne!(fixture.mgr.peers[&key(SOURCE)].session_id(), first);
    crash_behind_deferred_cleanup(&mut fixture.mgr, SOURCE).await;
    assert_retention_and_advertisement_unchanged(&mut fixture).await;
    fixture
}

async fn assert_withdrawn(mut fixture: Retained) {
    fixture.observer.await_withdrawn(prefix()).await;
    await_loc_rib_count(&fixture.rib_tx, 0).await;
    fixture.rib_task.abort();
}

#[tokio::test]
async fn a_refused_version_ends_the_stale_route() {
    let mut fixture = Box::pin(crashed_replacement()).await;
    let (mut client, _) = establish_source_with(&mut fixture.mgr, graceful_open(SOURCE_ASN)).await;
    send_bgp_message(&mut client, &looped_route()).await;
    assert_withdrawn(fixture).await;
}

#[tokio::test]
async fn a_disable_ends_the_stale_route() {
    let mut fixture = Box::pin(crashed_replacement()).await;
    fixture.mgr.disable_peer(key(SOURCE), None).await.unwrap();
    assert_withdrawn(fixture).await;
}

#[tokio::test]
async fn a_reset_or_bfd_down_ends_the_stale_route() {
    for command in [
        PeerCommand::AdministrativeReset { reason: None },
        PeerCommand::BfdDown,
    ] {
        let fixture = Box::pin(crashed_replacement()).await;
        let handle = fixture.mgr.peers[&key(SOURCE)].handle();
        handle.commands_sender().send(command).await.unwrap();
        assert_withdrawn(fixture).await;
    }
}

#[tokio::test]
async fn an_import_change_ends_the_stale_route_only_once_committed() {
    let mut fixture = Box::pin(crashed_replacement()).await;
    let priors = stage(&mut fixture.mgr, deny_policy_chain()).await;
    super::dial_import::restore(&mut fixture.mgr, priors).await;
    commit(&mut fixture.mgr).await.unwrap();
    assert_retention_and_advertisement_unchanged(&mut fixture).await;
    stage(&mut fixture.mgr, deny_policy_chain()).await;
    commit(&mut fixture.mgr).await.unwrap();
    assert_withdrawn(fixture).await;
}

/// The neighbor is back and has sent a route again when the import change that
/// was made while it was down commits. Only the route from before goes.
#[tokio::test]
async fn a_late_commit_keeps_a_route_the_new_session_sent() {
    const NEW: [u8; 4] = [203, 0, 113, 0];
    let mut fixture = Box::pin(crashed_replacement()).await;
    stage(&mut fixture.mgr, deny_one_prefix_chain()).await;
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    let (mut client, _) = establish_source_with(&mut fixture.mgr, open).await;
    send_bgp_message(&mut client, &peer_update(NEW, None)).await;
    await_loc_rib_count(&fixture.rib_tx, 2).await;
    commit(&mut fixture.mgr).await.unwrap();
    fixture.observer.await_withdrawn(prefix()).await;
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
    fixture.observer.drain();
    let new = Prefix::V4(Ipv4Prefix::new(NEW.into(), 24));
    assert_eq!(fixture.observer.routes, BTreeSet::from([new]));
    fixture.rib_task.abort();
}
