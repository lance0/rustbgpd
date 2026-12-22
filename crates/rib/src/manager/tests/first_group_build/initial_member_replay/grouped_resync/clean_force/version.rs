//! A forced resend must not invalidate an unrelated listing on every page.
use super::*;
use crate::manager::tests::exportability::MockExactExportEncoder;
use crate::update::{ExactExportKey, RoutePage, RoutePageVersion, route_query_key};

fn listing(
    manager: &mut RibManager,
    peer: PeerId,
    previous: Option<&RoutePage>,
) -> Result<RoutePage, RoutePageError> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_query_routes_page_versioned(
        RouteQueryScope::Advertised { peer },
        None,
        previous.map(|page| route_query_key(page.routes.last().unwrap())),
        previous.map(|page| page.version),
        8,
        reply,
    );
    response.try_recv().unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Change {
    OneTurn,
    Paged,
    Withdraw,
    Refuse,
    Replace,
}

fn advertised_version(manager: &RibManager) -> RoutePageVersion {
    manager.route_page_advertised_version.unwrap()
}

#[test]
fn unrelated_listing_survives_repeated_pages_but_not_visible_changes() {
    use Change::{OneTurn, Paged, Refuse, Replace, Withdraw};
    for change in [OneTurn, Paged, Withdraw, Refuse, Replace] {
        let (mut m, _tx, mut rx, expected) = settled(4);
        let peer = receiver(1);
        let sibling = receiver(2);
        m.initial_member_replays.min_routes = None;
        let mut other = join(&mut m, sibling, 2, &DUAL);
        while other.try_recv().is_ok() {}
        m.initial_member_replays.min_routes = Some(1);
        m.initial_member_replays.resync_in_one_turn = matches!(change, OneTurn);
        let key = prefixes(77)[0];
        if matches!(change, Refuse) {
            let encoder = MockExactExportEncoder::accepting(1);
            encoder.set_profile(2, [ExactExportKey::Unicast(key, 0)]);
            m.peer_export_encoders.insert(peer, encoder);
        }
        let before = advertised_version(&m);
        let mut done = request(&mut m, peer);
        let first = listing(&mut m, sibling, None).unwrap();
        assert!(first.has_more);
        // The synchronous path also invalidates in the distribution pass,
        // but there is no listing opportunity inside that turn.
        assert_ne!(first.version, before);
        if matches!(change, Withdraw | Replace) {
            let mut update = test_routes_received(peer_v4(SOURCE), vec![]);
            let RibUpdate::RoutesReceived {
                announced,
                withdrawn,
                ..
            } = &mut update
            else {
                unreachable!()
            };
            if matches!(change, Withdraw) {
                withdrawn.push((key, 0));
            } else {
                announced.push(route(key, SOURCE, 250));
            }
            m.handle_update(update);
            drain_route_chunks(&mut m);
        }
        let mut pages = 0;
        let mut rows = 0;
        let mut gone = 0;
        for _ in 0..128 {
            let version = advertised_version(&m);
            m.wake_initial_member_replay();
            m.advance_pending_initial_registration();
            while let Ok(page) = rx.try_recv() {
                pages += 1;
                rows += page.announce.len();
                if page.unicast_withdrawals().any(|(p, _)| *p == key) {
                    assert_ne!(advertised_version(&m), version, "{change:?}");
                    gone += 1;
                }
            }
            if !m.is_initial_member_replay(peer) {
                break;
            }
        }
        assert_eq!(done.try_recv(), Err(TryRecvError::Closed));
        assert_eq!(gone, usize::from(matches!(change, Withdraw | Refuse)));
        let resumed = listing(&mut m, sibling, Some(&first));
        if matches!(change, OneTurn | Paged) {
            assert_eq!(rows, expected.len());
            assert_eq!(pages == 1, matches!(change, OneTurn));
            assert_eq!(advertised_version(&m), first.version, "{change:?}");
            assert!(!resumed.unwrap().routes.is_empty());
        } else {
            assert_eq!(
                resumed.unwrap_err(),
                RoutePageError::Invalidated,
                "{change:?}"
            );
        }
    }
}

#[test]
fn initial_registration_pages_move_the_advertised_version() {
    let (mut m, _tx, _) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut m, peer, 64, false, false);
    drop(first_page(&mut m, &mut rx));
    let page = listing(&mut m, peer, None).unwrap();
    assert!(page.has_more);
    m.wake_initial_member_replay();
    drop(first_page(&mut m, &mut rx));
    assert_eq!(
        listing(&mut m, peer, Some(&page)).unwrap_err(),
        RoutePageError::Invalidated
    );
}
