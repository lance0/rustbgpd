//! Prefix filters (RFC 5291) that one peer sends back to back never keep its
//! session from answering an edit, and take effect in the order they came.

use super::*;

use crate::test_support::route_from_peer;
use rustbgpd_wire::orf::{
    AddressPrefixOrf, OrfAction, OrfCapEntry, OrfCapType, OrfEntries, OrfEntryGroup, OrfMatch,
    OrfPayload, OrfSendReceive, OrfType, WhenToRefresh,
};
use rustbgpd_wire::{RouteRefreshMessage, encode_message};

/// Longer than the 500 ms a session has to answer an edit, and again its
/// undo, with the state reads that follow each. Shorter than the 2 s for
/// which four filters used to keep a session waiting.
const PAST_THE_UNDO: Duration = Duration::from_millis(1800);

/// An Established source that may push filters, over `rib`.
async fn filtering_source(
    mgr: PeerManager,
    rib: &mpsc::Sender<RibUpdate>,
    task: tokio::task::JoinHandle<()>,
    mut config: PeerManagerNeighborConfig,
) -> (Retained, TcpStream) {
    config.prefix_orf_receive = true;
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    open.capabilities
        .push(Capability::OutboundRouteFilter(vec![OrfCapEntry {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            orf_types: vec![OrfCapType {
                orf_type: OrfType::AddressPrefix,
                send_receive: OrfSendReceive::Send,
            }],
        }]));
    Box::pin(established_source_on(mgr, rib.clone(), task, config, open)).await
}

fn encoded(refresh: RouteRefreshMessage) -> Vec<u8> {
    encode_message(&Message::RouteRefresh(refresh))
        .unwrap()
        .to_vec()
}

fn filter(when_to_refresh: WhenToRefresh, entries: Vec<AddressPrefixOrf>) -> Vec<u8> {
    let payload = OrfPayload {
        when_to_refresh,
        groups: vec![OrfEntryGroup {
            orf_type: OrfType::AddressPrefix,
            entries: OrfEntries::AddressPrefix(entries),
        }],
    };
    encoded(RouteRefreshMessage::new_with_orf(
        Afi::Ipv4,
        Safi::Unicast,
        payload,
    ))
}

fn entry(action: OrfAction, sequence: u32, prefix: Option<Prefix>) -> AddressPrefixOrf {
    AddressPrefixOrf {
        action,
        match_: OrfMatch::Permit,
        sequence,
        min_len: 0,
        max_len: 0,
        prefix,
    }
}

fn permit(sequence: u32, addr: [u8; 4]) -> AddressPrefixOrf {
    entry(OrfAction::Add, sequence, Some(network(addr)))
}

/// The peer sends four filters in one write while the RIB is busy, its queue
/// still with room, and an operator edits the neighbor or its group. An
/// export edit waits for the RIB itself, which is freed during that edit.
///
/// Red proof: while the session waited up to 500 ms for the RIB's reply to
/// each filter, an edit got no answer, and neither did the undo of a policy
/// edit: it settled as a divergence that stops the daemon.
async fn applies_while_filters_wait_for_a_busy_rib(change: Edit) {
    let (mut mgr, rib, task) = manager_with_rib_for(load_test_config(GROUP_RELOAD_TOML));
    let (mailbox, mut queued) = mpsc::channel(64);
    mgr.rib_tx = mailbox.clone();
    let idle = Arc::new(tokio::sync::Semaphore::new(1));
    let (turn, next) = (Arc::clone(&idle), rib.clone());
    tokio::spawn(async move {
        while let Some(update) = queued.recv().await {
            let _turn = turn.acquire().await.unwrap();
            if next.send(update).await.is_err() {
                break;
            }
        }
    });
    let mut config = plain();
    if matches!(change, Edit::GroupPolicy | Edit::GroupLimit) {
        config.peer_group = Some("edge".to_string());
    }
    let (mut f, mut source) = Box::pin(filtering_source(mgr, &rib, task, config)).await;
    until(|| mailbox.capacity() == mailbox.max_capacity()).await;

    // The forwarder holds the first filter; a second one would stay queued.
    let busy = idle.acquire().await.unwrap();
    let filters: Vec<u8> = (1..=4)
        .flat_map(|sequence| {
            filter(
                WhenToRefresh::Immediate,
                vec![permit(sequence, [10, 0, 0, 0])],
            )
        })
        .collect();
    let room = mailbox.reserve_many(60).await.unwrap();
    source.write_all(&filters).await.unwrap();
    // One slot taken and given back is too brief to see, so watch the
    // session's own count of what it was sent.
    let refreshes = || {
        f.mgr
            .metrics
            .registry()
            .gather()
            .iter()
            .filter(|family| family.name() == "bgp_messages_received_total")
            .flat_map(prometheus::proto::MetricFamily::get_metric)
            .filter(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.value() == "route_refresh")
            })
            .map(|metric| metric.get_counter().get_value())
            .sum::<f64>()
    };
    until(|| refreshes() >= 1.0).await;
    let (class, reply) = if matches!(change, Edit::Export) {
        tokio::time::pause();
        let (outcome, ()) = tokio::join!(edit(&mut f.mgr, change), async {
            tokio::time::sleep(PAST_THE_UNDO).await;
            drop(busy);
        });
        tokio::time::resume();
        outcome
    } else {
        let outcome = edit(&mut f.mgr, change).await;
        drop(busy);
        outcome
    };
    assert_eq!(class, Class::Applied, "{change:?}: {reply}");
    drop(room);
    f.rib_task.abort();
}

#[tokio::test]
async fn an_export_edit_applies_while_filters_wait_for_a_busy_rib() {
    applies_while_filters_wait_for_a_busy_rib(Edit::Export).await;
}

#[tokio::test]
async fn a_neighbor_import_edit_applies_while_filters_wait_for_a_busy_rib() {
    applies_while_filters_wait_for_a_busy_rib(Edit::NeighborPolicy).await;
}

#[tokio::test]
async fn a_group_import_edit_applies_while_filters_wait_for_a_busy_rib() {
    applies_while_filters_wait_for_a_busy_rib(Edit::GroupPolicy).await;
}

#[tokio::test]
async fn a_neighbor_limit_edit_applies_while_filters_wait_for_a_busy_rib() {
    applies_while_filters_wait_for_a_busy_rib(Edit::NeighborLimit).await;
}

#[tokio::test]
async fn a_group_limit_edit_applies_while_filters_wait_for_a_busy_rib() {
    applies_while_filters_wait_for_a_busy_rib(Edit::GroupLimit).await;
}

/// Filters and a plain refresh in one write: the peer ends up with what the
/// last filter permits, although that one was DEFER and waits for the
/// refresh behind it to take effect.
#[tokio::test]
async fn filters_and_a_refresh_in_one_write_leave_the_last_filters_routes() {
    const FIRST: [u8; 4] = [10, 1, 0, 0];
    const SECOND: [u8; 4] = [10, 2, 0, 0];
    const THIRD: [u8; 4] = [10, 3, 0, 0];
    let (mgr, rib, task) = manager_with_rib_for(load_test_config(GROUP_RELOAD_TOML));
    let (f, mut source) = Box::pin(filtering_source(mgr, &rib, task, plain())).await;
    for addr in [FIRST, SECOND, THIRD] {
        let (reply, injected) = oneshot::channel();
        let next_hop = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let local = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let route = route_from_peer(
            network(addr),
            next_hop,
            rustbgpd_rib::RouteOrigin::Local,
            0,
            local,
        );
        rib.send(RibUpdate::InjectRoute { route, reply })
            .await
            .unwrap();
        injected.await.unwrap().unwrap();
    }
    let frames = [
        filter(WhenToRefresh::Immediate, vec![permit(1, FIRST)]),
        filter(WhenToRefresh::Immediate, vec![permit(2, SECOND)]),
        filter(
            WhenToRefresh::Defer,
            vec![entry(OrfAction::RemoveAll, 0, None), permit(1, THIRD)],
        ),
        encoded(RouteRefreshMessage::new(Afi::Ipv4, Safi::Unicast)),
    ];
    source.write_all(&frames.concat()).await.unwrap();

    let mut held = BTreeSet::new();
    let mut buf = BytesMut::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        while held != BTreeSet::from([network(THIRD)]) {
            let Message::Update(update) = read_bgp_message(&mut source, &mut buf).await else {
                continue;
            };
            let parsed = update.parse(true, false, &[]).unwrap();
            for entry in parsed.withdrawn {
                held.remove(&Prefix::V4(entry.prefix));
            }
            for entry in parsed.announced {
                held.insert(Prefix::V4(entry.prefix));
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the peer ends up with {held:?}"));
    f.rib_task.abort();
}
