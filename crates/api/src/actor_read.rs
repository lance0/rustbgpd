//! Shared transport boundary for read-only requests to the state-owning actors.

use std::net::IpAddr;

use rustbgpd_rib::{PeerId, RetainedRows, RibSummaryQuery, RibUpdate};
use tokio::sync::{mpsc, oneshot};
use tonic::Status;

use crate::health_probe::DaemonGate;
use crate::import_roster::ImportRosterReader;
use crate::peer_types::{
    EnqueuedOperatorQuery, PeerKey, PeerManagerCommand, PeerManagerOperatorQuery,
};

/// Server-side deadline for every peer-manager read. All peer-manager reads
/// are O(peers) state lookups, so this matches the duration class of the
/// neighbor service's `RIB_SNAPSHOT_TIMEOUT`: a wedged actor must surface as
/// `DEADLINE_EXCEEDED` instead of hanging the RPC until client cancel.
pub(crate) use crate::neighbor_observation::PEER_MANAGER_READ_TIMEOUT;

/// Send one read-only request to the peer manager and await its reply.
pub(crate) async fn peer_manager_read<T>(
    tx: &mpsc::Sender<PeerManagerCommand>,
    build: impl FnOnce(oneshot::Sender<T>) -> PeerManagerCommand,
) -> Result<T, Status> {
    bounded_peer_manager_read(tx, build).await
}

/// Use the operator lane when configured, retaining the ordinary command path
/// for service constructors without an operator receiver.
pub(crate) async fn peer_manager_operator_read<T>(
    tx: &mpsc::Sender<PeerManagerCommand>,
    operator_tx: Option<&mpsc::Sender<EnqueuedOperatorQuery>>,
    build: impl FnOnce(oneshot::Sender<T>) -> PeerManagerOperatorQuery,
) -> Result<T, Status> {
    match operator_tx {
        Some(operator_tx) => {
            bounded_peer_manager_read(operator_tx, |reply| build(reply).into()).await
        }
        None => peer_manager_read(tx, |reply| build(reply).into()).await,
    }
}

async fn bounded_peer_manager_read<T, C>(
    tx: &mpsc::Sender<C>,
    build: impl FnOnce(oneshot::Sender<T>) -> C,
) -> Result<T, Status> {
    tokio::time::timeout(PEER_MANAGER_READ_TIMEOUT, async {
        let (reply, response) = oneshot::channel();
        tx.send(build(reply))
            .await
            .map_err(|_| Status::unavailable("peer manager unavailable"))?;
        response
            .await
            .map_err(|_| Status::unavailable("peer manager dropped reply"))
    })
    .await
    .map_err(|_| Status::deadline_exceeded("peer manager read timed out"))?
}

/// The refusal of a read that cannot yet tell an unknown peer from one that
/// startup has still to install.
pub(crate) fn roster_pending() -> Status {
    Status::unavailable("initial configured-peer roster not installed")
}

/// Actor lanes that tell an unknown peer address from a known peer with no
/// rows, for peer-scoped reads.
#[derive(Clone)]
pub(crate) struct KnownPeerQueries {
    pub(crate) peer_manager: mpsc::Sender<PeerManagerCommand>,
    pub(crate) operator_lane: Option<mpsc::Sender<EnqueuedOperatorQuery>>,
    pub(crate) rib: mpsc::Sender<RibUpdate>,
    pub(crate) daemon_gate: DaemonGate,
    /// Published managed-peer roster, for scoped-selector checks and the
    /// candidates a bare link-local selector's error names.
    pub(crate) roster: Option<crate::import_roster::ImportRosterReader>,
}

impl KnownPeerQueries {
    /// Fail with `NOT_FOUND` naming `key` unless it names a known peer.
    ///
    /// Known means a managed peer — a configured neighbor or an accepted
    /// dynamic peer, the `HasPeerAddress` answer —
    /// or a peer the RIB still retains for GR/LLGR after its session (and, for
    /// a dynamic peer, its managed entry) went away, as `ListNeighbors`. The
    /// synthetic peer that owns locally injected routes is always known, even
    /// with nothing injected. Callers ask only when a peer-scoped result is
    /// empty, so a result with rows is never delayed. The whole check, both
    /// reads together, is bounded by one [`PEER_MANAGER_READ_TIMEOUT`]
    /// deadline taken at entry.
    pub(crate) async fn require_known(&self, key: &PeerKey) -> Result<(), Status> {
        let address = key.address;
        if address == crate::injection_service::LOCAL_PEER {
            return Ok(());
        }
        if key.vrf.is_some() {
            // Only configured neighbors are in a VRF: the roster has them all.
            let known = self.roster.as_ref().is_some_and(|roster| {
                let roster = roster.load();
                roster.peers().iter().any(|peer| peer.key == *key)
            });
            return if known {
                Ok(())
            } else if self.daemon_gate.initial_roster_pending() {
                Err(roster_pending())
            } else {
                Err(Status::not_found(format!("neighbor {key} not found")))
            };
        }
        // Snapshot before either actor read: completion may race their replies.
        let initial_roster_pending = self.daemon_gate.initial_roster_pending();
        let known = tokio::time::timeout(PEER_MANAGER_READ_TIMEOUT, async {
            let managed = peer_manager_operator_read(
                &self.peer_manager,
                self.operator_lane.as_ref(),
                |reply| PeerManagerOperatorQuery::HasPeerAddress { address, reply },
            )
            .await?;
            // HasPeerAddress covers every interface. A reload may have
            // moved this address since the caller parsed its selector. An
            // address the roster does not list yet stays known.
            let interface = key.interface.as_deref();
            let managed = managed
                && self.roster.as_ref().is_none_or(|roster| {
                    let roster = roster.load();
                    let neighbors = roster
                        .peers()
                        .iter()
                        .filter(|peer| peer.key.vrf.is_none())
                        .map(|peer| (peer.key.address, peer.key.interface.as_deref()));
                    crate::peer_selector::require_current_scope(key, neighbors).is_ok()
                });
            Ok::<_, Status>(
                managed
                    || retained_rib_peer(&self.rib, address, interface)
                        .await?
                        .is_some(),
            )
        })
        .await
        .map_err(|_| Status::deadline_exceeded("known-peer check timed out"))??;
        if known {
            Ok(())
        } else if initial_roster_pending {
            Err(roster_pending())
        } else {
            Err(Status::not_found(format!("neighbor {key} not found")))
        }
    }
}

/// The RIB identity of the neighbor `key` for a peer-scoped read of `rib`, the
/// RIB of its table.
///
/// A dynamic neighbor whose routes are kept over a graceful restart has none
/// in the roster while it is down, or connected with its OPEN still to come.
/// The RIB then names the identity it keeps the routes under.
/// [`PeerId::UNASSIGNED`] when neither knows the neighbor.
pub(crate) async fn neighbor_rib_peer(
    rib: &mpsc::Sender<RibUpdate>,
    roster: Option<&ImportRosterReader>,
    key: &PeerKey,
) -> Result<PeerId, Status> {
    let peer = crate::peer_selector::rib_peer(roster, key);
    if peer != PeerId::UNASSIGNED {
        return Ok(peer);
    }
    let retained = retained_rib_peer(rib, key.address, key.interface.as_deref()).await?;
    Ok(retained.unwrap_or(PeerId::UNASSIGNED))
}

/// The identity the RIB retains for GR/LLGR at `address`.
///
/// The endpoint is resolved through the reply's captured peer table, so a
/// later rebind or slot reuse cannot change which interface matched.
async fn retained_rib_peer(
    rib: &mpsc::Sender<RibUpdate>,
    address: IpAddr,
    interface: Option<&str>,
) -> Result<Option<PeerId>, Status> {
    let reply = rib_manager_read(rib, |reply| RibUpdate::QueryNeighborRibSnapshots {
        peers: Vec::new(),
        comparison: None,
        include_retained: RetainedRows::At(address),
        reply,
    })
    .await?;
    let peer_scope = reply.peer_scope;
    Ok(reply
        .retained
        .iter()
        .map(|snapshot| snapshot.peer)
        .find(|peer| {
            peer_scope.endpoint(*peer).is_some_and(|endpoint| {
                endpoint.addr == address && endpoint.interface.as_deref() == interface
            })
        }))
}

/// Send one read-only request to the RIB manager and await its reply.
///
/// Unlike [`peer_manager_read`], this is deliberately unbounded here: RIB
/// reads can be legitimately slow at large table sizes, so a single fixed
/// deadline does not fit every caller. Callers that need a bound wrap this
/// in `tokio::time::timeout` (see the neighbor service's
/// `RIB_SNAPSHOT_TIMEOUT`).
pub(crate) async fn rib_manager_read<T>(
    tx: &mpsc::Sender<RibUpdate>,
    build: impl FnOnce(oneshot::Sender<T>) -> RibUpdate,
) -> Result<T, Status> {
    rib_read(tx, build).await
}

/// Use the bounded summary lane when configured. The caller retains its
/// existing deadline across both admission and reply; a closed configured
/// lane never falls back behind the general-query fence.
pub(crate) async fn rib_summary_read<T>(
    tx: &mpsc::Sender<RibUpdate>,
    summary_tx: Option<&mpsc::Sender<RibSummaryQuery>>,
    build: impl FnOnce(oneshot::Sender<T>) -> RibSummaryQuery,
) -> Result<T, Status> {
    match summary_tx {
        Some(summary_tx) => rib_read(summary_tx, build).await,
        None => rib_manager_read(tx, |reply| build(reply).into()).await,
    }
}

pub(crate) async fn rib_read<T, C>(
    tx: &mpsc::Sender<C>,
    build: impl FnOnce(oneshot::Sender<T>) -> C,
) -> Result<T, Status> {
    let (reply, response) = oneshot::channel();
    tx.send(build(reply))
        .await
        .map_err(|_| Status::unavailable("RIB manager unavailable"))?;
    response
        .await
        .map_err(|_| Status::unavailable("RIB manager dropped reply"))
}

/// Known-peer lanes backed by mock actors: `managed` is a managed peer and
/// `retained` holds GR-stale Adj-RIB-In routes; every other address is unknown.
#[cfg(test)]
pub(crate) fn mock_known_peer_queries(managed: IpAddr, retained: IpAddr) -> KnownPeerQueries {
    let (peer_mgr_tx, _) = mpsc::channel(1);
    let (operator_tx, mut operator_rx) = mpsc::channel::<EnqueuedOperatorQuery>(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Some(enqueued) = operator_rx.recv().await {
            let PeerManagerOperatorQuery::HasPeerAddress { address, reply } = enqueued.query else {
                panic!("known-peer check sends only HasPeerAddress");
            };
            let _ = reply.send(address == managed);
        }
    });
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            let RibUpdate::QueryNeighborRibSnapshots {
                reply,
                include_retained: RetainedRows::At(address),
                ..
            } = update
            else {
                panic!("known-peer check sends only QueryNeighborRibSnapshots for one address");
            };
            let row = crate::test_support::neighbor_rib_snapshot(PeerId::from_addr(retained));
            let _ = reply.send(rustbgpd_rib::NeighborRibSnapshotResponse {
                snapshots: Vec::new(),
                retained: (address == retained).then_some(row).into_iter().collect(),
                comparison: None,
                peer_scope: rustbgpd_rib::PeerScope::capture(),
            });
        }
    });
    KnownPeerQueries {
        peer_manager: peer_mgr_tx,
        operator_lane: Some(operator_tx),
        rib: rib_tx,
        daemon_gate: DaemonGate::new(),
        roster: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(address: IpAddr) -> PeerKey {
        PeerKey::new(address, None, None)
    }

    /// Load-bearing: dropping either clause of the known-peer definition
    /// turns a managed or GR-retained peer into `NOT_FOUND`; dropping the
    /// check turns the unknown row green.
    #[tokio::test]
    async fn known_peer_is_managed_or_retained_and_unknown_is_not_found() {
        let managed: IpAddr = "192.0.2.1".parse().unwrap();
        let retained: IpAddr = "192.0.2.2".parse().unwrap();
        let known = mock_known_peer_queries(managed, retained);
        known.require_known(&key(managed)).await.unwrap();
        known.require_known(&key(retained)).await.unwrap();
        let error = known
            .require_known(&key("192.0.2.99".parse().unwrap()))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::NotFound);
        assert_eq!(error.message(), "neighbor 192.0.2.99 not found");
    }

    #[tokio::test]
    async fn unknown_peer_is_unavailable_only_while_initial_roster_is_pending() {
        let managed: IpAddr = "192.0.2.1".parse().unwrap();
        let retained: IpAddr = "192.0.2.2".parse().unwrap();
        let known = mock_known_peer_queries(managed, retained);
        known.daemon_gate.arm_initial_roster();
        known.require_known(&key(managed)).await.unwrap();
        known.require_known(&key(retained)).await.unwrap();
        let unknown: IpAddr = "192.0.2.99".parse().unwrap();
        assert_eq!(
            known.require_known(&key(unknown)).await.unwrap_err().code(),
            tonic::Code::Unavailable
        );
        known.daemon_gate.complete_initial_roster();
        assert_eq!(
            known.require_known(&key(unknown)).await.unwrap_err().code(),
            tonic::Code::NotFound
        );
    }

    #[tokio::test]
    async fn empty_page_rechecks_the_managed_interface_after_a_reload() {
        use crate::import_roster::test_support::{peer, publisher};

        let address = "fe80::1".parse().unwrap();
        let scoped = |interface: &str| PeerKey::new(address, Some(interface.into()), None);
        let mut neighbor = peer("fe80::1", tokio::sync::watch::channel(None).1);
        neighbor.key = scoped("eth0");
        let mut roster = publisher(vec![neighbor.clone()], vec![]);
        let mut known = mock_known_peer_queries(address, "192.0.2.2".parse().unwrap());
        known.roster = Some(roster.reader());
        let selector = crate::peer_selector::require_neighbor(
            "neighbor",
            "fe80::1%eth0",
            "",
            known.roster.as_ref(),
        )
        .unwrap();
        known.require_known(&selector).await.unwrap();

        neighbor.key = scoped("eth1");
        roster.publish(vec![neighbor], vec![].into());
        let err = known.require_known(&selector).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
        assert_eq!(err.message(), "neighbor fe80::1%eth0 not found");
        known.require_known(&scoped("eth1")).await.unwrap();

        // A neighbor added during a reload is managed before the roster that
        // lists it is published: an empty table, not an unknown neighbor.
        roster.publish(vec![], vec![].into());
        known.require_known(&scoped("eth0")).await.unwrap();
    }

    /// A retained peer answers for its own interface only: the check reads
    /// the interface of the selector, not just the address.
    #[tokio::test]
    async fn retained_peer_is_known_by_its_interface() {
        let address: IpAddr = "fe80::1".parse().unwrap();
        let (peer_manager, mut peer_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(PeerManagerCommand::HasPeerAddress { reply, .. }) = peer_rx.recv().await
            {
                let _ = reply.send(false);
            }
        });
        let (rib, mut rib_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(RibUpdate::QueryNeighborRibSnapshots { reply, .. }) = rib_rx.recv().await
            {
                let peer =
                    PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(address, Some("eth0"), None));
                let _ = reply.send(rustbgpd_rib::NeighborRibSnapshotResponse {
                    snapshots: Vec::new(),
                    retained: vec![crate::test_support::neighbor_rib_snapshot(peer)],
                    comparison: None,
                    peer_scope: rustbgpd_rib::PeerScope::capture(),
                });
            }
        });
        let known = KnownPeerQueries {
            peer_manager,
            operator_lane: None,
            rib,
            daemon_gate: DaemonGate::new(),
            roster: None,
        };
        let scoped = |interface: &str| PeerKey::new(address, Some(interface.into()), None);
        known.require_known(&scoped("eth0")).await.unwrap();
        let error = known.require_known(&scoped("eth1")).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::NotFound);
        assert_eq!(error.message(), "neighbor fe80::1%eth1 not found");
    }

    /// A retained peer is matched through the interface captured with the RIB
    /// reply, not a later rebind of its handle. Break-to-red: resolving the
    /// handle after the await checks the rebound interface and rejects the
    /// retained peer.
    #[tokio::test]
    async fn retained_peer_is_known_by_capture_time_interface_after_rebind() {
        let old_addr: IpAddr = "fe80::1".parse().unwrap();
        let new_addr: IpAddr = "fe80::2".parse().unwrap();
        let (peer_manager, mut peer_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(PeerManagerCommand::HasPeerAddress { reply, .. }) = peer_rx.recv().await
            {
                let _ = reply.send(false);
            }
        });
        let (rib, mut rib_rx) = mpsc::channel(8);
        let peer = PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(
            old_addr,
            Some("eth0"),
            None,
        ));
        tokio::spawn(async move {
            while let Some(RibUpdate::QueryNeighborRibSnapshots { reply, .. }) = rib_rx.recv().await
            {
                let peer_scope = rustbgpd_rib::PeerScope::capture();
                assert!(peer.rebind(rustbgpd_rib::PeerEndpoint::new(
                    new_addr,
                    Some("eth1"),
                    None
                )));
                let _ = reply.send(rustbgpd_rib::NeighborRibSnapshotResponse {
                    snapshots: Vec::new(),
                    retained: vec![crate::test_support::neighbor_rib_snapshot(peer)],
                    comparison: None,
                    peer_scope,
                });
            }
        });
        let known = KnownPeerQueries {
            peer_manager,
            operator_lane: None,
            rib,
            daemon_gate: DaemonGate::new(),
            roster: None,
        };
        let selector = PeerKey::new(old_addr, Some("eth0".into()), None);
        known.require_known(&selector).await.unwrap();
        assert!(peer.release());
    }

    /// Load-bearing: the whole existence check shares one
    /// `PEER_MANAGER_READ_TIMEOUT` deadline. A managed read that spends most
    /// of the budget followed by a wedged RIB read must fail at that single
    /// deadline; bounding each read separately answers at the sum instead,
    /// and an unbounded RIB read leaves the check pending past the guard.
    #[tokio::test(start_paused = true)]
    async fn known_peer_check_is_bounded_by_one_deadline() {
        let managed_delay = PEER_MANAGER_READ_TIMEOUT * 3 / 4;
        let (peer_mgr_tx, mut peer_rx) = mpsc::channel(1);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        tokio::spawn(async move {
            while let Some(command) = peer_rx.recv().await {
                if let PeerManagerCommand::HasPeerAddress { reply, .. } = command {
                    tokio::time::sleep(managed_delay).await;
                    let _ = reply.send(false);
                }
            }
        });
        let known = KnownPeerQueries {
            peer_manager: peer_mgr_tx,
            operator_lane: None,
            rib: rib_tx,
            daemon_gate: DaemonGate::new(),
            roster: None,
        };
        let started = tokio::time::Instant::now();
        let error = tokio::time::timeout(
            Duration::from_secs(30),
            known.require_known(&key("192.0.2.99".parse().unwrap())),
        )
        .await
        .expect("known-peer check must be bounded")
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::DeadlineExceeded);
        assert_eq!(started.elapsed(), PEER_MANAGER_READ_TIMEOUT);
    }

    #[tokio::test]
    async fn closed_operator_lane_is_unavailable_for_a_scoped_key() {
        let (peer_tx, _peer_rx) = mpsc::channel(1);
        let (operator_tx, operator_rx) = mpsc::channel(1);
        drop(operator_rx);
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let known = KnownPeerQueries {
            peer_manager: peer_tx,
            operator_lane: Some(operator_tx),
            rib: rib_tx,
            daemon_gate: DaemonGate::new(),
            roster: None,
        };
        let key = crate::peer_types::PeerKey::new(
            "fe80::1".parse().unwrap(),
            Some("eth0".to_string()),
            None,
        );
        let error = known.require_known(&key).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "peer manager unavailable");
    }

    use crate::peer_types::PeerManagerCommand;
    use std::time::Duration;

    #[tokio::test]
    async fn closed_rib_summary_lane_does_not_fall_back() {
        let (tx, mut rx) = mpsc::channel(1);
        let (summary_tx, summary_rx) = mpsc::channel(1);
        drop(summary_rx);
        let error = rib_summary_read(&tx, Some(&summary_tx), |reply| {
            RibSummaryQuery::NeighborRibSnapshots {
                peers: Vec::new(),
                comparison: None,
                reply,
                include_retained: RetainedRows::None,
            }
        })
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn operator_read_bounds_admission_and_reply() {
        for full in [false, true] {
            let (tx, _rx) = mpsc::channel(1);
            let (operator_tx, mut operator_rx) = mpsc::channel(1);
            if full {
                let (reply, _response) = oneshot::channel();
                operator_tx
                    .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
                    .await
                    .unwrap();
            }
            let started = tokio::time::Instant::now();
            let error = peer_manager_operator_read(&tx, Some(&operator_tx), |reply| {
                PeerManagerOperatorQuery::ListPeers { reply }
            })
            .await
            .unwrap_err();
            assert_eq!(error.code(), tonic::Code::DeadlineExceeded);
            assert_eq!(started.elapsed(), PEER_MANAGER_READ_TIMEOUT);
            assert!(operator_rx.try_recv().is_ok());
            assert!(operator_rx.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn operator_read_without_lane_retains_command_fallback() {
        let (tx, mut rx) = mpsc::channel(1);
        let actor = tokio::spawn(async move {
            let PeerManagerCommand::ListPeers { reply } = rx.recv().await.unwrap() else {
                panic!("expected ordinary peer read");
            };
            reply.send(Vec::new()).unwrap();
        });
        let peers = peer_manager_operator_read(&tx, None, |reply| {
            PeerManagerOperatorQuery::ListPeers { reply }
        })
        .await
        .unwrap();
        assert!(peers.is_empty());
        actor.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn operator_read_stamp_includes_channel_admission_wait() {
        let (tx, _rx) = mpsc::channel(1);
        let (operator_tx, mut operator_rx) = mpsc::channel(1);
        let (reply, _response) = oneshot::channel();
        operator_tx
            .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
            .await
            .unwrap();
        let task = tokio::spawn(async move {
            peer_manager_operator_read(&tx, Some(&operator_tx), |reply| {
                PeerManagerOperatorQuery::ListPeers { reply }
            })
            .await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(500)).await;
        drop(operator_rx.recv().await.unwrap());
        let enqueued = operator_rx.recv().await.unwrap();
        assert_eq!(enqueued.enqueued.elapsed(), Duration::from_millis(500));
        let PeerManagerOperatorQuery::ListPeers { reply } = enqueued.query else {
            panic!("expected operator peer list");
        };
        reply.send(Vec::new()).unwrap();
        assert!(task.await.unwrap().unwrap().is_empty());
    }

    /// Load-bearing: without a server-side deadline inside
    /// `peer_manager_read`, a wedged peer-manager actor leaves the request
    /// pending forever and the outer test guard expires instead of observing
    /// the production `DeadlineExceeded` status.
    #[tokio::test(start_paused = true)]
    async fn stalled_peer_manager_read_returns_deadline_exceeded() {
        let (tx, rx) = mpsc::channel(1);
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            peer_manager_read(&tx, |reply| PeerManagerCommand::ListPeers { reply }),
        )
        .await
        .expect("peer-manager read must be bounded server-side");
        assert_eq!(result.unwrap_err().code(), tonic::Code::DeadlineExceeded);
        // Held so the command is accepted but never answered.
        drop(rx);
    }
}
