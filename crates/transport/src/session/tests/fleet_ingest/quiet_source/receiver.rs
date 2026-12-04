//! A real outbound peer receiving the RIB's export on a real TCP stream.
//!
//! Registration uses the session's own export encoder and `PeerUp` sender; the
//! RIB does the distribution. `drain` consumes only what the last manual actor
//! poll delivered, drives the real per-session encoder and writer, and reads
//! the socket through a KEEPALIVE FIFO marker, so its result belongs to
//! completed actor polls rather than to scheduling luck. An empty outbound
//! channel means the previous drain already read through its marker, so there
//! is nothing to wait for and no wire read is issued.
use super::*;
use std::collections::BTreeSet;

/// Remote ASN of the witness. It must not appear in any source's `AS_PATH`, or
/// eBGP loop detection would suppress that source's routes.
const WITNESS_PEER_ASN: u32 = 64_512;

/// Distinct from the 1..=9 epoch identities the fixture's sources use.
const WITNESS_SESSION_ID: u64 = 10;
const WITNESS_PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 1);

/// A real outbound peer receiving the RIB's own export of every best path.
pub(super) struct Witness {
    session: PeerSession,
    socket: TcpStream,
    announced: BTreeSet<Prefix>,
    ready: bool,
}

impl Witness {
    /// Build the receiver's negotiated session and connected TCP pair. No RIB
    /// message is sent until [`Self::register`].
    pub(super) async fn new(primary: &mpsc::Sender<RibUpdate>) -> Self {
        let (mut session, _rib_rx) = make_test_session_with_rib(65_001, WITNESS_PEER_ASN);
        session.rib_tx = primary.clone();
        session.peer_ip = IpAddr::V4(WITNESS_PEER_IP);
        session.session_identity = SessionIdentity::primary(WITNESS_SESSION_ID);
        let (client, socket) = connected_stream_pair().await;
        session.test_install_stream(client);
        install_test_negotiated_session(&mut session, negotiated_session(WITNESS_PEER_ASN, false));
        session.publish_export_profile();
        Self {
            session,
            socket,
            announced: BTreeSet::new(),
            ready: false,
        }
    }

    /// Queue the session's outbound registration through its production
    /// senders. Synchronous: call it before source routes are queued and while
    /// the RIB channel has room, so both messages are admitted immediately.
    ///
    /// The FSM builds `PeerUp` inline in its Established action, with no
    /// reusable helper, so the fields the session has negotiated are mirrored
    /// here.
    pub(super) fn register(&mut self) {
        let peer = self.session.rib_peer();
        let session_id = self.session.session_identity.id;
        let encoder = self.session.export_encoder.clone();
        self.session
            .send_to_rib(RibUpdate::SetPeerExportEncoder {
                peer,
                session_id,
                encoder,
            })
            .expect("witness export encoder reaches the RIB");
        register_session(&mut self.session);
        assert!(
            self.session.rib_backlog.is_empty(),
            "witness registration must be admitted immediately; register before queueing source routes"
        );
    }

    /// True once the initial End-of-RIB has been read off the wire: the RIB
    /// has answered the registration and receiver startup is complete.
    pub(super) fn ready(&self) -> bool {
        self.ready
    }

    /// Every prefix currently announced on the observed wire.
    pub(super) fn announced(&self) -> &BTreeSet<Prefix> {
        &self.announced
    }

    /// Drain what the RIB delivered since the previous call and return the
    /// prefixes newly announced on the receiver's wire, in wire order.
    ///
    /// The fixture is monotone, so a withdrawal or a second announcement of a
    /// live prefix is a harness failure.
    pub(super) async fn drain(&mut self) -> Vec<Prefix> {
        let Ok(first) = self.session.outbound_rx.try_recv() else {
            return Vec::new();
        };
        self.session.test_drain_outbound(first).await;
        while let Ok(envelope) = self.session.outbound_rx.try_recv() {
            self.session.test_drain_outbound(envelope).await;
        }
        self.session
            .enqueue_bulk(&Message::Keepalive)
            .expect("witness writer accepts the drain marker");
        let mut fresh = Vec::new();
        loop {
            match read_single_bgp_message(&mut self.socket).await {
                Message::Keepalive => return fresh,
                Message::Update(update) => {
                    let parsed = update
                        .parse(true, false, &[])
                        .expect("witness decodes an exported UPDATE");
                    if parsed.announced.is_empty() && parsed.withdrawn.is_empty() {
                        assert!(
                            parsed.attributes.is_empty(),
                            "body-less UPDATE must be an End-of-RIB, got {:?}",
                            parsed.attributes
                        );
                        self.ready = true;
                        continue;
                    }
                    assert!(
                        parsed.withdrawn.is_empty(),
                        "withdrawal on a monotone announcement workload: {:?}",
                        parsed.withdrawn
                    );
                    for route in parsed.announced {
                        assert_eq!(route.path_id, 0, "witness negotiated no Add-Path");
                        let prefix = Prefix::V4(route.prefix);
                        assert!(
                            self.announced.insert(prefix),
                            "duplicate announcement of prefix {prefix:?}"
                        );
                        fresh.push(prefix);
                    }
                }
                other => panic!("unexpected message from witness peer: {other:?}"),
            }
        }
    }
}
