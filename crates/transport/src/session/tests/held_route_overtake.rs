//! What a peer is sent when a session's export-policy change or IPv6 export
//! unlock goes to the RIB ahead of the session's own held route input
//! (`send_to_rib_ahead_of_held_routes`), against the same input in strict
//! FIFO, and against the parent's equivalent: the same route still unread in
//! the session's socket behind its own budget. The session's held routes can
//! change the best path for a prefix the command re-exports to this same
//! peer, so the comparison is the peer's whole wire sequence per prefix,
//! End-of-RIB included, not only its final state. The final state must be
//! the same in all three orders, and going ahead must produce a sequence
//! strict order or unread input already produces. A fourth run holds the
//! routes as an oversized batch admitted in chunks, with the command landing
//! between two chunks; it must send what going ahead of the whole message
//! sends.
//!
//! Each run uses a real RIB actor and the session's real encoder and writer;
//! the test reads the peer end of the TCP stream.
use super::*;
use rustbgpd_rib::PeerExportPolicyReplacement;
use rustbgpd_rib::ingest_budget::{FleetIngest, IngestBudget};
use rustbgpd_wire::{MpReachNlri, MpUnreachNlri};
use std::collections::BTreeMap;

const LOCAL_ASN: u32 = 65001;
const PEER_ASN: u32 = 65020;
const PEER: Ipv4Addr = Ipv4Addr::new(10, 3, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 3, 0, 2);
const C: Ipv4Addr = Ipv4Addr::new(10, 3, 0, 3);
const TAG: u32 = 0xfde8_0777;
/// Route rows in the session's held message besides the contested prefix,
/// so the message is too large to bypass the fleet bound.
const FILLERS: u32 = 20;

#[derive(Clone, Copy, Debug)]
enum Command {
    /// `UpdateExportPolicy`, then the peer manager's authoritative apply.
    ExportPolicy,
    /// `PeerFamilySendable` for IPv6 unicast, queued directly.
    Ipv6Unlock,
    /// Real `PeerCommand::UpdateRuntimeConfig` unlocking withheld IPv6 unicast.
    Ipv6UnlockRuntimeConfig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    /// The command goes ahead of the held routes (the code under test).
    Ahead,
    /// The held message is an oversized batch admitted in chunks: the
    /// fillers' chunk is already in the RIB, and the command goes ahead of
    /// the held chunk carrying the session's path, so it lands between two
    /// parts of one UPDATE.
    AheadMidBatch,
    /// The command waits behind the held routes, as plain session order.
    Fifo,
    /// The parent's behavior: no fleet hold, the session's path is still
    /// unread in its socket behind its own spent budget when the command
    /// arrives, and is read once the budget returns.
    Unread,
}

#[derive(Clone, Copy, Debug)]
struct Scenario {
    command: Command,
    /// The held path is better than the competing ones (shorter AS path).
    held_is_best: bool,
    /// Add-Path send, two paths, on the peer's IPv4 unicast.
    add_path: bool,
}

fn contested(command: Command) -> Prefix {
    match command {
        Command::ExportPolicy => Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 18, 7, 0), 24)),
        Command::Ipv6Unlock | Command::Ipv6UnlockRuntimeConfig => {
            Prefix::V6(Ipv6Prefix::new("2001:db8:7::".parse().unwrap(), 48))
        }
    }
}

/// A path for `prefix` from `source`, with an AS path of `hops` ASNs unique
/// to the source.
fn path(source: Ipv4Addr, prefix: Prefix, hops: u32) -> Route {
    // The receiving session's own paths start with its peer's AS, as a
    // decoded eBGP UPDATE must.
    let first = if source == PEER {
        PEER_ASN
    } else {
        65_100 + 10 * u32::from(source.octets()[3])
    };
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(
                (0..hops).map(|i| first + i).collect(),
            )],
        }),
    ];
    let next_hop = match prefix {
        Prefix::V4(_) => {
            attributes.push(PathAttribute::NextHop(source));
            IpAddr::V4(source)
        }
        Prefix::V6(_) => IpAddr::V6(Ipv6Addr::new(
            0x2001,
            0xdb8,
            0xffff,
            0,
            0,
            0,
            0,
            u16::from(source.octets()[3]),
        )),
    };
    Route {
        prefix,
        peer: PeerId::from_addr(IpAddr::V4(source)),
        next_hop,
        attributes: AttrSet::new(attributes),
        ..make_route(100)
    }
}

fn routes_received(peer: PeerId, session_id: u64, announced: Vec<Route>) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer,
        session_id,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

/// Permit everything, tagging the contested prefix: the re-export after the
/// change is visible on the wire.
fn tagging_policy(prefix: Prefix) -> PolicyChain {
    let mut statement = retention_statement(Some(prefix), PolicyAction::Permit);
    statement.modifications.communities_add.push(TAG);
    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }])
}

struct Receiver {
    session: PeerSession,
    socket: TcpStream,
    exports: mpsc::Receiver<OutboundRouteUpdate>,
    add_path: bool,
}

impl Receiver {
    /// An eBGP session registered with the RIB for IPv4 unicast, with IPv6
    /// unicast negotiated but withheld for the unlock cases.
    async fn register(rib_tx: &mpsc::Sender<RibUpdate>, scenario: Scenario) -> Self {
        let ipv6 = matches!(
            scenario.command,
            Command::Ipv6Unlock | Command::Ipv6UnlockRuntimeConfig
        );
        let runtime_config_unlock = matches!(scenario.command, Command::Ipv6UnlockRuntimeConfig);
        let mut families = vec![(Afi::Ipv4, Safi::Unicast)];
        if ipv6 {
            families.push((Afi::Ipv6, Safi::Unicast));
        }
        let mut peer_config = PeerConfig::new(LOCAL_ASN, PEER_ASN, Ipv4Addr::new(10, 0, 0, 1));
        peer_config.families.clone_from(&families);
        peer_config.add_path_send = scenario.add_path;
        let mut config = TransportConfig::new(peer_config, SocketAddr::new(IpAddr::V4(PEER), 179));
        if !runtime_config_unlock {
            config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
        }
        let (_cmd_tx, cmd_rx) = mpsc::channel(8);
        let mut session = PeerSession::new(
            config,
            BgpMetrics::new(),
            cmd_rx,
            rib_tx.clone(),
            None,
            None,
            None,
            None,
            None,
            false,
        );
        session.ingest_budget = Some(IngestBudget::new());
        let (client, socket) = connected_stream_pair().await;
        session.test_install_stream(client);
        let mut negotiated = negotiated_session(PEER_ASN, false);
        negotiated.negotiated_families.clone_from(&families);
        if scenario.add_path {
            negotiated
                .add_path_families
                .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Send);
            negotiated
                .effective_add_path_send_limits
                .insert((Afi::Ipv4, Safi::Unicast), 2);
        }
        let exports = if runtime_config_unlock {
            session
                .execute_actions(vec![Action::SessionEstablished(Box::new(negotiated))])
                .await;
            assert!(
                session.ipv6_unicast_withheld,
                "IPv6 unicast must be withheld over IPv4 without local_ipv6_nexthop"
            );
            let (_, dummy_rx) = mpsc::channel(1);
            std::mem::replace(&mut session.outbound_rx, dummy_rx)
        } else {
            install_test_negotiated_session(&mut session, negotiated);
            session.publish_export_profile();
            Self::register_direct_peer_up(rib_tx, &session, scenario.add_path).await
        };
        Self {
            session,
            socket,
            exports,
            add_path: scenario.add_path,
        }
    }

    async fn register_direct_peer_up(
        rib_tx: &mpsc::Sender<RibUpdate>,
        session: &PeerSession,
        add_path: bool,
    ) -> mpsc::Receiver<OutboundRouteUpdate> {
        let peer = session.rib_peer();
        let session_id = session.session_identity.id;
        rib_tx
            .send(RibUpdate::SetPeerExportEncoder {
                peer,
                session_id,
                encoder: session.export_encoder.clone(),
            })
            .await
            .unwrap();
        let (outbound_tx, exports) = mpsc::channel(256);
        rib_tx
            .send(RibUpdate::PeerUp {
                supersedes: None,
                peer,
                session_id,
                peer_asn: PEER_ASN,
                peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
                outbound_tx,
                export_policy: None,
                // IPv6 unicast starts withheld; the unlock makes it sendable.
                sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
                is_ebgp: true,
                route_reflector_client: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: if add_path {
                    vec![((Afi::Ipv4, Safi::Unicast), 2)]
                } else {
                    vec![]
                },
                negotiated_orf_recv: vec![],
                negotiated_llgr_families: vec![],
            })
            .await
            .unwrap();
        exports
    }

    /// Everything the peer has been sent since the last read, in wire order,
    /// once the RIB has finished every message queued before this call.
    async fn read(&mut self, rib_tx: &mpsc::Sender<RibUpdate>) -> Vec<String> {
        let (reply, count) = oneshot::channel();
        rib_tx
            .send(RibUpdate::QueryLocRibCount { reply })
            .await
            .unwrap();
        count.await.unwrap();
        while let Ok(envelope) = self.exports.try_recv() {
            self.session.test_drain_outbound(envelope).await;
        }
        // Same writer FIFO as the data: the marker ends the read.
        self.session.enqueue_bulk(&Message::Keepalive).unwrap();
        let add_path: Vec<_> = if self.add_path {
            vec![(Afi::Ipv4, Safi::Unicast)]
        } else {
            vec![]
        };
        let mut events = Vec::new();
        loop {
            let update = match read_single_bgp_message(&mut self.socket).await {
                Message::Keepalive => return events,
                Message::Update(update) => update,
                other => panic!("unexpected message to the peer: {other:?}"),
            };
            let parsed = update.parse(true, self.add_path, &add_path).unwrap();
            let as_path = parsed.attributes.iter().find_map(|attr| match attr {
                PathAttribute::AsPath(path) => Some(format!("{path:?}")),
                _ => None,
            });
            let tagged = parsed.attributes.iter().any(
                |attr| matches!(attr, PathAttribute::Communities(values) if values.contains(&TAG)),
            );
            let describe = |prefix: &Prefix, path_id: u32| {
                format!(
                    "{prefix:?}#{path_id} {} tagged={tagged}",
                    as_path.as_deref().unwrap_or("-")
                )
            };
            let mut empty = parsed.announced.is_empty() && parsed.withdrawn.is_empty();
            for entry in &parsed.withdrawn {
                events.push(format!(
                    "withdraw {:?}#{}",
                    Prefix::V4(entry.prefix),
                    entry.path_id
                ));
            }
            for entry in &parsed.announced {
                events.push(format!(
                    "announce {}",
                    describe(&Prefix::V4(entry.prefix), entry.path_id)
                ));
            }
            for attr in &parsed.attributes {
                match attr {
                    PathAttribute::MpReachNlri(reach) => {
                        let MpReachNlri { announced, .. } = reach.as_ref();
                        empty &= announced.is_empty();
                        for entry in announced {
                            events.push(format!(
                                "announce {}",
                                describe(&entry.prefix, entry.path_id)
                            ));
                        }
                    }
                    PathAttribute::MpUnreachNlri(unreach) => {
                        let MpUnreachNlri { afi, withdrawn, .. } = unreach.as_ref();
                        if withdrawn.is_empty() {
                            events.push(format!("end-of-rib {afi:?}"));
                            empty = false;
                        }
                        for entry in withdrawn {
                            events.push(format!("withdraw {:?}#{}", entry.prefix, entry.path_id));
                        }
                    }
                    _ => {}
                }
            }
            if empty && parsed.attributes.is_empty() {
                events.push("end-of-rib Ipv4".to_owned());
            }
        }
    }
}

/// The peer's Adj-RIB-Out after `events`: announced identity to its last
/// description.
fn final_state<'a>(events: impl IntoIterator<Item = &'a String>) -> BTreeMap<String, String> {
    let mut state = BTreeMap::new();
    for event in events {
        if let Some(rest) = event.strip_prefix("announce ") {
            // The key is the prefix and path ID, up to the space after `#`.
            let hash = rest.find('#').unwrap();
            let end = rest[hash..].find(' ').map_or(rest.len(), |at| hash + at);
            let (key, description) = (&rest[..end], &rest[end..]);
            state.insert(key.to_owned(), description.to_owned());
        } else if let Some(key) = event.strip_prefix("withdraw ") {
            state.remove(key);
        }
    }
    state
}

/// The events about `prefix`, and every End-of-RIB, in order.
fn about(events: &[String], prefix: Prefix) -> Vec<String> {
    let needle = format!("{prefix:?}#");
    events
        .iter()
        .filter(|event| event.contains(&needle) || event.starts_with("end-of-rib"))
        .cloned()
        .collect()
}

/// Run `scenario` in `order`: competing paths are in the RIB and sent, the
/// session's own path for the contested prefix is held for the fleet bound,
/// the command is given, then the held input is admitted. Returns the
/// peer's events before the command and after it.
/// `two_paths`: the session holds two paths for the prefix (IDs 1 and 2) in
/// place of one filler, so the old fixed-size cut fell between them.
async fn run(scenario: Scenario, order: Order, two_paths: bool) -> (Vec<String>, Vec<String>) {
    let (rib_tx, rib_rx) = mpsc::channel(256);
    let (_query_tx, query_rx) = mpsc::channel(8);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let mut receiver = Receiver::register(&rib_tx, scenario).await;
    let prefix = contested(scenario.command);
    let competitors: &[Ipv4Addr] = if scenario.add_path { &[B, C] } else { &[B] };
    for &source in competitors {
        let peer = PeerId::from_addr(IpAddr::V4(source));
        register_test_source(&rib_tx, peer, 0).await;
        rib_tx
            .send(routes_received(peer, 0, vec![path(source, prefix, 3)]))
            .await
            .unwrap();
    }
    let before = receiver.read(&rib_tx).await;
    if matches!(scenario.command, Command::Ipv6UnlockRuntimeConfig) {
        assert_eq!(
            about(&before, prefix),
            vec!["end-of-rib Ipv4".to_owned(), "end-of-rib Ipv6".to_owned()],
            "withheld IPv6 unicast must send only empty EoRs before unlock"
        );
    }
    if order == Order::Unread {
        return Box::pin(unread_run(scenario, receiver, rib_tx, actor, before)).await;
    }

    // The session's own path for the prefix, with enough other rows to need
    // fleet rows, waits for a bound other sessions hold. Mid-batch, the
    // bound is one chunk of the fillers: their chunk takes it, and the
    // session's path, the last row, waits for it to return.
    let (fleet, others) = if order == Order::AheadMidBatch {
        (FleetIngest::with_rows(FILLERS as usize), None)
    } else {
        let fleet = FleetIngest::with_rows(64);
        let others = fleet.acquire(64).await.unwrap();
        (fleet, Some(others))
    };
    let _free = paid_fleet_ingest(&mut receiver.session, fleet);
    let session = &mut receiver.session;
    let peer = session.rib_peer();
    let session_id = session.session_identity.id;
    session
        .deliver_routes_to_rib(routes_received(
            peer,
            session_id,
            held_routes(peer, prefix, scenario.held_is_best, two_paths),
        ))
        .unwrap();
    assert!(
        session.held_for_fleet_only(),
        "the session's own path is held"
    );

    let policy = tagging_policy(prefix);
    if order == Order::AheadMidBatch {
        assert_eq!(
            session.rib_backlog.len(),
            1,
            "the fillers' chunk is admitted, the session's path is held"
        );
    }
    run_command_and_admit_held(session, scenario.command, order, &rib_tx, &policy, others).await;
    assert!(receiver.session.rib_backlog.is_empty());
    let after = receiver.read(&rib_tx).await;
    drop(receiver);
    drop(rib_tx);
    actor.abort();
    (before, after)
}

async fn run_command_and_admit_held(
    session: &mut PeerSession,
    command: Command,
    order: Order,
    rib_tx: &mpsc::Sender<RibUpdate>,
    policy: &PolicyChain,
    others: Option<tokio::sync::OwnedSemaphorePermit>,
) {
    let peer = session.rib_peer();
    let session_id = session.session_identity.id;
    if matches!(command, Command::Ipv6UnlockRuntimeConfig) {
        match order {
            Order::Ahead | Order::AheadMidBatch => {
                let held = session.rib_backlog.len();
                unlock_ipv6_via_runtime_config(session).await;
                assert_eq!(
                    session.rib_backlog.len(),
                    held,
                    "UpdateRuntimeConfig unlock must go ahead of held routes"
                );
                drop(others);
                admit_held(session).await;
            }
            Order::Fifo => {
                drop(others);
                admit_held(session).await;
                unlock_ipv6_via_runtime_config(session).await;
            }
            Order::Unread => unreachable!("run in `unread_run`"),
        }
        return;
    }
    let update = match command {
        Command::ExportPolicy => {
            session.export_policy = Some(policy.clone());
            RibUpdate::SetPeerSessionExportPolicy {
                peer,
                session_id,
                export_policy: Some(policy.clone()),
            }
        }
        Command::Ipv6Unlock => RibUpdate::PeerFamilySendable {
            peer,
            session_id,
            family: (Afi::Ipv6, Safi::Unicast),
            add_path_send_limit: None,
        },
        Command::Ipv6UnlockRuntimeConfig => unreachable!("handled above"),
    };
    match order {
        Order::Ahead | Order::AheadMidBatch => {
            let held = session.rib_backlog.len();
            session.send_to_rib_ahead_of_held_routes(update).unwrap();
            assert_eq!(session.rib_backlog.len(), held, "the command went ahead");
            apply_after_ack(command, rib_tx, peer, policy).await;
            drop(others);
            admit_held(session).await;
        }
        Order::Fifo => {
            session.send_to_rib(update).unwrap();
            drop(others);
            admit_held(session).await;
            apply_after_ack(command, rib_tx, peer, policy).await;
        }
        Order::Unread => unreachable!("run in `unread_run`"),
    }
}

/// Share `fleet` and take the epoch's free small envelopes, so a split
/// message's short tail chunk pays and waits like the rest.
fn paid_fleet_ingest(
    session: &mut PeerSession,
    fleet: FleetIngest,
) -> [rustbgpd_rib::ingest_budget::IngestPermit; 2] {
    session.set_fleet_ingest(fleet);
    let budget = session.ingest_budget.as_ref().unwrap();
    [budget.charge(1), budget.charge(1)]
}

/// The session's held message: the fillers, then its own path for `prefix`,
/// or with `two_paths` one filler fewer and two paths for `prefix`, so the
/// message has 21 rows and its prefix's rows end at rows 20 and 21.
fn held_routes(peer: PeerId, prefix: Prefix, held_is_best: bool, two_paths: bool) -> Vec<Route> {
    let fillers = if two_paths { FILLERS - 1 } else { FILLERS };
    let mut held: Vec<_> = (0..fillers)
        .map(|i| {
            let filler = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a64_0000 + (i << 8)), 24));
            path(PEER, filler, 1)
        })
        .collect();
    let own = path(PEER, prefix, if held_is_best { 1 } else { 5 });
    if two_paths {
        for path_id in [1, 2] {
            held.push(Route {
                path_id,
                ..own.clone()
            });
        }
    } else {
        held.push(own);
    }
    for route in &mut held {
        route.peer = peer;
    }
    held
}

/// The parent-equivalent run: the session's own path arrives as an UPDATE
/// the session leaves unread behind its spent budget; the command is
/// admitted at once (nothing is held); the budget returns and the UPDATE is
/// read.
async fn unread_run(
    scenario: Scenario,
    mut receiver: Receiver,
    rib_tx: mpsc::Sender<RibUpdate>,
    actor: tokio::task::JoinHandle<()>,
    before: Vec<String>,
) -> (Vec<String>, Vec<String>) {
    let prefix = contested(scenario.command);
    let session = &mut receiver.session;
    enter_test_fsm_established(session);
    let peer = session.rib_peer();
    let session_id = session.session_identity.id;
    let spent = session
        .ingest_budget
        .as_ref()
        .unwrap()
        .charge(rustbgpd_rib::ingest_budget::INGEST_BUDGET_ROUTES);
    session.ingest_gate_closed = true;
    let own = path(PEER, prefix, if scenario.held_is_best { 1 } else { 5 });
    let as_path = own.attributes.iter().find_map(|attr| match attr {
        PathAttribute::AsPath(path) => Some(path.clone()),
        _ => None,
    });
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(as_path.unwrap()),
    ];
    let update = match prefix {
        Prefix::V4(v4) => {
            attrs.push(PathAttribute::NextHop(PEER));
            UpdateMessage::build(
                &[Ipv4NlriEntry {
                    path_id: 0,
                    prefix: v4,
                }],
                &[],
                &attrs,
                true,
                false,
                Ipv4UnicastMode::Body,
            )
        }
        Prefix::V6(_) => {
            attrs.push(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                next_hop: own.next_hop,
                link_local_next_hop: None,
                announced: vec![rustbgpd_wire::NlriEntry { path_id: 0, prefix }],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })));
            UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body)
        }
    };
    let pdu = rustbgpd_wire::encode_message(&Message::Update(update)).unwrap();
    session.read_buf.buf.extend_from_slice(&pdu);
    session.process_read_buffer().await;
    assert!(!session.read_buf.buf.is_empty(), "the UPDATE stays unread");

    let policy = tagging_policy(prefix);
    if matches!(scenario.command, Command::Ipv6UnlockRuntimeConfig) {
        unlock_ipv6_via_runtime_config(session).await;
        assert!(
            session.rib_backlog.is_empty(),
            "nothing held: admitted at once"
        );
    } else {
        let command = match scenario.command {
            Command::ExportPolicy => {
                session.export_policy = Some(policy.clone());
                RibUpdate::SetPeerSessionExportPolicy {
                    peer,
                    session_id,
                    export_policy: Some(policy.clone()),
                }
            }
            Command::Ipv6Unlock => RibUpdate::PeerFamilySendable {
                peer,
                session_id,
                family: (Afi::Ipv6, Safi::Unicast),
                add_path_send_limit: None,
            },
            Command::Ipv6UnlockRuntimeConfig => unreachable!("handled above"),
        };
        session.send_to_rib(command).unwrap();
        assert!(
            session.rib_backlog.is_empty(),
            "nothing held: admitted at once"
        );
        apply_after_ack(scenario.command, &rib_tx, peer, &policy).await;
    }
    // The RIB finishes the session's earlier routes: the gate reopens and
    // the UPDATE is read.
    drop(spent);
    session.reopen_ingest_gate().await;
    assert!(session.read_buf.buf.is_empty(), "the UPDATE was read");
    let after = receiver.read(&rib_tx).await;
    drop(receiver);
    drop(rib_tx);
    actor.abort();
    (before, after)
}

/// Send a real `PeerCommand::UpdateRuntimeConfig` that supplies
/// `local_ipv6_nexthop`, unlocking the session's withheld IPv6 unicast family.
async fn unlock_ipv6_via_runtime_config(session: &mut PeerSession) {
    assert!(
        session.ipv6_unicast_withheld,
        "IPv6 unicast must start withheld"
    );
    let nh: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let config = &session.config;
    let update = crate::handle::PeerRuntimeConfigUpdate {
        max_prefixes: config.max_prefixes,
        max_prefixes_ipv4: config.max_prefixes_ipv4,
        max_prefixes_ipv6: config.max_prefixes_ipv6,
        max_prefixes_received_ipv4: config.max_prefixes_received_ipv4,
        max_prefixes_received_ipv6: config.max_prefixes_received_ipv6,
        max_prefixes_family: config.max_prefixes_family,
        max_prefix_action: config.max_prefix_action,
        max_prefix_warning_percent: config.max_prefix_warning_percent,
        gr_stale_routes_time: config.gr_stale_routes_time,
        gr_peer_restart_time_max: config.gr_peer_restart_time_max,
        local_ipv6_nexthop: Some(nh),
        remove_private_as: config.remove_private_as,
        retain_pre_policy: config.retain_pre_policy,
    };
    let (reply, done) = oneshot::channel();
    assert_eq!(
        session
            .handle_command(PeerCommand::UpdateRuntimeConfig {
                refusable: true,
                config: Box::new(update),
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await,
        ControlFlow::Continue(())
    );
    assert!(
        done.await.unwrap().unwrap(),
        "UpdateRuntimeConfig must report ipv6_unlock_only = true"
    );
    assert!(
        !session.ipv6_unicast_withheld,
        "IPv6 unicast must be unlocked after UpdateRuntimeConfig"
    );
    assert_eq!(session.config.local_ipv6_nexthop, Some(nh));
}

/// The fleet returned rows: the held head takes them and the backlog is
/// delivered, as the run loop's arm does.
async fn admit_held(session: &mut PeerSession) {
    let acquired = super::inbound::poll_fleet_acquire(&mut session.fleet_acquire).await;
    session.admit_fleet_head(acquired);
    session.advance_rib_backlog(Err(())).await;
}

/// What the peer manager does once the session acknowledges an
/// export-policy change: commit it for the peer's outbound with an
/// authoritative apply, then walk the members that apply handed back
/// (`deferred`, an ungrouped member such as an Add-Path receiver) with paced
/// commands until none is pending.
async fn apply_after_ack(
    command: Command,
    rib_tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    policy: &PolicyChain,
) {
    if !matches!(command, Command::ExportPolicy) {
        return;
    }
    let replacement = || PeerExportPolicyReplacement {
        original_registration: None,
        peer,
        export_policy: Some(policy.clone()),
    };
    let (reply, applied) = oneshot::channel();
    rib_tx
        .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: vec![replacement()],
            reply,
        })
        .await
        .unwrap();
    let mut pending = applied.await.unwrap().unwrap();
    let mut cost = None;
    while !pending.is_empty() {
        let (reply, outcome) = oneshot::channel();
        rib_tx
            .send(RibUpdate::ApplyPacedExportPolicies {
                replacements: vec![replacement()],
                cost,
                reply,
            })
            .await
            .unwrap();
        let outcome = outcome.await.unwrap().unwrap();
        cost = outcome.cost;
        pending = outcome.pending;
    }
}

/// One announcement as `Receiver::read` describes it: `prefix`, path ID,
/// the AS path after our own AS, and whether it carries the new tag.
fn announce(prefix: Prefix, path_id: u32, as_path: &[u32], tagged: bool) -> String {
    let path = AsPath {
        segments: vec![AsPathSegment::AsSequence(
            std::iter::once(LOCAL_ASN)
                .chain(as_path.iter().copied())
                .collect(),
        )],
    };
    format!("announce {prefix:?}#{path_id} {path:?} tagged={tagged}")
}

fn withdraw(prefix: Prefix, path_id: u32) -> String {
    format!("withdraw {prefix:?}#{path_id}")
}

/// B's and C's AS paths, as `path` builds them with three hops.
const VIA_B: [u32; 3] = [65_120, 65_121, 65_122];
const VIA_C: [u32; 3] = [65_130, 65_131, 65_132];

/// What each order must send for the contested prefix after the command,
/// End-of-RIB included: an order that sends nothing fails here, not only
/// the comparison between orders.
struct Expected {
    ahead: Vec<String>,
    fifo: Vec<String>,
    unread: Vec<String>,
}

async fn compare(scenario: Scenario, expected: Expected) {
    let (ahead_before, ahead_after) = Box::pin(run(scenario, Order::Ahead, false)).await;
    let (fifo_before, fifo_after) = Box::pin(run(scenario, Order::Fifo, false)).await;
    let (unread_before, unread_after) = Box::pin(run(scenario, Order::Unread, false)).await;
    let (mid_before, mid_after) = Box::pin(run(scenario, Order::AheadMidBatch, false)).await;
    // Two held paths for the prefix where a fixed-size cut fell between
    // them: both stay in the held chunk, so the command lands ahead of the
    // whole prefix, exactly as ahead of the whole message.
    let (_, two_ahead) = Box::pin(run(scenario, Order::Ahead, true)).await;
    let (_, two_mid) = Box::pin(run(scenario, Order::AheadMidBatch, true)).await;
    let prefix = contested(scenario.command);
    assert_eq!(
        ahead_before, fifo_before,
        "{scenario:?}: same starting point"
    );
    assert_eq!(
        ahead_before, unread_before,
        "{scenario:?}: same starting point"
    );
    assert_eq!(
        ahead_before, mid_before,
        "{scenario:?}: same starting point"
    );
    let ahead = about(&ahead_after, prefix);
    let fifo = about(&fifo_after, prefix);
    let unread = about(&unread_after, prefix);
    eprintln!(
        "{scenario:?}\n  before: {:?}\n  ahead:  {ahead:?}\n  fifo:   {fifo:?}\n  unread: {unread:?}",
        about(&fifo_before, prefix)
    );
    assert_eq!(ahead, expected.ahead, "{scenario:?}: ahead");
    assert_eq!(fifo, expected.fifo, "{scenario:?}: strict order");
    assert_eq!(unread, expected.unread, "{scenario:?}: unread input");
    // Between two chunks of one UPDATE the command sends what it sends
    // ahead of the whole message: the chunks are complete route input, as
    // two UPDATEs would be.
    assert_eq!(
        about(&mid_after, prefix),
        expected.ahead,
        "{scenario:?}: ahead, mid-batch"
    );
    assert_eq!(
        about(&two_mid, prefix),
        about(&two_ahead, prefix),
        "{scenario:?}: two held paths, mid-batch against ahead"
    );
    let fifo_final = final_state(fifo_before.iter().chain(&fifo_after));
    assert_eq!(
        final_state(ahead_before.iter().chain(&ahead_after)),
        fifo_final,
        "{scenario:?}: final Adj-RIB-Out, ahead against FIFO"
    );
    assert_eq!(
        final_state(unread_before.iter().chain(&unread_after)),
        fifo_final,
        "{scenario:?}: final Adj-RIB-Out, unread against FIFO"
    );
    assert_eq!(
        final_state(mid_before.iter().chain(&mid_after)),
        fifo_final,
        "{scenario:?}: final Adj-RIB-Out, mid-batch against FIFO"
    );
    assert!(
        ahead == fifo || ahead == unread,
        "{scenario:?}: the overtake sent {ahead:?}, which neither strict order ({fifo:?}) nor input still unread in the socket ({unread:?}) produces"
    );
}

/// A's better held path: going ahead re-exports B's path under the new
/// policy and withdraws it once A's path lands, as unread input does; strict
/// order withdraws it first and the policy change sends nothing more.
#[tokio::test]
async fn export_policy_ahead_of_a_held_better_path_matches_fifo() {
    let p = contested(Command::ExportPolicy);
    let transient = vec![announce(p, 0, &VIA_B, true), withdraw(p, 0)];
    Box::pin(compare(
        Scenario {
            command: Command::ExportPolicy,
            held_is_best: true,
            add_path: false,
        },
        Expected {
            ahead: transient.clone(),
            fifo: vec![withdraw(p, 0)],
            unread: transient,
        },
    ))
    .await;
}

/// A's worse held path changes nothing: B's path is re-exported tagged in
/// every order.
#[tokio::test]
async fn export_policy_ahead_of_a_held_worse_path_matches_fifo() {
    let p = contested(Command::ExportPolicy);
    let tagged = vec![announce(p, 0, &VIA_B, true)];
    Box::pin(compare(
        Scenario {
            command: Command::ExportPolicy,
            held_is_best: false,
            add_path: false,
        },
        Expected {
            ahead: tagged.clone(),
            fifo: tagged.clone(),
            unread: tagged,
        },
    ))
    .await;
}

/// Add-Path send of two paths: both are re-exported under the new policy,
/// and the session's own entering path, which does not count toward the
/// receiver's own two paths, leaves that set unchanged.
#[tokio::test]
async fn export_policy_ahead_of_a_held_add_path_entrant_matches_fifo() {
    let p = contested(Command::ExportPolicy);
    let both = vec![announce(p, 1, &VIA_B, true), announce(p, 2, &VIA_C, true)];
    Box::pin(compare(
        Scenario {
            command: Command::ExportPolicy,
            held_is_best: true,
            add_path: true,
        },
        Expected {
            ahead: both.clone(),
            fifo: both.clone(),
            unread: both,
        },
    ))
    .await;
}

/// A's better held IPv6 path: going ahead sends B's path in the unlocked
/// table, End-of-RIB, then its withdrawal, as unread input does; strict
/// order sends End-of-RIB alone.
#[tokio::test]
async fn ipv6_unlock_ahead_of_a_held_better_path_matches_fifo() {
    let p = contested(Command::Ipv6Unlock);
    let transient = vec![
        announce(p, 0, &VIA_B, false),
        "end-of-rib Ipv6".to_owned(),
        withdraw(p, 0),
    ];
    Box::pin(compare(
        Scenario {
            command: Command::Ipv6Unlock,
            held_is_best: true,
            add_path: false,
        },
        Expected {
            ahead: transient.clone(),
            fifo: vec!["end-of-rib Ipv6".to_owned()],
            unread: transient,
        },
    ))
    .await;
}

/// A's worse held IPv6 path: the unlocked table carries B's path, then
/// End-of-RIB, in every order.
#[tokio::test]
async fn ipv6_unlock_ahead_of_a_held_worse_path_matches_fifo() {
    let p = contested(Command::Ipv6Unlock);
    let table = vec![announce(p, 0, &VIA_B, false), "end-of-rib Ipv6".to_owned()];
    Box::pin(compare(
        Scenario {
            command: Command::Ipv6Unlock,
            held_is_best: false,
            add_path: false,
        },
        Expected {
            ahead: table.clone(),
            fifo: table.clone(),
            unread: table,
        },
    ))
    .await;
}

/// Real `UpdateRuntimeConfig` unlocking a session whose negotiated IPv6 unicast
/// started withheld (no `local_ipv6_nexthop`) pins the exact same observable
/// sequence (including End-of-RIB) and final Adj-RIB-Out rows as the direct
/// `PeerFamilySendable` case, across both better and worse held paths.
#[tokio::test]
async fn ipv6_unlock_via_update_runtime_config_matches_direct_sequence() {
    let p = contested(Command::Ipv6UnlockRuntimeConfig);
    let transient = vec![
        announce(p, 0, &VIA_B, false),
        "end-of-rib Ipv6".to_owned(),
        withdraw(p, 0),
    ];
    Box::pin(compare(
        Scenario {
            command: Command::Ipv6UnlockRuntimeConfig,
            held_is_best: true,
            add_path: false,
        },
        Expected {
            ahead: transient.clone(),
            fifo: vec!["end-of-rib Ipv6".to_owned()],
            unread: transient,
        },
    ))
    .await;

    let table = vec![announce(p, 0, &VIA_B, false), "end-of-rib Ipv6".to_owned()];
    Box::pin(compare(
        Scenario {
            command: Command::Ipv6UnlockRuntimeConfig,
            held_is_best: false,
            add_path: false,
        },
        Expected {
            ahead: table.clone(),
            fifo: table.clone(),
            unread: table,
        },
    ))
    .await;
}
