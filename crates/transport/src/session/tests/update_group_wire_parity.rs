//! Grouped versus per-peer RIB output, compared on the wire.
//!
//! One scenario runs a real `RibManager` twice. In the grouped run the
//! receivers share an update group; in the private run each export chain
//! carries a never-matching neighbor-set guard, a production trigger for the
//! per-peer path. Every receiver is a real `PeerSession` established through
//! its FSM, so the RIB sees the production context and `PeerUp` sequence, and
//! every outbound envelope goes through the session's own encoder onto a
//! loopback socket. The comparison is per receiver, family and key: ordered
//! NLRI bytes, attribute bytes (the `MP_REACH_NLRI` next hop included) and
//! the per-key progress each End-of-RIB covers. UPDATE packing, batch
//! boundaries and cross-key order are not compared.
use std::collections::BTreeMap;
use std::net::SocketAddr;

use rustbgpd_policy::NextHopAction;

use super::*;

const CLUSTER_ID: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const LOCAL_ASN: u32 = 65001;
const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 11);
const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 12);
const C: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 13);
const OVERRIDE_NEXT_HOP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 99);
/// Runner-up prefixes from B, exported without a next-hop override.
const PLAIN_BLOCK: std::ops::Range<u8> = 10..18;
/// Runner-up prefixes from C, each exported next-hop-self. When A withdraws
/// its better paths for both blocks in one message, one pass promotes B and
/// C routes in table order; the shared encoder sorts them by source, so an
/// override misaligned by that sort lands on the wrong route.
const SELF_BLOCK: std::ops::Range<u8> = 32..40;

fn families() -> Vec<(Afi, Safi)> {
    vec![
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv6, Safi::Unicast),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv6, Safi::MplsVpn),
        (Afi::L2Vpn, Safi::Evpn),
    ]
}

fn statement(
    action: PolicyAction,
    prefix: Option<Prefix>,
    match_neighbor_set: Option<NeighborSetMatch>,
    modifications: RouteModifications,
) -> PolicyStatement {
    PolicyStatement {
        prefix,
        ge: None,
        le: None,
        action,
        match_community: vec![],
        match_as_path: None,
        match_neighbor_set: match_neighbor_set.map(Into::into),
        match_route_type: None,
        match_evpn_route_type: None,
        match_rpki_validation: None,
        match_aspa_validation: None,
        match_as_path_length_ge: None,
        match_as_path_length_le: None,
        match_local_pref_ge: None,
        match_local_pref_le: None,
        match_med_ge: None,
        match_med_le: None,
        match_next_hop: None,
        modifications,
    }
}

/// The same export verdicts and modifications on both runs: one IPv4 prefix
/// gets a specific next hop and a MED, another next-hop-self, so a shared
/// inventory carries a mixed override vector. The RIB folds a specific next
/// hop into the route; next-hop-self is resolved only by the encoder. The private run prepends a neighbor-set deny for
/// an ASN no receiver uses; it never matches, but it makes the chain depend
/// on peer context, which keeps the receiver on the per-peer path.
fn export_chain(private: bool) -> PolicyChain {
    let mut entries = Vec::new();
    if private {
        entries.push(statement(
            PolicyAction::Deny,
            None,
            Some(NeighborSetMatch {
                addresses: vec![],
                remote_asns: vec![65099],
                peer_groups: vec![],
            }),
            RouteModifications::default(),
        ));
    }
    entries.push(statement(
        PolicyAction::Permit,
        Some(Prefix::V4(v4_prefix(1))),
        None,
        RouteModifications {
            set_next_hop: Some(NextHopAction::Specific(IpAddr::V4(OVERRIDE_NEXT_HOP))),
            set_med: Some(77),
            ..RouteModifications::default()
        },
    ));
    for n in std::iter::once(6).chain(SELF_BLOCK) {
        entries.push(statement(
            PolicyAction::Permit,
            Some(Prefix::V4(v4_prefix(n))),
            None,
            RouteModifications {
                set_next_hop: Some(NextHopAction::Self_),
                ..RouteModifications::default()
            },
        ));
    }
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Permit,
    }])
}

fn v4_prefix(n: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(10, 200, n, 0), 24)
}

fn v6_prefix(n: u8) -> Prefix {
    Prefix::V6(Ipv6Prefix::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0x200, u16::from(n), 0, 0, 0, 0),
        64,
    ))
}

fn ibgp_attrs(local_pref: u32, communities: Vec<u32>) -> Arc<AttrSet> {
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(local_pref),
    ];
    if !communities.is_empty() {
        attributes.push(PathAttribute::Communities(communities));
    }
    AttrSet::new(attributes)
}

/// An iBGP-learned unicast route from one of the receivers.
fn route(src: Ipv4Addr, prefix: Prefix, local_pref: u32, communities: Vec<u32>) -> Route {
    let next_hop = match prefix {
        Prefix::V4(_) => IpAddr::V4(src),
        Prefix::V6(_) => IpAddr::V6(Ipv6Addr::new(
            0x2001,
            0xdb8,
            0xff,
            0,
            0,
            0,
            0,
            u16::from(src.octets()[3]),
        )),
    };
    Route {
        prefix,
        next_hop,
        peer: PeerId::from_addr(IpAddr::V4(src)),
        attributes: ibgp_attrs(local_pref, communities),
        origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
        peer_router_id: src,
        ..make_route(local_pref)
    }
}

fn vpn_nlri(n: u8, label: u32) -> VpnNlri {
    VpnNlri {
        labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
        route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, n]),
        prefix: VpnPrefix::v4(Ipv4Addr::new(10, 210, n, 0), 24).unwrap(),
    }
}

fn vpn_route(src: Ipv4Addr, n: u8, label: u32, local_pref: u32) -> rustbgpd_rib::VpnRibRoute {
    rustbgpd_rib::VpnRibRoute {
        nlri: vpn_nlri(n, label),
        next_hop: IpAddr::V4(src),
        peer: PeerId::from_addr(IpAddr::V4(src)),
        attributes: ibgp_attrs(local_pref, vec![]),
        origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
        peer_router_id: src,
        ..make_vpn_rib_route(label)
    }
}

fn vpn6_route(src: Ipv4Addr, n: u8, label: u32, local_pref: u32) -> rustbgpd_rib::VpnRibRoute {
    let mut route = vpn_route(src, n, label, local_pref);
    route.nlri.prefix = VpnPrefix::v6(
        Ipv6Addr::new(0x2001, 0xdb8, 0x210, u16::from(n), 0, 0, 0, 0),
        64,
    )
    .unwrap();
    route.next_hop = IpAddr::V6(Ipv6Addr::new(
        0x2001,
        0xdb8,
        0,
        0,
        0,
        0,
        0,
        u16::from(src.octets()[3]),
    ));
    route
}

fn vpn6_key(n: u8) -> rustbgpd_rib::VpnRibRouteKey {
    vpn6_route(A, n, 0, 100).key()
}

fn vpn_key(n: u8) -> rustbgpd_rib::VpnRibRouteKey {
    rustbgpd_rib::VpnRibRouteKey {
        nlri_key: vpn_nlri(n, 0).key(),
        path_id: 0,
    }
}

/// Every variant has a stable key across source flips and mutable label data.
fn evpn_routes(from: Ipv4Addr, n: u8, label: u32, local_pref: u32) -> Vec<EvpnRibRoute> {
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnEadPerEvi, EvpnEs, EvpnImet,
        EvpnIpPrefixRoute, EvpnIpPrefixValue, EvpnMacIp, MacAddress, MplsLabel,
    };
    let rd = RouteDistinguisher([0, 0, 0xfd, 0xe9, 0, 0, 0, n]);
    let esi = EthernetSegmentIdentifier::new([0, 1, 2, 3, 4, 5, 6, 7, 8, n]);
    let ethernet_tag = EthernetTagId(u32::from(n));
    let originator_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, n));
    let label = MplsLabel::new((label << 4) | 1);
    let routes = vec![
        EvpnRoute::EadPerEvi(EvpnEadPerEvi {
            rd,
            esi,
            ethernet_tag,
            label,
        }),
        EvpnRoute::MacIp(EvpnMacIp {
            rd,
            esi,
            ethernet_tag,
            mac: MacAddress([2, 0, 0, 0, 0, n]),
            ip: Some(originator_ip),
            label1: label,
            label2: None,
        }),
        EvpnRoute::Imet(EvpnImet {
            rd,
            ethernet_tag,
            originator_ip,
        }),
        EvpnRoute::Es(EvpnEs {
            rd,
            esi,
            originator_ip,
        }),
        EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
            rd,
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag,
            prefix: EvpnIpPrefixValue::V4(v4_prefix(n)),
            gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            label,
        }),
        EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
            rd,
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag,
            prefix: EvpnIpPrefixValue::V6(Ipv6Prefix::new(
                Ipv6Addr::new(0x2001, 0xdb8, u16::from(n), 0, 0, 0, 0, 0),
                64,
            )),
            gateway: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            label,
        }),
    ];
    let attributes = route(from, Prefix::V4(v4_prefix(n)), local_pref, vec![]).attributes;
    routes
        .into_iter()
        .map(|route| EvpnRibRoute {
            route,
            next_hop: if n.is_multiple_of(2) {
                IpAddr::V6(Ipv6Addr::new(
                    0x2001,
                    0xdb8,
                    0,
                    0,
                    0,
                    0,
                    0,
                    u16::from(from.octets()[3]),
                ))
            } else {
                IpAddr::V4(from)
            },
            link_local_next_hop: None,
            peer: PeerId::from_addr(IpAddr::V4(from)),
            attributes: Arc::clone(&attributes),
            received_at: Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
            peer_router_id: from,
            is_stale: false,
            is_llgr_stale: false,
        })
        .collect()
}

fn evpn_keys(n: u8) -> Vec<rustbgpd_wire::EvpnRouteKey> {
    evpn_routes(A, n, 100, 100)
        .iter()
        .map(EvpnRibRoute::key)
        .collect()
}

fn unicast_update(from: Ipv4Addr, announced: Vec<Route>, withdrawn: Vec<Prefix>) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer: PeerId::from_addr(IpAddr::V4(from)),
        session_id: 0,
        announced,
        withdrawn: withdrawn.into_iter().map(|prefix| (prefix, 0)).collect(),
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

struct Receiver {
    addr: Ipv4Addr,
    session: PeerSession,
    wire: TcpStream,
    _commands: mpsc::Sender<PeerCommand>,
}

impl Receiver {
    async fn collect_wire(&mut self) -> Vec<Vec<u8>> {
        self.collect_frames(false).await
    }

    async fn collect_frames(&mut self, markers: bool) -> Vec<Vec<u8>> {
        let mut sentinel = empty_outbound_update();
        sentinel.exact_export_snapshot = Some(self.session.publish_export_profile());
        sentinel.announce = vec![make_sourced_route(
            A,
            Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 128), 25),
            64_999,
        )]
        .into();
        sentinel.next_hop_override = vec![None].into();
        self.session.test_drain_outbound(sentinel).await;
        let mut updates = Vec::new();
        for _ in 0..100_000 {
            let frame = tokio::time::timeout(
                Duration::from_secs(5),
                read_single_raw_bgp_message(&mut self.wire),
            )
            .await
            .expect("wire read timed out");
            if frame[18] == 2 && frame.ends_with(&[25, 192, 0, 2, 128]) {
                return updates;
            }
            if frame[18] == 2 || (markers && frame[18] == 5) {
                updates.push(frame);
            }
        }
        panic!("wire fence not reached after 100000 frames")
    }
}

/// One real RIB manager plus real receiver sessions.
struct Run {
    private: bool,
    metrics: BgpMetrics,
    rib_tx: mpsc::Sender<RibUpdate>,
    manager: Option<tokio::task::JoinHandle<()>>,
    receivers: Vec<Receiver>,
    settles: usize,
    shared_envelopes: usize,
    shared_vpn_envelopes: usize,
    shared_evpn_envelopes: usize,
    private_envelopes: usize,
}

/// Raw UPDATE frames per receiver, plus how many envelopes asked for
/// shared encoding and how many did not.
struct RunOutput {
    frames: BTreeMap<Ipv4Addr, Vec<Vec<u8>>>,
    shared_envelopes: usize,
    shared_vpn_envelopes: usize,
    shared_evpn_envelopes: usize,
    private_envelopes: usize,
}

impl Run {
    fn start(private: bool) -> Self {
        let (mut run, manager) = Self::unstarted(private);
        run.manager = Some(tokio::spawn(manager.run()));
        run
    }

    fn unstarted(private: bool) -> (Self, rustbgpd_rib::RibManager) {
        let metrics = BgpMetrics::new();
        let (rib_tx, rib_rx) = mpsc::channel(256);
        let (_query_tx, query_rx) = mpsc::channel(1);
        let manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            query_rx,
            None,
            Some(CLUSTER_ID),
            metrics.clone(),
        );
        let manager = if private {
            manager
        } else {
            manager.with_bench_evpn_group_ownership()
        };
        let run = Self {
            private,
            metrics,
            rib_tx,
            manager: None,
            receivers: Vec::new(),
            settles: 0,
            shared_envelopes: 0,
            shared_vpn_envelopes: 0,
            shared_evpn_envelopes: 0,
            private_envelopes: 0,
        };
        (run, manager)
    }

    /// Establish an iBGP route-reflector client through the session FSM.
    async fn peer_up(&mut self, addr: Ipv4Addr) {
        let mut peer_config = PeerConfig::new(LOCAL_ASN, LOCAL_ASN, Ipv4Addr::new(10, 0, 0, 1));
        peer_config.connect_retry_secs = 30;
        peer_config.families = families();
        let mut config = TransportConfig::new(peer_config, SocketAddr::new(IpAddr::V4(addr), 179));
        config.route_reflector_client = true;
        config.cluster_id = Some(CLUSTER_ID);
        self.establish(addr, config, export_chain(self.private))
            .await;
    }

    async fn establish(&mut self, addr: Ipv4Addr, config: TransportConfig, policy: PolicyChain) {
        self.establish_session(addr, config, policy, SessionIdentity::default())
            .await;
        self.settle().await;
    }

    async fn establish_session(
        &mut self,
        addr: Ipv4Addr,
        config: TransportConfig,
        policy: PolicyChain,
        identity: SessionIdentity,
    ) {
        self.open_session(addr, config, policy, identity, false, false)
            .await;
    }

    async fn open_session(
        &mut self,
        addr: Ipv4Addr,
        config: TransportConfig,
        policy: PolicyChain,
        identity: SessionIdentity,
        route_refresh: bool,
        enhanced_route_refresh: bool,
    ) {
        let remote_asn = config.peer.remote_asn;
        let mut capabilities: Vec<_> = config
            .peer
            .families
            .iter()
            .map(|&(afi, safi)| Capability::MultiProtocol { afi, safi })
            .collect();
        capabilities.push(Capability::FourOctetAs { asn: remote_asn });
        if config.peer.add_path_send {
            let family = |&(afi, safi): &(Afi, Safi)| rustbgpd_wire::AddPathFamily {
                afi,
                safi,
                send_receive: rustbgpd_wire::AddPathMode::Receive,
            };
            let families = config.peer.families.iter().map(family).collect();
            capabilities.push(Capability::AddPath(families));
        }
        if route_refresh {
            capabilities.push(Capability::RouteRefresh);
        }
        if enhanced_route_refresh {
            capabilities.push(Capability::EnhancedRouteRefresh);
        }
        let (commands, cmd_rx) = mpsc::channel(8);
        let mut session = PeerSession::new_with_identity_and_lifecycle(
            config,
            self.metrics.clone(),
            cmd_rx,
            self.rib_tx.clone(),
            None,
            Some(policy),
            None,
            None,
            None,
            None,
            None,
            false,
            identity,
        );
        let (client, wire) = connected_stream_pair().await;
        session.test_install_stream(client);
        session.drive_fsm(Event::ManualStart).await;
        session
            .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
                version: 4,
                my_as: u16::try_from(remote_asn).unwrap(),
                hold_time: 90,
                bgp_identifier: addr,
                capabilities,
            }))
            .await;
        session.drive_fsm(Event::KeepaliveReceived).await;
        assert_eq!(session.fsm.state(), SessionState::Established);
        self.receivers.push(Receiver {
            addr,
            session,
            wire,
            _commands: commands,
        });
    }

    async fn send(&mut self, update: RibUpdate) {
        self.rib_tx.send(update).await.unwrap();
    }

    /// The synthetic source negotiates the held family for ingress only.
    async fn register_waiter(&mut self, peer: PeerId, family: (Afi, Safi)) {
        self.send(RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id: 1,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: vec![rustbgpd_wire::GracefulRestartFamily {
                afi: family.0,
                safi: family.1,
                forwarding_preserved: true,
            }],
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        })
        .await;
        self.send(RibUpdate::SetPeerWithheldFamilies {
            peer,
            session_id: 1,
            families: vec![(family, rustbgpd_rib::ExactExportErrorCode::Encoding)],
        })
        .await;
        register_test_source(&self.rib_tx, peer, 1).await;
    }

    async fn routes(&mut self, from: Ipv4Addr, announced: Vec<Route>, withdrawn: Vec<Prefix>) {
        self.send(unicast_update(from, announced, withdrawn)).await;
    }

    async fn vpn_routes(
        &mut self,
        from: Ipv4Addr,
        announced: Vec<rustbgpd_rib::VpnRibRoute>,
        withdrawn: Vec<rustbgpd_rib::VpnRibRouteKey>,
    ) {
        self.send(RibUpdate::VpnRoutesReceived {
            peer: PeerId::from_addr(IpAddr::V4(from)),
            session_id: 0,
            announced,
            withdrawn,
        })
        .await;
    }

    async fn evpn_routes(
        &mut self,
        from: Ipv4Addr,
        announced: Vec<EvpnRibRoute>,
        withdrawn: Vec<rustbgpd_wire::EvpnRouteKey>,
    ) {
        self.send(RibUpdate::RoutesReceived {
            peer: PeerId::from_addr(IpAddr::V4(from)),
            session_id: 0,
            announced: vec![],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: announced,
            evpn_withdrawn: withdrawn,
            validated_with: None,
        })
        .await;
    }

    /// Wait until the RIB has processed everything queued so far, then let
    /// each session encode what it received. The drain order rotates, so the
    /// elected shared encoder is not always the same member.
    async fn settle(&mut self) {
        let (reply, done) = oneshot::channel();
        self.send(RibUpdate::QueryBestRoutes {
            deadline: tokio::time::Instant::now() + Duration::from_secs(10),
            reply,
        })
        .await;
        done.await.unwrap();
        let count = self.receivers.len();
        for offset in 0..count {
            let receiver = &mut self.receivers[(offset + self.settles) % count];
            while let Ok(update) = receiver.session.outbound_rx.try_recv() {
                if update.shared_group_encode.is_some() {
                    self.shared_envelopes += 1;
                    self.shared_vpn_envelopes += usize::from(!update.vpn_announce.is_empty());
                    self.shared_evpn_envelopes += usize::from(!update.evpn_announce.is_empty());
                } else {
                    self.private_envelopes += 1;
                }
                receiver.session.test_drain_outbound(update).await;
            }
        }
        self.settles += 1;
    }

    /// Ends each stream with a sentinel announcement on the ordinary path
    /// and collects every UPDATE before it.
    async fn finish(mut self) -> RunOutput {
        let mut frames = BTreeMap::new();
        for receiver in &mut self.receivers {
            let updates = receiver.collect_wire().await;
            frames.insert(receiver.addr, updates);
        }
        self.manager.expect("running RIB").abort();
        RunOutput {
            frames,
            shared_envelopes: self.shared_envelopes,
            shared_vpn_envelopes: self.shared_vpn_envelopes,
            shared_evpn_envelopes: self.shared_evpn_envelopes,
            private_envelopes: self.private_envelopes,
        }
    }
}

/// Establish the first source before the remaining members join.
async fn initial_table(private: bool) -> Run {
    let mut run = Run::start(private);
    run.peer_up(A).await;
    run.routes(
        A,
        vec![
            route(A, Prefix::V4(v4_prefix(1)), 100, vec![]),
            route(A, Prefix::V4(v4_prefix(2)), 100, vec![]),
            route(A, Prefix::V4(v4_prefix(3)), 100, vec![0xFDE8_0003]),
            route(A, v6_prefix(1), 100, vec![]),
        ],
        vec![],
    )
    .await;
    run.vpn_routes(
        A,
        vec![vpn_route(A, 1, 100, 100), vpn6_route(A, 1, 100, 100)],
        vec![],
    )
    .await;
    run.evpn_routes(A, evpn_routes(A, 1, 100, 100), vec![])
        .await;
    run.settle().await;
    run
}

/// Initial table, member joins, multi-source passes, a source flip and
/// back, an attribute change and withdrawals in every family.
///
/// A distribution window may coalesce messages queued between two settles,
/// and its time bound makes that run-dependent. Each such group therefore
/// touches disjoint keys, so coalescing can change packing but never a
/// key's event sequence.
/// All three clients originate and receive. Common incremental views share;
/// initial/full feeds keep each receiver's source-excluded private inventory.
async fn evpn_changes(run: &mut Run) {
    let mut from_b = evpn_routes(B, 2, 200, 100);
    from_b.extend(evpn_routes(B, 1, 150, 200));
    run.evpn_routes(B, from_b, vec![]).await;
    run.settle().await;
    run.evpn_routes(C, evpn_routes(C, 3, 300, 100), vec![])
        .await;
    run.settle().await;
    run.evpn_routes(B, evpn_routes(B, 2, 222, 100), vec![])
        .await;
    run.settle().await;
    // B's withdrawal promotes A's original routes, including toward B itself.
    run.evpn_routes(B, vec![], evpn_keys(1)).await;
    run.settle().await;
    run.evpn_routes(C, vec![], evpn_keys(3)).await;
    run.evpn_routes(B, vec![], evpn_keys(2)).await;
    run.evpn_routes(A, vec![], evpn_keys(1)).await;
    run.settle().await;
}

async fn scenario(private: bool) -> RunOutput {
    let mut run = initial_table(private).await;
    run.peer_up(B).await;
    run.peer_up(C).await;

    // Two sources in quick succession, which one distribution window may
    // coalesce; B takes over prefix 1 with a higher LOCAL_PREF.
    run.routes(
        B,
        vec![
            route(B, Prefix::V4(v4_prefix(4)), 100, vec![]),
            route(B, Prefix::V4(v4_prefix(1)), 200, vec![]),
            route(B, v6_prefix(2), 100, vec![]),
        ],
        vec![],
    )
    .await;
    run.routes(
        C,
        vec![
            route(C, Prefix::V4(v4_prefix(5)), 100, vec![]),
            route(C, Prefix::V4(v4_prefix(6)), 100, vec![0xFDE8_0006]),
            route(C, v6_prefix(3), 100, vec![]),
        ],
        vec![],
    )
    .await;
    run.vpn_routes(
        B,
        vec![
            vpn_route(B, 2, 200, 100),
            vpn6_route(B, 2, 200, 100),
            vpn_route(B, 1, 150, 200),
        ],
        vec![],
    )
    .await;
    run.settle().await;

    // Attribute change, withdrawals in every family and a VPN relabel.
    run.routes(
        A,
        vec![route(A, Prefix::V4(v4_prefix(2)), 150, vec![0xFDE8_0002])],
        vec![Prefix::V4(v4_prefix(3))],
    )
    .await;
    run.routes(B, vec![], vec![v6_prefix(2)]).await;
    run.vpn_routes(A, vec![], vec![vpn_key(1), vpn6_key(1)])
        .await;
    run.vpn_routes(
        B,
        vec![vpn_route(B, 2, 222, 100), vpn6_route(B, 2, 222, 100)],
        vec![],
    )
    .await;
    run.settle().await;

    // A's better paths hide B's and C's runner-ups, then one withdrawal
    // promotes both sources in a single pass. The runner-ups settle before
    // A's paths are queued: in one window A's paths would replace them
    // before distribution, so the per-key history would depend on timing.
    let blocks = || PLAIN_BLOCK.chain(SELF_BLOCK).map(v4_prefix);
    run.routes(
        B,
        PLAIN_BLOCK
            .map(|n| route(B, Prefix::V4(v4_prefix(n)), 100, vec![]))
            .collect(),
        vec![],
    )
    .await;
    run.routes(
        C,
        SELF_BLOCK
            .map(|n| route(C, Prefix::V4(v4_prefix(n)), 100, vec![]))
            .collect(),
        vec![],
    )
    .await;
    run.settle().await;
    run.routes(
        A,
        blocks()
            .map(|prefix| route(A, Prefix::V4(prefix), 300, vec![]))
            .collect(),
        vec![],
    )
    .await;
    run.settle().await;
    run.routes(A, vec![], blocks().map(Prefix::V4).collect())
        .await;
    run.settle().await;

    // Flip prefix 1 back to A and withdraw routes from C and B.
    run.routes(B, vec![], vec![Prefix::V4(v4_prefix(1))]).await;
    run.routes(C, vec![], vec![Prefix::V4(v4_prefix(5)), v6_prefix(3)])
        .await;
    run.vpn_routes(B, vec![], vec![vpn_key(1), vpn_key(2), vpn6_key(2)])
        .await;
    run.settle().await;
    evpn_changes(&mut run).await;
    run.finish().await
}

type Family = (u16, u8);
type Key = (Family, Vec<u8>);
/// Path attributes other than `MP_REACH`/`MP_UNREACH`, in wire order, plus
/// the `MP_REACH_NLRI` next-hop field (empty for the IPv4 body).
type Attrs = (Vec<u8>, Vec<u8>);
/// NLRI bytes as sent, with attributes for an announce or `None` for a
/// withdrawal.
type WireEvent = (Vec<u8>, Option<Attrs>);

#[derive(Debug, Default, PartialEq)]
struct WireTrace {
    events: BTreeMap<Key, Vec<WireEvent>>,
    state: BTreeMap<Key, Attrs>,
    /// Per family, each `EoR` with the per-key event count it follows.
    eors: BTreeMap<Family, Vec<BTreeMap<Key, usize>>>,
}

fn be16(bytes: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn family_nlri(family: Family, mut bytes: &[u8]) -> Vec<&[u8]> {
    let mut routes = Vec::new();
    while !bytes.is_empty() {
        let len = match family {
            (25, 70) => 2 + usize::from(bytes[1]),
            (16388, 72) => 4 + be16(&bytes[2..]),
            (_, 133 | 134) if bytes[0] < 240 => 1 + usize::from(bytes[0]),
            (_, 133 | 134) => 2 + (be16(bytes) & 0x0fff),
            _ => 1 + usize::from(bytes[0]).div_ceil(8),
        };
        let (route, rest) = bytes.split_at(len);
        routes.push(route);
        bytes = rest;
    }
    routes
}

/// Route identity: the NLRI without its VPN label, which is route data.
fn nlri_key(family: Family, nlri: &[u8]) -> Key {
    let identity = if family == (25, 70) {
        let routes = rustbgpd_wire::decode_evpn_nlri(nlri).unwrap();
        assert_eq!(routes.len(), 1, "one supported EVPN route per row");
        format!("{:?}", routes[0].key()).into_bytes()
    } else if family.1 == 128 {
        let mut key = vec![nlri[0] - 24];
        key.extend_from_slice(&nlri[4..]);
        key
    } else {
        nlri.to_vec()
    };
    (family, identity)
}

impl WireTrace {
    fn withdraw(&mut self, family: Family, nlri: &[u8]) {
        let key = nlri_key(family, nlri);
        assert!(
            self.state.remove(&key).is_some(),
            "unknown or duplicate withdrawal of {key:?}"
        );
        self.events
            .entry(key)
            .or_default()
            .push((nlri.to_vec(), None));
    }

    fn announce(&mut self, family: Family, nlri: &[u8], attrs: &Attrs) {
        let key = nlri_key(family, nlri);
        self.state.insert(key.clone(), attrs.clone());
        self.events
            .entry(key)
            .or_default()
            .push((nlri.to_vec(), Some(attrs.clone())));
    }

    fn end_of_rib(&mut self, family: Family) {
        let progress = self
            .events
            .iter()
            .filter(|((key_family, _), _)| *key_family == family)
            .map(|(key, events)| (key.clone(), events.len()))
            .collect();
        self.eors.entry(family).or_default().push(progress);
    }
}

fn trace(frames: &[Vec<u8>]) -> WireTrace {
    let mut trace = WireTrace::default();
    decode_updates(&mut trace, frames, |_, _, _| {});
    trace
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WireStep {
    Announce,
    Withdraw,
    Eor,
    Begin,
    End,
}

fn decode_updates(
    trace: &mut WireTrace,
    frames: &[Vec<u8>],
    mut record: impl FnMut(Family, WireStep, &[u8]),
) {
    for frame in frames {
        let withdrawn_len = be16(&frame[19..]);
        let withdrawn = &frame[21..21 + withdrawn_len];
        let attrs_at = 21 + withdrawn_len;
        let attrs_len = be16(&frame[attrs_at..]);
        let mut attrs = &frame[attrs_at + 2..attrs_at + 2 + attrs_len];
        let body_nlri = &frame[attrs_at + 2 + attrs_len..];
        if withdrawn.is_empty() && attrs.is_empty() && body_nlri.is_empty() {
            trace.end_of_rib((1, 1));
            record((1, 1), WireStep::Eor, &[]);
            continue;
        }
        let mut plain = Vec::new();
        let mut reach = None;
        let mut unreach = None;
        while !attrs.is_empty() {
            let (header, len) = if attrs[0] & 0x10 == 0 {
                (3, usize::from(attrs[2]))
            } else {
                (4, be16(&attrs[2..]))
            };
            let (attr, rest) = attrs.split_at(header + len);
            match attr[1] {
                14 => reach = Some(&attr[header..]),
                15 => unreach = Some(&attr[header..]),
                _ => plain.extend_from_slice(attr),
            }
            attrs = rest;
        }
        for nlri in family_nlri((1, 1), withdrawn) {
            trace.withdraw((1, 1), nlri);
            record((1, 1), WireStep::Withdraw, nlri);
        }
        if let Some(value) = unreach {
            let family = (u16::from_be_bytes([value[0], value[1]]), value[2]);
            if value.len() == 3 && reach.is_none() && plain.is_empty() && withdrawn.is_empty() {
                trace.end_of_rib(family);
                record(family, WireStep::Eor, &[]);
                continue;
            }
            for nlri in family_nlri(family, &value[3..]) {
                trace.withdraw(family, nlri);
                record(family, WireStep::Withdraw, nlri);
            }
        }
        if let Some(value) = reach {
            let family = (u16::from_be_bytes([value[0], value[1]]), value[2]);
            let next_hop_len = usize::from(value[3]);
            let attrs = (plain.clone(), value[4..4 + next_hop_len].to_vec());
            for nlri in family_nlri(family, &value[5 + next_hop_len..]) {
                trace.announce(family, nlri, &attrs);
                record(family, WireStep::Announce, nlri);
            }
        }
        let attrs = (plain, Vec::new());
        for nlri in family_nlri((1, 1), body_nlri) {
            trace.announce((1, 1), nlri, &attrs);
            record((1, 1), WireStep::Announce, nlri);
        }
    }
}

/// The scenario must exercise every compared dimension, or a green
/// comparison proves nothing.
fn assert_coverage(receiver: Ipv4Addr, trace: &WireTrace) {
    for family in [(1, 1), (2, 1), (1, 128), (2, 128), (25, 70)] {
        let keys: Vec<_> = trace
            .events
            .iter()
            .filter(|((key_family, _), _)| *key_family == family)
            .collect();
        assert!(
            keys.iter()
                .any(|(_, events)| events.iter().any(|(_, a)| a.is_some())),
            "{receiver}: no announce in {family:?}"
        );
        assert!(
            keys.iter()
                .any(|(_, events)| events.iter().any(|(_, a)| a.is_none())),
            "{receiver}: no withdrawal in {family:?}"
        );
        assert!(
            trace.eors.contains_key(&family),
            "{receiver}: no EoR in {family:?}"
        );
    }
    for route_type in 1..=5 {
        assert!(
            trace
                .events
                .iter()
                .filter(|((family, _), _)| *family == (25, 70))
                .any(|(_, events)| {
                    events
                        .iter()
                        .any(|(nlri, attrs)| nlri[0] == route_type && attrs.is_some())
                        && events
                            .iter()
                            .any(|(nlri, attrs)| nlri[0] == route_type && attrs.is_none())
                }),
            "{receiver}: EVPN type {route_type} must announce and withdraw"
        );
    }
    assert!(
        trace.events.values().any(|events| events.len() >= 2),
        "{receiver}: no key with a second event"
    );
}

/// The grouped and per-peer RIB paths must put the same per-key NLRI and
/// attribute bytes and `EoR` coverage on every receiver's wire.
#[tokio::test]
async fn grouped_and_private_rib_output_match_on_the_wire() {
    let grouped = scenario(false).await;
    let private = scenario(true).await;
    assert!(
        grouped.shared_envelopes > 0,
        "the grouped run must reach the shared encoder"
    );
    assert_eq!(
        private.shared_envelopes, 0,
        "the private run must stay on the per-peer path"
    );
    assert!(
        grouped.shared_vpn_envelopes > 0,
        "VPN must reach shared encoding"
    );
    assert_eq!(private.shared_vpn_envelopes, 0);
    assert!(
        grouped.shared_evpn_envelopes > 0,
        "dormant EVPN ownership must reach shared encoding through the real RIB"
    );
    assert_eq!(private.shared_evpn_envelopes, 0);
    assert!(private.private_envelopes > 0);
    assert_eq!(
        grouped.frames.keys().collect::<Vec<_>>(),
        private.frames.keys().collect::<Vec<_>>()
    );
    for (receiver, frames) in &private.frames {
        let expected = trace(frames);
        assert_coverage(*receiver, &expected);
        assert_eq!(
            trace(&grouped.frames[receiver]),
            expected,
            "receiver {receiver}: grouped wire output differs from per-peer output"
        );
    }
}

/// The EVPN dataplane does not install a Type 5 route with an ESI overlay
/// index. Reflection must not depend on that: the NLRI, next hop and extended
/// communities leave as they came.
#[tokio::test]
async fn esi_overlay_index_type5_is_reflected_byte_for_byte() {
    const RD: [u8; 8] = [0, 0, 0xfd, 0xe9, 0, 0, 0, 1];
    const ESI: [u8; 10] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    const NEXT_HOP: [u8; 4] = [10, 0, 0, 11];
    // Route Target 65001:5000, encapsulation VXLAN, Router's MAC.
    const COMMUNITIES: [u8; 27] = [
        0xc0, 16, 24, 0, 2, 0xfd, 0xe9, 0, 0, 0x13, 0x88, 3, 0x0c, 0, 0, 0, 0, 0, 8, 6, 3, 2, 0x50,
        0, 0, 0, 1,
    ];
    let nlri = |v6: bool, label: [u8; 3]| {
        let mut bytes = vec![5, if v6 { 58 } else { 34 }];
        bytes.extend(RD);
        bytes.extend(ESI);
        bytes.extend([0; 4]);
        if v6 {
            bytes.push(64);
            bytes.extend(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0).octets());
            bytes.extend([0; 16]);
        } else {
            bytes.extend([24, 10, 58, u8::from(label != [0; 3]), 0, 0, 0, 0, 0]);
        }
        bytes.extend(label);
        bytes
    };
    let mut sent = vec![
        nlri(false, [0, 0x13, 0x88]),
        nlri(false, [0; 3]),
        nlri(true, [0, 0x13, 0x88]),
    ];
    // ORIGIN, empty AS_PATH, LOCAL_PREF 100.
    let mut attrs = vec![0x40, 1, 1, 0, 0x40, 2, 0, 0x40, 5, 4, 0, 0, 0, 100];
    attrs.extend(COMMUNITIES);
    let mut reach = vec![0, 25, 70, 4];
    reach.extend(NEXT_HOP);
    reach.push(0);
    reach.extend(sent.concat());
    attrs.extend([0x80, 14, u8::try_from(reach.len()).unwrap()]);
    attrs.extend(reach);

    let mut run = Run::start(false);
    run.peer_up(A).await;
    run.peer_up(B).await;
    run.receivers[0]
        .session
        .process_update(rfc7606_update(attrs, &[]))
        .await;
    run.settle().await;
    let output = run.finish().await;

    let mut reflected = Vec::new();
    for ((family, _), events) in trace(&output.frames[&B]).events {
        assert_eq!(family, (25, 70));
        let [(nlri, Some((attrs, next_hop)))] = events.as_slice() else {
            panic!("one announcement per route: {events:?}");
        };
        assert_eq!(next_hop, &NEXT_HOP);
        assert!(
            attrs
                .windows(COMMUNITIES.len())
                .any(|attr| attr == COMMUNITIES)
        );
        reflected.push(nlri.clone());
    }
    sent.sort();
    reflected.sort();
    assert_eq!(reflected, sent);
}

/// Negative control: the comparison above must notice a changed attribute
/// byte that leaves the NLRI alone, and an `EoR` sent before routes it covers.
#[tokio::test]
async fn wire_parity_trace_detects_attribute_and_eor_perturbations() {
    let output = scenario(true).await;
    let frames = &output.frames[&B];
    let baseline = trace(frames);

    // Change the last octet of the NEXT_HOP attribute in the first IPv4-body
    // announcement, the byte an override-alignment defect would change.
    let mut changed = frames.clone();
    let frame = changed
        .iter_mut()
        .find(|frame| {
            let withdrawn_len = be16(&frame[19..]);
            let attrs_len = be16(&frame[21 + withdrawn_len..]);
            frame.len() > 23 + withdrawn_len + attrs_len
        })
        .expect("an IPv4-body announcement");
    let withdrawn_len = be16(&frame[19..]);
    let mut at = 23 + withdrawn_len;
    while frame[at + 1] != 3 {
        at += if frame[at] & 0x10 == 0 {
            3 + usize::from(frame[at + 2])
        } else {
            4 + be16(&frame[at + 2..])
        };
    }
    frame[at + 6] ^= 1;
    assert_ne!(
        trace(&changed),
        baseline,
        "attribute byte change undetected"
    );

    // Move the last EoR to the front of the stream.
    let mut early = frames.clone();
    let eor = early
        .iter()
        .rposition(|frame| frame[19..] == [0, 0, 0, 0])
        .expect("an IPv4 EoR");
    let moved = early.remove(eor);
    early.insert(0, moved);
    assert_ne!(trace(&early), baseline, "premature EoR undetected");
}

/// Stripping a source's `NO_ADVERTISE` cannot make it eligible. An ordinary
/// marker on both candidates proves the stripping policy actually ran.
#[tokio::test]
async fn no_advertise_runner_up_on_the_wire() {
    const MARKER: u32 = 0xfde8_0099;
    const STOP: u32 = rustbgpd_wire::COMMUNITY_NO_ADVERTISE;
    const TRANSPARENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 14);

    let mut run = Run::start(false);
    for (addr, asn) in [(A, 64496), (B, 64497), (C, 64498), (TRANSPARENT, 64499)] {
        let mut peer = PeerConfig::new(LOCAL_ASN, asn, CLUSTER_ID);
        peer.families = vec![(Afi::Ipv4, Safi::Unicast)];
        let mut config = TransportConfig::new(peer, SocketAddr::new(addr.into(), 179));
        config.route_server_client = true;
        config.per_client_best = true;
        config.interpret_rfc1997 = addr == C;
        let mut permit = retention_statement(None, PolicyAction::Permit);
        if addr == C {
            permit.modifications.communities_remove = vec![STOP, MARKER];
        }
        let policy = PolicyChain::new(vec![Policy {
            entries: vec![permit],
            default_action: PolicyAction::Deny,
        }]);
        run.establish(addr, config, policy).await;
    }

    // A wins on path length. Its replacement changes only the communities.
    let announce = |hop, path, communities| {
        UpdateMessage::build(
            &[Ipv4NlriEntry {
                prefix: v4_prefix(99),
                path_id: 0,
            }],
            &[],
            &[
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(path)],
                }),
                PathAttribute::NextHop(hop),
                PathAttribute::Communities(communities),
            ],
            true,
            false,
            Ipv4UnicastMode::Body,
        )
    };
    for (index, update) in [
        (0, announce(A, vec![64496], vec![MARKER])),
        (1, announce(B, vec![64497, 64497], vec![MARKER])),
        (0, announce(A, vec![64496], vec![MARKER, STOP])),
    ] {
        run.receivers[index].session.process_update(update).await;
        run.settle().await;
    }

    let output = run.finish().await;
    for (peer, next, transparent) in [(C, B, false), (TRANSPARENT, A, true)] {
        let client = trace(&output.frames[&peer]);
        let events = &client.events[&nlri_key((1, 1), &[24, 10, 200, 99])];
        let [(_, Some(initial)), (_, Some(replacement))] = events.as_slice() else {
            panic!("{peer}: expected an implicit replacement without withdrawal: {events:?}");
        };
        for (attrs, hop, tagged) in [(initial, A, false), (replacement, next, transparent)] {
            let attrs =
                rustbgpd_wire::attribute::decode_path_attributes(&attrs.0, true, &[]).unwrap();
            assert!(
                attrs.contains(&PathAttribute::NextHop(hop)),
                "{peer}: {attrs:?}"
            );
            let has = |tag| {
                attrs
                    .iter()
                    .any(|attr| attr.communities().is_some_and(|v| v.contains(&tag)))
            };
            assert_eq!(has(MARKER), transparent, "{peer}: {attrs:?}");
            assert_eq!(has(STOP), tagged, "{peer}: {attrs:?}");
        }
    }
}

mod forced_hold;
mod initial_replay;
mod joined_pages;
mod private_departure;
mod refresh_jobs;
mod release_window;
mod retirement_intake;
mod rfc_evpn;
mod session_change;
mod sparse_warm_join;
