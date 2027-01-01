//! Random export histories compared with the bytes a neighbor receives.
//!
//! Each seed picks a session (neighbor kind, AS number form, local AS mode,
//! Add-Path, next-hop capabilities, message size) and a run of envelopes as
//! the RIB would send them. The real export code writes them. A decoder
//! written here from the RFCs, which shares nothing with the wire crate, reads
//! the bytes into a table. That table must equal one computed by the plain
//! rules in [`Shape::expect`], after every envelope.
use super::*;
use rustbgpd_policy::NextHopAction;
use rustbgpd_rib::{ExactExportCandidate, ExactExportSnapshot, NextHopScope, RouteOrigin};
use std::collections::BTreeMap;

const V4U: (u16, u8) = (1, 1);
const V6U: (u16, u8) = (2, 1);
const VPN4: (u16, u8) = (1, 128);
const LAB4: (u16, u8) = (1, 4);
const EVPN: (u16, u8) = (25, 70);
const FLOW4: (u16, u8) = (1, 133);
const FAMILIES: [(u16, u8); 6] = [V4U, V6U, VPN4, LAB4, EVPN, FLOW4];

fn wire_family(family: (u16, u8)) -> (Afi, Safi) {
    match family {
        V4U => (Afi::Ipv4, Safi::Unicast),
        V6U => (Afi::Ipv6, Safi::Unicast),
        VPN4 => (Afi::Ipv4, Safi::MplsVpn),
        LAB4 => (Afi::Ipv4, Safi::LabeledUnicast),
        EVPN => (Afi::L2Vpn, Safi::Evpn),
        _ => (Afi::Ipv4, Safi::FlowSpec),
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % bound as u64).unwrap()
    }
    fn one_in(&mut self, bound: usize) -> bool {
        self.below(bound) == 0
    }
    fn pick<T: Clone>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())].clone()
    }
}

/// Family, path ID (0 without Add-Path) and the NLRI without its labels.
type Key = ((u16, u8), u32, Vec<u8>);

/// What one announced route means to the neighbor.
#[derive(Debug, PartialEq, Eq)]
struct Row {
    /// In `MP_REACH_NLRI`, or the classic IPv4 fields.
    mp: bool,
    next_hop: Vec<u8>,
    labels: Vec<u8>,
    /// Flags without Extended Length, and the value. `AS_PATH` and `AS4_PATH`
    /// hold plain 4-octet AS numbers, communities are sorted.
    attrs: BTreeMap<u8, (u8, Vec<u8>)>,
}

/// Rows are immutable, so checkpoints share them.
type Table = BTreeMap<Key, Arc<Row>>;

// The second decoder: RFC 4271, 4760, 6793, 7911, 8277, 4364, 7432 and 8955.

fn take<'a>(buf: &mut &'a [u8], len: usize) -> &'a [u8] {
    assert!(buf.len() >= len, "{len} octets wanted, {} left", buf.len());
    let (head, tail) = buf.split_at(len);
    *buf = tail;
    head
}

fn be(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0, |sum, b| (sum << 8) | u32::from(*b))
}

fn read_nlri(
    family: (u16, u8),
    add_path: bool,
    withdrawn: bool,
    mut buf: &[u8],
) -> Vec<(Key, Vec<u8>)> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let path_id = if add_path { be(take(&mut buf, 4)) } else { 0 };
        let mut labels = Vec::new();
        let nlri = match family {
            EVPN => {
                let head = take(&mut buf, 2);
                [head, take(&mut buf, usize::from(head[1]))].concat()
            }
            FLOW4 => {
                let len = usize::from(take(&mut buf, 1)[0]);
                assert!(len < 0xf0, "these rules are short");
                take(&mut buf, len).to_vec()
            }
            _ => {
                let mut bits = usize::from(take(&mut buf, 1)[0]);
                if matches!(family, VPN4 | LAB4) {
                    loop {
                        let label = take(&mut buf, 3);
                        bits -= 24;
                        labels.extend(label);
                        if withdrawn || label[2] & 1 == 1 {
                            break;
                        }
                    }
                }
                let most = match family {
                    V4U | LAB4 => 32,
                    VPN4 => 64 + 32,
                    _ => 128,
                };
                assert!(bits <= most, "{bits} prefix bits in {family:?}");
                let body = take(&mut buf, bits.div_ceil(8));
                if !bits.is_multiple_of(8) {
                    assert_eq!(body[bits / 8] << (bits % 8), 0, "host bits");
                }
                [&[u8::try_from(bits).unwrap()], body].concat()
            }
        };
        out.push(((family, path_id, nlri), labels));
    }
    out
}

fn read_as_path(mut buf: &[u8], width: usize) -> Vec<u8> {
    let mut asns = Vec::new();
    while !buf.is_empty() {
        let head = take(&mut buf, 2);
        assert_eq!(head[0], 2, "only AS_SEQUENCE is sent");
        assert_ne!(head[1], 0, "empty segment");
        for _ in 0..head[1] {
            asns.extend(be(take(&mut buf, width)).to_be_bytes());
        }
    }
    asns
}

fn sorted_chunks(value: &[u8], width: usize) -> Vec<u8> {
    let mut items: Vec<_> = value.chunks(width).collect();
    items.sort_unstable();
    items.concat()
}

struct Receiver {
    four_octet: bool,
    add_path: Vec<(u16, u8)>,
    limit: usize,
    table: Table,
    /// End-of-RIB families since the last checkpoint, in order.
    markers: Vec<(u16, u8)>,
    bytes: u64,
    largest: usize,
}

impl Receiver {
    fn apply(&mut self, frame: &[u8]) {
        self.bytes += frame.len() as u64;
        self.largest = self.largest.max(frame.len());
        assert!(frame.len() <= self.limit, "{} octets sent", frame.len());
        let mut buf = frame;
        assert_eq!(take(&mut buf, 16), [0xff; 16]);
        assert_eq!(be(take(&mut buf, 2)) as usize, frame.len());
        assert_eq!(take(&mut buf, 1), [2], "only UPDATE is expected");
        let len = be(take(&mut buf, 2)) as usize;
        let withdrawn = take(&mut buf, len);
        let len = be(take(&mut buf, 2)) as usize;
        let mut attrs_buf = take(&mut buf, len);
        let nlri = buf;

        let (mut attrs, mut reach, mut unreach) = (BTreeMap::new(), None, None);
        let mut classic_hop = Vec::new();
        while !attrs_buf.is_empty() {
            let head = take(&mut attrs_buf, 2);
            assert_eq!(head[0] & 0x0f, 0, "unused flag bits");
            let len = if head[0] & 0x10 != 0 { 2 } else { 1 };
            let len = be(take(&mut attrs_buf, len)) as usize;
            let value = take(&mut attrs_buf, len);
            let value = match head[1] {
                2 => read_as_path(value, if self.four_octet { 4 } else { 2 }),
                17 => read_as_path(value, 4),
                8 => sorted_chunks(value, 4),
                3 => {
                    classic_hop = value.to_vec();
                    continue;
                }
                14 => {
                    assert!(reach.replace(value).is_none());
                    continue;
                }
                15 => {
                    assert!(unreach.replace(value).is_none());
                    continue;
                }
                _ => value.to_vec(),
            };
            assert!(
                attrs.insert(head[1], (head[0] & 0xe0, value)).is_none(),
                "attribute {} twice",
                head[1]
            );
        }

        let quiet = withdrawn.is_empty() && nlri.is_empty() && reach.is_none();
        if quiet && unreach.is_none() {
            assert!(attrs.is_empty());
            self.markers.push(V4U);
            return;
        }
        for (key, _) in read_nlri(V4U, self.add_path.contains(&V4U), true, withdrawn) {
            self.withdraw(&key);
        }
        if let Some(mut value) = unreach {
            let head = take(&mut value, 3);
            let family = (u16::try_from(be(&head[..2])).unwrap(), head[2]);
            if quiet && value.is_empty() {
                self.markers.push(family);
            }
            for (key, _) in read_nlri(family, self.add_path.contains(&family), true, value) {
                self.withdraw(&key);
            }
        }
        for (key, labels) in read_nlri(V4U, self.add_path.contains(&V4U), false, nlri) {
            assert_eq!(classic_hop.len(), 4, "NEXT_HOP beside classic routes");
            let row = Row {
                mp: false,
                next_hop: classic_hop.clone(),
                labels,
                attrs: attrs.clone(),
            };
            self.announce(key, row);
        }
        if let Some(mut value) = reach {
            assert!(nlri.is_empty() && classic_hop.is_empty());
            let head = take(&mut value, 4);
            let family = (u16::try_from(be(&head[..2])).unwrap(), head[2]);
            let next_hop = take(&mut value, usize::from(head[3])).to_vec();
            assert_eq!(take(&mut value, 1), [0], "reserved octet");
            let rows = read_nlri(family, self.add_path.contains(&family), false, value);
            assert_ne!(rows.len(), 0);
            for (key, labels) in rows {
                let row = Row {
                    mp: true,
                    next_hop: next_hop.clone(),
                    labels,
                    attrs: attrs.clone(),
                };
                self.announce(key, row);
            }
        }
    }

    fn changed(&self, key: &Key) {
        assert!(
            !self.markers.contains(&key.0),
            "a route of {:?} after its End-of-RIB",
            key.0
        );
    }
    fn withdraw(&mut self, key: &Key) {
        self.changed(key);
        self.table.remove(key);
    }
    fn announce(&mut self, key: Key, row: Row) {
        self.changed(&key);
        self.table.insert(key, Arc::new(row));
    }
}

// The session and the plain rules.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Ebgp,
    RouteServerClient,
    Ibgp,
    ReflectorClient,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    V4,
    V6,
    /// IPv6 link-local addresses on one interface.
    Scoped,
}

const SOCKET_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const SOCKET_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xff, 0, 0, 0, 0, 1);
const SOCKET_LL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
const CONFIGURED_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xee, 0, 0, 0, 0, 1);
const CLUSTER: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);
const ROUTER_ID: Ipv4Addr = Ipv4Addr::new(10, 7, 7, 7);

#[derive(Clone, Debug)]
#[expect(clippy::struct_excessive_bools, reason = "one flag per session option")]
struct Shape {
    kind: Kind,
    remote_asn: u32,
    as_override: bool,
    link: Link,
    local_asn: u32,
    global_asn: u32,
    mode: rustbgpd_fsm::LocalAsnMode,
    private_as: crate::config::RemovePrivateAs,
    role: Option<BgpRole>,
    four_octet: bool,
    extended: bool,
    v6_hop_for_v4: bool,
    v6_hop_for_labeled: bool,
    v6_hop_for_vpn: bool,
    link_local_cap: bool,
    configured_v6: bool,
    add_path: Vec<(u16, u8)>,
    shutdown: bool,
    keep_non_transitive: bool,
    helper: bool,
}

fn scope(ifindex: u32) -> NextHopScope {
    NextHopScope {
        interface: format!("eth{ifindex}").into(),
        ifindex,
    }
}

fn private(asn: u32) -> bool {
    (64_512..=65_534).contains(&asn) || (4_200_000_000..=4_294_967_294).contains(&asn)
}

fn octets(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_be_bytes()).collect()
}

fn opaque(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

impl Shape {
    fn random(rng: &mut Rng) -> Self {
        use crate::config::RemovePrivateAs as Private;
        use rustbgpd_fsm::LocalAsnMode as Mode;
        let kind = rng.pick(&[
            Kind::Ebgp,
            Kind::Ebgp,
            Kind::Ebgp,
            Kind::RouteServerClient,
            Kind::Ibgp,
            Kind::ReflectorClient,
        ]);
        let global_asn = rng.pick(&[3333, 64_600, 200_000, 4_200_000_009]);
        let local_asn = if kind == Kind::Ebgp && rng.one_in(2) {
            rng.pick(&[2222, 64_700, 300_000])
        } else {
            global_asn
        };
        let external = matches!(kind, Kind::Ebgp | Kind::RouteServerClient);
        let removals = [
            Private::Disabled,
            Private::Remove,
            Private::All,
            Private::Replace,
        ];
        let roles = [
            None,
            Some(BgpRole::Provider),
            Some(BgpRole::Peer),
            Some(BgpRole::RouteServer),
            Some(BgpRole::Customer),
        ];
        let (remote_asn, as_override) = Self::random_override(rng);
        Self {
            kind,
            remote_asn: if external { remote_asn } else { local_asn },
            as_override: external && as_override,
            link: rng.pick(&[Link::V4, Link::V4, Link::V6, Link::Scoped]),
            local_asn,
            global_asn,
            mode: rng.pick(&[Mode::Replace, Mode::KeepGlobal, Mode::PrependBoth]),
            private_as: rng.pick(&removals[..if external { 4 } else { 1 }]),
            role: rng.pick(&roles[..if external { 5 } else { 1 }]),
            four_octet: !rng.one_in(3),
            extended: rng.one_in(3),
            v6_hop_for_v4: rng.one_in(2),
            v6_hop_for_labeled: rng.one_in(2),
            v6_hop_for_vpn: rng.one_in(2),
            link_local_cap: rng.one_in(2),
            configured_v6: rng.one_in(2),
            add_path: FAMILIES[..4]
                .iter()
                .copied()
                .filter(|_| rng.one_in(2))
                .collect(),
            shutdown: rng.one_in(5),
            keep_non_transitive: external && rng.one_in(4),
            helper: rng.one_in(2),
        }
    }

    /// The neighbor's AS, often one that stored paths hold, and whether ours
    /// takes its place there.
    fn random_override(rng: &mut Rng) -> (u32, bool) {
        (rng.pick(&[65_010, 64_999, 3, 70_000]), rng.one_in(2))
    }

    fn external(&self) -> bool {
        matches!(self.kind, Kind::Ebgp | Kind::RouteServerClient)
    }

    fn limit(&self) -> usize {
        if self.extended { 65_535 } else { 4096 }
    }

    fn receiver(&self) -> Receiver {
        Receiver {
            four_octet: self.four_octet,
            add_path: self.add_path.clone(),
            limit: self.limit(),
            table: Table::new(),
            markers: Vec::new(),
            bytes: 0,
            largest: 0,
        }
    }

    async fn session(&self) -> (PeerSession, TcpStream) {
        let remote = self.remote_asn;
        let mut peer = PeerConfig::new(self.local_asn, remote, Ipv4Addr::new(10, 0, 0, 1));
        peer.global_asn = self.global_asn;
        peer.local_asn_mode = self.mode;
        peer.local_role = self.role;
        let remote_addr = match self.link {
            Link::V4 => "192.0.2.2:179".parse().unwrap(),
            Link::V6 => "[2001:db8:ff::2]:179".parse().unwrap(),
            Link::Scoped => "[fe80::2%7]:179".parse().unwrap(),
        };
        let mut config = TransportConfig::new(peer, remote_addr);
        config.remove_private_as = self.private_as;
        config.session_options.as_override = self.as_override.then_some(true);
        config.route_server_client = self.kind == Kind::RouteServerClient;
        config.route_reflector_client = self.kind == Kind::ReflectorClient;
        config.cluster_id = (self.kind == Kind::ReflectorClient).then_some(CLUSTER);
        config.local_ipv6_nexthop = self.configured_v6.then_some(CONFIGURED_V6);
        config.send_non_transitive_extended_communities = self.keep_non_transitive;
        if self.link == Link::Scoped {
            config.peer_interface = Some("eth7".into());
            config.peer_scope_id = Some(7);
        }
        let (_, commands) = mpsc::channel(8);
        let (rib, _) = mpsc::channel(64);
        let metrics = BgpMetrics::new();
        let mut session = PeerSession::new(
            config, metrics, commands, rib, None, None, None, None, None, false,
        );
        let (client, server) = connected_stream_pair().await;
        session.test_install_stream(client);
        session.export_local_addr_override = Some(match self.link {
            Link::V4 => SOCKET_V4.into(),
            Link::V6 => SOCKET_V6.into(),
            Link::Scoped => SOCKET_LL.into(),
        });
        session.advertise_graceful_shutdown = self.shutdown;
        let mut negotiated = negotiated_session(remote, self.v6_hop_for_v4);
        negotiated.four_octet_as = self.four_octet;
        negotiated.peer_extended_message = self.extended;
        negotiated.link_local_next_hop = self.link_local_cap;
        negotiated.negotiated_families = FAMILIES.map(wire_family).to_vec();
        for (on, family) in [(self.v6_hop_for_labeled, LAB4), (self.v6_hop_for_vpn, VPN4)] {
            if on {
                let family = wire_family(family);
                let hops = &mut negotiated.extended_nexthop_families;
                hops.insert(family, Afi::Ipv6);
            }
        }
        for family in &self.add_path {
            let family = wire_family(*family);
            let modes = &mut negotiated.add_path_families;
            modes.insert(family, AddPathMode::Send);
        }
        if self.helper {
            negotiated.peer_capabilities = vec![
                Capability::GracefulRestart {
                    restart_state: false,
                    notification: false,
                    restart_time: 120,
                    families: vec![],
                },
                Capability::LongLivedGracefulRestart(vec![]),
            ];
        }
        install_test_negotiated_session(&mut session, negotiated);
        (session, server)
    }

    /// Whether the route goes in an MP attribute and its next hop octets, or
    /// `None` when it cannot go to this neighbor.
    fn unicast_hop(&self, input: &Input) -> Option<(bool, Vec<u8>)> {
        let v6_prefix = input.key.0 == V6U;
        let on_link = self.link == Link::Scoped;
        if on_link && !v6_prefix && !self.v6_hop_for_v4 {
            return None;
        }
        let mut action = input.action;
        // An IPv6 address cannot be written for an IPv4 route here.
        if !v6_prefix && !self.v6_hop_for_v4 && matches!(action, Some(Hop::V6(_))) {
            action = None;
        }
        let own = action == Some(Hop::Own) || (action.is_none() && self.kind == Kind::Ebgp);
        let own_v6 = match self.link {
            _ if self.configured_v6 => Some(CONFIGURED_V6),
            Link::V4 => None,
            Link::V6 => Some(SOCKET_V6),
            Link::Scoped => Some(SOCKET_LL),
        };
        let hop = match action {
            Some(Hop::V4(addr)) => IpAddr::V4(addr),
            Some(Hop::V6(addr)) => IpAddr::V6(addr),
            _ if own && !v6_prefix && self.link == Link::V4 => IpAddr::V4(SOCKET_V4),
            _ if own && !v6_prefix && !self.v6_hop_for_v4 => return None,
            _ if own => IpAddr::V6(own_v6?),
            _ => input.next_hop,
        };
        match hop {
            IpAddr::V4(_) if v6_prefix => None,
            IpAddr::V4(addr) => Some((on_link, addr.octets().to_vec())),
            IpAddr::V6(_) if !v6_prefix && !self.v6_hop_for_v4 => None,
            IpAddr::V6(addr) if addr.is_unicast_link_local() => {
                // A link-local next hop is good on its own link only.
                let here = on_link && (own || input.scope == Some(7));
                if !here || (v6_prefix && !self.link_local_cap) {
                    return None;
                }
                let copies = if self.link_local_cap { 1 } else { 2 };
                Some((true, addr.octets().repeat(copies)))
            }
            IpAddr::V6(addr) => {
                let mut value = addr.octets().to_vec();
                let here = on_link && input.scope == Some(7);
                if let Some(companion) = input.companion
                    && here
                    && hop == input.next_hop
                {
                    value.extend(companion.octets());
                }
                Some((true, value))
            }
        }
    }

    fn next_hop(&self, input: &Input) -> Option<(bool, Vec<u8>)> {
        let value = match (input.key.0, input.next_hop) {
            (V4U | V6U, _) => return self.unicast_hop(input),
            (FLOW4, _) => vec![],
            (VPN4, IpAddr::V6(_)) if !self.v6_hop_for_vpn => return None,
            (LAB4, IpAddr::V6(_)) if !self.v6_hop_for_labeled => return None,
            (VPN4, IpAddr::V4(addr)) => [&[0; 8], &addr.octets()[..]].concat(),
            (VPN4, IpAddr::V6(addr)) => [&[0; 8], &addr.octets()[..]].concat(),
            (_, IpAddr::V4(addr)) => addr.octets().to_vec(),
            (_, IpAddr::V6(addr)) => addr.octets().to_vec(),
        };
        Some((true, value))
    }

    fn as_path(&self, stored: &[u32]) -> Vec<u32> {
        use crate::config::RemovePrivateAs as Private;
        let mut path = stored.to_vec();
        if self.kind != Kind::Ebgp {
            return path;
        }
        match self.private_as {
            Private::Disabled => {}
            Private::Remove => {
                if path.iter().all(|asn| private(*asn)) {
                    path.clear();
                }
            }
            Private::All => path.retain(|asn| !private(*asn)),
            Private::Replace => {
                for asn in path.iter_mut().filter(|asn| private(**asn)) {
                    *asn = self.local_asn;
                }
            }
        }
        if self.as_override {
            for asn in path.iter_mut().filter(|asn| **asn == self.remote_asn) {
                *asn = self.local_asn;
            }
        }
        let both = self.mode != rustbgpd_fsm::LocalAsnMode::Replace
            && self.local_asn != self.global_asn
            && (self.private_as == Private::Disabled || !private(self.global_asn));
        if both {
            path.insert(0, self.global_asn);
        }
        path.insert(0, self.local_asn);
        path
    }

    /// The row the neighbor must hold, or `None` when it cannot be sent.
    fn expect(&self, input: &Input) -> Option<Row> {
        let (mp, next_hop) = self.next_hop(input)?;
        let source = &input.attrs;
        let plain = self.kind == Kind::Ebgp;
        let mut attrs = BTreeMap::new();
        attrs.insert(1, (0x40, vec![source.origin]));

        let wide = self.four_octet;
        let short = |asn: u32| if wide || asn < 65_536 { asn } else { 23_456 };
        let path = self.as_path(&source.path);
        if path.iter().any(|asn| short(*asn) != *asn) {
            attrs.insert(17, (0xc0, octets(&path)));
        }
        let path: Vec<u32> = path.iter().map(|asn| short(*asn)).collect();
        attrs.insert(2, (0x40, octets(&path)));

        if let Some(med) = source.med
            && (!plain || input.origin == RouteOrigin::Local)
        {
            attrs.insert(4, (0x80, octets(&[med])));
        }
        let mut communities = source.communities.clone();
        if self.shutdown && !communities.contains(&0xffff_0000) {
            communities.push(0xffff_0000);
        }
        let mut local_pref = source.local_pref.unwrap_or(100);
        if input.stale {
            communities.push(0xffff_0006);
            if !self.external() && !self.helper {
                communities.push(0xffff_ff01);
                local_pref = 0;
            }
        }
        if !self.external() {
            attrs.insert(5, (0x40, octets(&[local_pref])));
        }
        if !communities.is_empty() {
            attrs.insert(8, (0xc0, sorted_chunks(&octets(&communities), 4)));
        }
        if source.atomic {
            attrs.insert(6, (0x40, vec![]));
        }
        if let Some(asn) = source.aggregator {
            let skip = if wide { 0 } else { 2 };
            let value = [&short(asn).to_be_bytes()[skip..], &[192, 0, 2, 99]].concat();
            attrs.insert(7, (0xc0, value));
            if short(asn) != asn {
                let value = [&asn.to_be_bytes()[..], &[192, 0, 2, 99]].concat();
                attrs.insert(18, (0xc0, value));
            }
        }
        let keep = !plain || self.keep_non_transitive;
        let extended: Vec<u8> = source
            .extended
            .iter()
            .filter(|value| keep || (*value >> 56) & 0x40 == 0)
            .flat_map(|value| value.to_be_bytes())
            .collect();
        if !extended.is_empty() {
            attrs.insert(16, (0xc0, extended));
        }
        if !source.large.is_empty() {
            let mut seen = Vec::new();
            for value in &source.large {
                if !seen.contains(value) {
                    seen.push(*value);
                }
            }
            let words: Vec<u32> = seen.iter().flat_map(|value| [65_001, *value, 7]).collect();
            attrs.insert(32, (0xc0, octets(&words)));
        }
        if !self.external() {
            let mut clusters = source.clusters.clone();
            let mut originator = source.originator;
            if self.kind == Kind::ReflectorClient && input.origin == RouteOrigin::Ibgp {
                clusters.insert(0, CLUSTER);
                originator = originator.or(Some(ROUTER_ID));
            }
            if let Some(id) = originator {
                attrs.insert(9, (0x80, id.octets().to_vec()));
            }
            if !clusters.is_empty() {
                let value = clusters.iter().flat_map(Ipv4Addr::octets).collect();
                attrs.insert(10, (0x80, value));
            }
        }
        let marks = [BgpRole::Provider, BgpRole::Peer, BgpRole::RouteServer];
        let adds_otc =
            matches!(input.key.0, V4U | V6U) && self.role.is_some_and(|role| marks.contains(&role));
        if let Some(asn) = source.otc.or(adds_otc.then_some(self.local_asn)) {
            attrs.insert(35, (0xc0, octets(&[asn])));
        }
        if let Some(len) = source.opaque {
            // Passed on, and marked Partial by a speaker that cannot read it.
            attrs.insert(200, (0xe0, opaque(len)));
        }
        let row = Row {
            mp,
            next_hop,
            labels: input.labels.clone(),
            attrs,
        };
        (self.message_len(input, &row) <= self.limit()).then_some(row)
    }

    /// Octets of an UPDATE with this one route.
    fn message_len(&self, input: &Input, row: &Row) -> usize {
        let key = &input.key;
        let attr = |len: usize| len + if len > 255 { 4 } else { 3 };
        let nlri = row.labels.len()
            + key.2.len()
            + usize::from(key.0 == FLOW4)
            + if self.add_path.contains(&key.0) { 4 } else { 0 };
        let mut total = 23;
        for (code, (_, value)) in &row.attrs {
            let asns = value.len() / 4;
            let width = if *code == 17 || self.four_octet { 4 } else { 2 };
            // An AS number in front joins the stored segments; a path that
            // passes unchanged keeps the two it was stored with.
            let stored = input.attrs.path.len();
            let segments = if self.kind == Kind::Ebgp {
                asns.div_ceil(255)
            } else {
                (stored / 2).div_ceil(255) + stored.div_ceil(2).div_ceil(255)
            };
            total += attr(match code {
                2 | 17 => segments * 2 + asns * width,
                _ => value.len(),
            });
        }
        total
            + if row.mp {
                attr(5 + row.next_hop.len() + nlri)
            } else {
                attr(4) + nlri
            }
    }
}

// What the RIB hands over.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hop {
    Own,
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Attrs {
    origin: u8,
    path: Vec<u32>,
    med: Option<u32>,
    local_pref: Option<u32>,
    atomic: bool,
    aggregator: Option<u32>,
    communities: Vec<u32>,
    extended: Vec<u64>,
    large: Vec<u32>,
    originator: Option<Ipv4Addr>,
    clusters: Vec<Ipv4Addr>,
    otc: Option<u32>,
    opaque: Option<usize>,
    local_only: bool,
}

impl Attrs {
    fn random(rng: &mut Rng, shape: &Shape, origin: RouteOrigin) -> Self {
        let pool = [
            64_512,
            64_999,
            65_534,
            4_200_000_000,
            3,
            65_535,
            70_000,
            4_294_967_295,
            1111,
        ];
        let hops = rng.pick(&[0, 1, 2, 3, 5, 254, 255, 256, 300]);
        let pool = &pool[..if rng.one_in(4) { 4 } else { 9 }];
        let reflected = origin == RouteOrigin::Ibgp && rng.one_in(3);
        // The RIB never offers a marked route to these roles.
        let blocked = matches!(shape.role, Some(BgpRole::Customer | BgpRole::Peer));
        let distinct = rng.pick(&[2, 50]);
        Self {
            origin: u8::try_from(rng.below(3)).unwrap(),
            path: (0..hops).map(|_| rng.pick(pool)).collect(),
            med: rng.one_in(2).then_some(77),
            local_pref: rng.one_in(2).then_some(250),
            atomic: rng.one_in(4),
            aggregator: rng.pick(&[None, None, Some(65_001), Some(90_000)]),
            communities: (0..rng.pick(&[0, 1, 3, 70]))
                .map(|n| 0x0009_0000 + n)
                .chain(rng.one_in(6).then_some(0xffff_0000))
                .collect(),
            extended: [
                0x0002_fde8_0000_0064,
                0x4302_0000_0000_0001,
                0x0003_0000_0001_0002,
            ]
            .into_iter()
            .filter(|_| rng.one_in(3))
            .collect(),
            large: (0..rng.pick(&[0, 0, 2, 40]))
                .map(|n| n % distinct)
                .collect(),
            originator: reflected.then_some(Ipv4Addr::new(10, 1, 1, 1)),
            clusters: if reflected {
                vec![Ipv4Addr::new(10, 2, 2, 2), Ipv4Addr::new(10, 3, 3, 3)]
            } else {
                vec![]
            },
            otc: (!blocked && rng.one_in(4)).then_some(65_099),
            opaque: rng.pick(&[
                None,
                None,
                None,
                None,
                Some(0),
                Some(5),
                Some(255),
                Some(256),
            ]),
            local_only: rng.one_in(4),
        }
    }

    fn list(&self, next_hop: Option<Ipv4Addr>) -> Vec<PathAttribute> {
        // Two segments say the same as one.
        let (head, tail) = self.path.split_at(self.path.len() / 2);
        let segments = [head, tail]
            .into_iter()
            .filter(|part| !part.is_empty())
            .map(|part| AsPathSegment::AsSequence(part.to_vec()))
            .collect();
        let mut out = vec![
            PathAttribute::Origin(match self.origin {
                0 => Origin::Igp,
                1 => Origin::Egp,
                _ => Origin::Incomplete,
            }),
            PathAttribute::AsPath(AsPath { segments }),
        ];
        out.extend(next_hop.map(PathAttribute::NextHop));
        out.extend(self.med.map(PathAttribute::Med));
        out.extend(self.local_pref.map(PathAttribute::LocalPref));
        out.extend(self.atomic.then_some(PathAttribute::AtomicAggregate));
        out.extend(self.aggregator.map(|asn| {
            PathAttribute::Aggregator(rustbgpd_wire::Aggregator {
                asn,
                router_id: Ipv4Addr::new(192, 0, 2, 99),
                partial: false,
            })
        }));
        if !self.communities.is_empty() {
            out.push(PathAttribute::Communities(self.communities.clone()));
        }
        out.extend(self.originator.map(PathAttribute::OriginatorId));
        if !self.clusters.is_empty() {
            out.push(PathAttribute::ClusterList(self.clusters.clone()));
        }
        if !self.extended.is_empty() {
            let values = self.extended.iter().copied();
            out.push(PathAttribute::ExtendedCommunities(
                values.map(rustbgpd_wire::ExtendedCommunity::new).collect(),
            ));
        }
        if !self.large.is_empty() {
            let large = |value: &u32| rustbgpd_wire::LargeCommunity::new(65_001, *value, 7);
            out.push(PathAttribute::LargeCommunities(
                self.large.iter().map(large).collect(),
            ));
        }
        out.extend(self.otc.map(PathAttribute::OnlyToCustomer));
        let raw = |flags, type_code, data: Vec<u8>| {
            PathAttribute::Unknown(RawAttribute {
                flags,
                type_code,
                data: data.into(),
            })
        };
        out.extend(self.opaque.map(|len| raw(0xc0, 200, opaque(len))));
        // Optional and non-transitive: it must go no further.
        out.extend(self.local_only.then(|| raw(0x80, 201, vec![1, 2, 3])));
        out
    }
}

/// One route as the RIB stores it, in the terms of the model.
#[derive(Clone, Debug)]
struct Input {
    key: Key,
    index: usize,
    next_hop: IpAddr,
    companion: Option<Ipv6Addr>,
    scope: Option<u32>,
    action: Option<Hop>,
    origin: RouteOrigin,
    stale: bool,
    source: u8,
    labels: Vec<u8>,
    attrs: Attrs,
    shared: Arc<AttrSet>,
}

/// Prefix `index`; number 0 is the default route.
fn v4_prefix(index: usize) -> Ipv4Prefix {
    if index == 0 {
        return Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
    }
    let base = 0x1400_0000 + u32::try_from(index << 8).unwrap();
    Ipv4Prefix::new(Ipv4Addr::from(base), [24, 32, 29][index % 3])
}

fn v6_route_prefix(index: usize) -> Ipv6Prefix {
    if index == 0 {
        return Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0);
    }
    let base = (0x2a00_u128 << 112) | ((index as u128) << 83);
    Ipv6Prefix::new(Ipv6Addr::from(base), [48, 128, 45][index % 3])
}

fn nlri(family: (u16, u8), index: usize) -> Vec<u8> {
    let (v4, v6) = (v4_prefix(index), v6_route_prefix(index));
    let used = |len: u8| usize::from(len).div_ceil(8);
    let v4_octets = &v4.addr.octets()[..used(v4.len)];
    match family {
        V4U | LAB4 => [&[v4.len], v4_octets].concat(),
        V6U => [&[v6.len], &v6.addr.octets()[..used(v6.len)]].concat(),
        VPN4 => [&[v4.len + 64, 0, 0, 0xfd, 0xe8, 0, 0, 0, 1], v4_octets].concat(),
        EVPN => [
            &[3, 17, 0, 0, 0xfd, 0xe8, 0, 0, 0, 100][..],
            &u32::try_from(index).unwrap().to_be_bytes(),
            &[32, 192, 0, 2, 10],
        ]
        .concat(),
        _ => [&[1, v4.len], v4_octets].concat(),
    }
}

fn label_for(index: usize) -> u32 {
    u32::try_from(index % 1000 + 16).unwrap()
}

fn source_peer(source: u8) -> PeerId {
    PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 50, 0, source)))
}

fn unicast_prefix(key: &Key, index: usize) -> Prefix {
    if key.0 == V4U {
        Prefix::V4(v4_prefix(index))
    } else {
        Prefix::V6(v6_route_prefix(index))
    }
}

fn vpn_route(index: usize, path_id: u32) -> rustbgpd_rib::VpnRibRoute {
    let mut route = make_vpn_rib_route(label_for(index));
    let prefix = v4_prefix(index);
    route.nlri.prefix = VpnPrefix::v4(prefix.addr, prefix.len).unwrap();
    route.path_id = path_id;
    route
}

fn labeled_route(index: usize, path_id: u32) -> rustbgpd_rib::LabeledRibRoute {
    let mut route = make_labeled_rib_route(label_for(index));
    route.nlri.prefix = Prefix::V4(v4_prefix(index));
    route.path_id = path_id;
    route
}

fn evpn_route(index: usize) -> rustbgpd_rib::EvpnRibRoute {
    let mut route = make_smet_route(2);
    route.route = EvpnRoute::Imet(rustbgpd_wire::EvpnImet {
        rd: "65000:100".parse().unwrap(),
        ethernet_tag: rustbgpd_wire::EthernetTagId(u32::try_from(index).unwrap()),
        originator_ip: "192.0.2.10".parse().unwrap(),
    });
    route
}

fn flow_route(index: usize) -> FlowSpecRoute {
    let mut route = make_flowspec_route();
    let prefix = FlowSpecPrefix::V4(v4_prefix(index));
    route.rule.components = vec![FlowSpecComponent::DestinationPrefix(prefix)];
    route
}

impl Input {
    fn unicast(&self) -> Route {
        Route {
            prefix: unicast_prefix(&self.key, self.index),
            next_hop: self.next_hop,
            link_local_next_hop: self.companion,
            next_hop_scope: self.scope.map(|index| Box::new(scope(index))),
            peer: source_peer(self.source),
            attributes: Arc::clone(&self.shared),
            origin_type: self.origin,
            peer_router_id: ROUTER_ID,
            status: (self.stale).into(),
            path_id: self.key.1,
            ..make_route(0)
        }
    }
    fn action(&self) -> Option<NextHopAction> {
        self.action.map(|hop| match hop {
            Hop::Own => NextHopAction::Self_,
            Hop::V4(addr) => NextHopAction::Specific(addr.into()),
            Hop::V6(addr) => NextHopAction::Specific(addr.into()),
        })
    }
    fn vpn(&self) -> rustbgpd_rib::VpnRibRoute {
        rustbgpd_rib::VpnRibRoute {
            next_hop: self.next_hop,
            peer: source_peer(self.source),
            attributes: Arc::clone(&self.shared),
            origin_type: self.origin,
            peer_router_id: ROUTER_ID,
            status: (self.stale).into(),
            ..vpn_route(self.index, self.key.1)
        }
    }
    fn labeled(&self) -> rustbgpd_rib::LabeledRibRoute {
        rustbgpd_rib::LabeledRibRoute {
            next_hop: self.next_hop,
            attributes: Arc::clone(&self.shared),
            origin_type: self.origin,
            peer_router_id: ROUTER_ID,
            is_llgr_stale: self.stale,
            ..labeled_route(self.index, self.key.1)
        }
    }
    fn evpn(&self) -> rustbgpd_rib::EvpnRibRoute {
        rustbgpd_rib::EvpnRibRoute {
            next_hop: self.next_hop,
            peer: source_peer(self.source),
            attributes: Arc::clone(&self.shared),
            origin_type: self.origin,
            peer_router_id: ROUTER_ID,
            is_llgr_stale: self.stale,
            ..evpn_route(self.index)
        }
    }
    fn flowspec(&self) -> FlowSpecRoute {
        FlowSpecRoute {
            attributes: Arc::clone(&self.shared),
            origin_type: self.origin,
            peer_router_id: ROUTER_ID,
            is_llgr_stale: self.stale,
            ..flow_route(self.index)
        }
    }
}

/// Random routes whose attribute sets are shared, as the RIB shares them.
struct Source {
    rng: Rng,
    shape: Shape,
    /// Attribute recipes in use; one is replaced now and then.
    recipes: Vec<(RouteOrigin, Attrs)>,
}

impl Source {
    fn new(mut rng: Rng, shape: Shape) -> Self {
        let recipes = (0..4).map(|_| Self::recipe(&mut rng, &shape)).collect();
        Self {
            rng,
            shape,
            recipes,
        }
    }

    fn recipe(rng: &mut Rng, shape: &Shape) -> (RouteOrigin, Attrs) {
        let origin = rng.pick(&[RouteOrigin::Ebgp, RouteOrigin::Ibgp, RouteOrigin::Local]);
        (origin, Attrs::random(rng, shape, origin))
    }

    fn fresh(&mut self, family: (u16, u8)) -> Input {
        let rng = &mut self.rng;
        let global = Ipv6Addr::new(0x2001, 0xdb8, 5, 0, 0, 0, 0, 5);
        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x55);
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 6));
        let next_hop = match family {
            V6U => rng.pick(&[global, global, global, link_local]).into(),
            V4U | VPN4 | LAB4 => rng.pick(&[v4, v4, other, global.into()]),
            _ => rng.pick(&[v4, other]),
        };
        let unicast = matches!(family, V4U | V6U);
        let actions = [
            None,
            None,
            None,
            Some(Hop::Own),
            Some(Hop::V4(Ipv4Addr::new(198, 51, 100, 9))),
            Some(Hop::V6(Ipv6Addr::new(0x2001, 0xdb8, 6, 0, 0, 0, 0, 6))),
        ];
        let paired = unicast && next_hop == IpAddr::V6(global) && rng.one_in(2);
        let slot = rng.below(self.recipes.len());
        let (origin, attrs) = self.recipes[slot].clone();
        Input {
            key: (family, 0, vec![]),
            index: 0,
            next_hop,
            companion: paired.then_some(link_local),
            scope: (unicast && next_hop.is_ipv6()).then(|| rng.pick(&[7, 8])),
            action: rng.pick(&actions[..if unicast { 6 } else { 1 }]),
            origin,
            // The RIB holds stale routes back from an external neighbor
            // without the capability.
            stale: rng.one_in(6) && (!self.shape.external() || self.shape.helper),
            source: 1,
            labels: vec![],
            attrs,
            shared: AttrSet::new(vec![]),
        }
    }

    fn routes(&mut self, keys: Vec<(usize, Key)>, grouped: bool) -> Vec<Input> {
        if self.rng.one_in(2) {
            let slot = self.rng.below(self.recipes.len());
            self.recipes[slot] = Self::recipe(&mut self.rng, &self.shape);
        }
        // A large step has one family and one set, so its routes pack into
        // full messages.
        let bulk = keys.len() > 100;
        let mut out: Vec<Input> = Vec::new();
        for (index, key) in keys {
            let like = out.last().filter(|_| bulk).cloned();
            let copied = like.is_some();
            let mut input = like.unwrap_or_else(|| self.fresh(key.0));
            let rng = &mut self.rng;
            input.index = index;
            input.key = key;
            // Source 4 is no member; most rows of a large step come from it,
            // so one source fills several messages.
            input.source = match (grouped, bulk) {
                (false, _) => 1,
                (true, false) => rng.pick(&[1, 2, 3, 4]),
                (true, true) => rng.pick(&[1, 2, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4]),
            };
            if matches!(input.key.0, VPN4 | LAB4) {
                let entry = (label_for(index) << 4) | 1;
                input.labels = entry.to_be_bytes()[1..].to_vec();
            }
            if !copied && rng.one_in(if bulk { 4 } else { 12 }) {
                // Aim at the message limit, one octet at a time.
                let want = self.shape.limit() + 3 - rng.below(7);
                input.attrs.opaque = Some(300);
                let mut probe = self.shape.clone();
                probe.extended = true;
                if let Some(row) = probe.expect(&input) {
                    let len = probe.message_len(&input, &row);
                    let room = if bulk { 200 } else { 0 };
                    input.attrs.opaque = Some((300 + want).saturating_sub(len + room));
                }
            }
            // Labels and tunnels from several routers share one attribute set.
            if copied && matches!(input.key.0, VPN4 | LAB4 | EVPN) && input.next_hop.is_ipv4() {
                input.next_hop = Ipv4Addr::new(203, 0, 113, rng.pick(&[5, 5, 5, 6])).into();
            }
            if !copied {
                let hop = |input: &Input| match input.next_hop {
                    IpAddr::V4(addr) if input.key.0 == V4U => Some(addr),
                    _ => None,
                };
                let like = out
                    .iter()
                    .find(|old| old.attrs == input.attrs && hop(old) == hop(&input));
                input.shared = match like {
                    Some(old) => Arc::clone(&old.shared),
                    None => AttrSet::new(input.attrs.list(hop(&input))),
                };
            }
            out.push(input);
        }
        out
    }

    /// Distinct keys for one envelope: a handful, or a long run.
    fn keys(&mut self, families: &[(u16, u8)]) -> Vec<(usize, Key)> {
        let rng = &mut self.rng;
        let bulk = rng.one_in(6).then(|| rng.pick(families));
        let count = if bulk.is_some() {
            900 + rng.below(2200)
        } else {
            1 + rng.below(25)
        };
        let mut keys = BTreeMap::new();
        for n in 0..count {
            let (family, index) = match bulk {
                Some(family) => (family, n),
                None => (rng.pick(families), rng.below(12)),
            };
            let paths = self.shape.add_path.contains(&family);
            let path_id = if paths { 1 + rng.below(3) } else { 0 };
            let path_id = u32::try_from(path_id).unwrap();
            keys.insert((family, path_id, nlri(family, index)), index);
        }
        let mut keys: Vec<_> = keys.into_iter().map(|(key, index)| (index, key)).collect();
        for at in (1..keys.len()).rev() {
            keys.swap(at, rng.below(at + 1));
        }
        keys
    }
}

fn withdraw(update: &mut OutboundRouteUpdate, index: usize, key: &Key) {
    match key.0 {
        V4U | V6U => update.withdraw.push((unicast_prefix(key, index), key.1)),
        VPN4 => update.vpn_withdraw.push(vpn_route(index, key.1).key()),
        LAB4 => update
            .labeled_withdraw
            .push(labeled_route(index, key.1).key()),
        EVPN => update.evpn_withdraw.push(evpn_route(index).key()),
        _ => update
            .flowspec_withdraw
            .push(flow_route(index).selection_key()),
    }
}

/// Give part of the unicast withdrawals as the list a group shares.
fn share_withdrawals(update: &mut OutboundRouteUpdate, rng: &mut Rng) {
    let at = rng.below(update.withdraw.len() + 1);
    update.shared_withdraw = Arc::new(update.withdraw.drain(..at).collect::<Vec<_>>()).into();
}

/// Ask the session's own size and next-hop check, as the RIB does before it
/// commits, and compare its answer with the rules.
fn admitted(
    shape: &Shape,
    snapshot: &dyn ExactExportSnapshot,
    inputs: Vec<Input>,
) -> Vec<(Input, Option<Arc<Row>>)> {
    enum Any {
        Unicast(Box<Route>, Option<NextHopAction>),
        Vpn(Box<rustbgpd_rib::VpnRibRoute>),
        Labeled(Box<rustbgpd_rib::LabeledRibRoute>),
        Evpn(Box<rustbgpd_rib::EvpnRibRoute>),
        Flow(Box<FlowSpecRoute>),
    }
    let routes: Vec<_> = inputs
        .iter()
        .map(|input| match input.key.0 {
            V4U | V6U => Any::Unicast(Box::new(input.unicast()), input.action()),
            VPN4 => Any::Vpn(Box::new(input.vpn())),
            LAB4 => Any::Labeled(Box::new(input.labeled())),
            EVPN => Any::Evpn(Box::new(input.evpn())),
            _ => Any::Flow(Box::new(input.flowspec())),
        })
        .collect();
    let candidates: Vec<_> = routes
        .iter()
        .map(|route| match route {
            Any::Unicast(route, action) => ExactExportCandidate::Unicast {
                route,
                next_hop_override: action.as_ref(),
            },
            Any::Vpn(route) => ExactExportCandidate::Vpn(route),
            Any::Labeled(route) => ExactExportCandidate::Labeled(route),
            Any::Evpn(route) => ExactExportCandidate::Evpn(route),
            Any::Flow(route) => ExactExportCandidate::FlowSpec(route),
        })
        .collect();
    let answers = snapshot.probe_announcements(&candidates);
    assert_eq!(answers.len(), inputs.len());
    inputs
        .into_iter()
        .zip(answers)
        .map(|(input, answer)| {
            let row = shape.expect(&input).map(Arc::new);
            assert_eq!(
                answer.is_ok(),
                row.is_some(),
                "can this route be sent? {:?} for {input:?}",
                answer.err()
            );
            (input, row)
        })
        .collect()
}

/// Receive a frame again with the strict parser.
fn strict(shape: &Shape, frame: &[u8]) {
    let mut buf = Bytes::copy_from_slice(frame);
    let limit = u16::try_from(shape.limit()).unwrap();
    let Message::Update(update) = rustbgpd_wire::decode_message(&mut buf, limit).unwrap() else {
        panic!("only UPDATE is expected");
    };
    let families: Vec<_> = shape.add_path.iter().map(|f| wire_family(*f)).collect();
    update
        .parse(shape.four_octet, shape.add_path.contains(&V4U), &families)
        .unwrap();
}

/// The table and markers due once `at` frames or octets have been received.
struct Mark {
    at: u64,
    table: Table,
    markers: Vec<(u16, u8)>,
}

fn same(receiver: &mut Receiver, mark: &Mark) {
    assert_eq!(receiver.markers, mark.markers, "End-of-RIB");
    receiver.markers.clear();
    let keys = receiver.table.keys().chain(mark.table.keys());
    let wrong = keys.filter(|key| receiver.table.get(*key) != mark.table.get(*key));
    if let Some(key) = wrong.min() {
        panic!(
            "{key:?}\n neighbor has {:?}\n RIB means    {:?}",
            receiver.table.get(key),
            mark.table.get(key)
        );
    }
}

fn random_markers(rng: &mut Rng, update: &mut OutboundRouteUpdate, last: bool) -> Vec<(u16, u8)> {
    let mut markers = FAMILIES.to_vec();
    markers.retain(|_| last || rng.one_in(20));
    update.end_of_rib = markers.iter().map(|family| wire_family(*family)).collect();
    markers
}

/// One session, every family, the writer's queue drained at random.
/// Returns the largest message and how many routes were refused.
#[expect(clippy::too_many_lines, reason = "one history, step by step")]
async fn private_history(seed: u64) -> (usize, usize) {
    let mut rng = Rng(seed);
    let shape = Shape::random(&mut rng);
    let (mut session, _server) = shape.session().await;
    let (mut frames, completed) = super::outbound_pacing::hand_writer(&mut session);
    let mut source = Source::new(Rng(rng.next()), shape.clone());
    let mut table = Table::new();
    let (mut sink, mut marks, mut refused) = (Vec::new(), Vec::new(), 0);
    let steps = 10;
    for step in 0..=steps {
        let mut update = empty_outbound_update();
        let snapshot = session.publish_export_profile();
        let mut fresh = Vec::new();
        for (index, key) in source.keys(&FAMILIES) {
            let choice = rng.below(4);
            // 0 withdraws, 1 withdraws and announces in one burst.
            if choice < 2 {
                table.remove(&key);
                withdraw(&mut update, index, &key);
            }
            if choice > 0 {
                fresh.push((index, key));
            }
        }
        let inputs = source.routes(fresh, false);
        let (mut announce, mut overrides) = (Vec::new(), Vec::new());
        let (mut vpn, mut evpn) = (Vec::new(), Vec::new());
        for (input, row) in admitted(&shape, &*snapshot, inputs) {
            let Some(row) = row else {
                refused += 1;
                if table.remove(&input.key).is_some() {
                    withdraw(&mut update, input.index, &input.key);
                }
                continue;
            };
            match input.key.0 {
                V4U | V6U => {
                    announce.push(input.unicast());
                    overrides.push(input.action());
                }
                VPN4 => vpn.push(input.vpn()),
                LAB4 => update.labeled_announce.push(input.labeled()),
                EVPN => evpn.push(input.evpn()),
                _ => update.flowspec_announce.push(input.flowspec()),
            }
            table.insert(input.key, row);
        }
        share_withdrawals(&mut update, &mut rng);
        if rng.one_in(3) {
            update.exempt_announce = rng.below(announce.len() + 1);
        }
        update.announce = announce.into();
        update.next_hop_override = overrides.into();
        update.vpn_announce = vpn.into();
        update.evpn_announce = evpn.into();
        let markers = random_markers(&mut rng, &mut update, step == steps);
        update.exact_export_snapshot = Some(snapshot);

        // Under pressure each admission step has room for about one frame.
        let tight = rng.one_in(2);
        let room = shape.limit() as u64 + 40;
        let squeeze = |session: &mut PeerSession| {
            completed.send_replace(session.writer_bulk_admitted);
            if tight {
                session.writer_bulk_admitted += super::writer::WRITER_BYTE_BUDGET - room;
            }
        };
        squeeze(&mut session);
        session.handle_outbound_route_update(update).await;
        // The writer task controls how many turns this takes, so polling must
        // not draw from the history RNG.
        let mut poll = Rng(rng.next());
        for turn in 0.. {
            assert!(turn < 20_000, "the envelope never finishes");
            if poll.one_in(3) {
                while let Ok(frame) = frames.try_recv() {
                    sink.push(frame);
                }
            }
            if session.pending_outbound.is_none() {
                break;
            }
            squeeze(&mut session);
            session.advance_pending_outbound();
        }
        assert!(session.writer_bulk_tx.is_some(), "the session stays up");
        marks.push(Mark {
            at: (sink.len() + frames.len()) as u64,
            table: table.clone(),
            markers,
        });
    }
    while let Ok(frame) = frames.try_recv() {
        sink.push(frame);
    }
    let mut receiver = shape.receiver();
    let mut frames = sink.iter();
    let mut read = 0;
    for mark in &marks {
        while read < mark.at {
            let frame = frames.next().unwrap();
            strict(&shape, frame);
            receiver.apply(frame);
            read += 1;
        }
        same(&mut receiver, mark);
    }
    assert!(frames.next().is_none());
    (receiver.largest, refused)
}

struct Member {
    id: u8,
    shape: Shape,
    session: PeerSession,
    table: Table,
    marks: Vec<Mark>,
    reader: tokio::task::JoinHandle<Vec<u8>>,
}

/// Read as a slow neighbor would, in pieces that ignore message bounds.
async fn slow_read(mut stream: TcpStream, mut rng: Rng) -> Vec<u8> {
    let mut all = Vec::new();
    let mut piece = vec![0; 9000];
    loop {
        let want = 1 + rng.below(piece.len());
        match stream.read(&mut piece[..want]).await {
            Ok(0) | Err(_) => return all,
            Ok(len) => all.extend(&piece[..len]),
        }
        if rng.one_in(20) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

/// Three members of one update group share each announcement list and its
/// encoding, over the real writer task and TCP. Members skip their own routes
/// and the control rules the RIB names for them. Some sessions end abruptly,
/// and what did arrive must still be whole messages in order.
#[expect(clippy::too_many_lines, reason = "one history, step by step")]
async fn grouped_history(seed: u64) {
    let mut rng = Rng(seed);
    let shape = Shape::random(&mut rng);
    let mut members = Vec::new();
    for id in 1..=3 {
        // The message limit is not part of what a group must agree on.
        let mut shape = shape.clone();
        shape.extended &= id != 3;
        // Nor is the AS to replace. The RIB does not know it, so sessions
        // that differ in it must not share the bytes.
        if shape.external() && rng.one_in(2) {
            (shape.remote_asn, shape.as_override) = Shape::random_override(&mut rng);
        }
        let (session, server) = shape.session().await;
        members.push(Member {
            id,
            shape,
            session,
            table: Table::new(),
            marks: Vec::new(),
            reader: tokio::spawn(slow_read(server, Rng(rng.next()))),
        });
    }
    let mut source = Source::new(Rng(rng.next()), shape.clone());
    source.shape.extended &= rng.one_in(2);
    let steps = 8;
    for step in 0..=steps {
        // Only one of these may share an encoding at a time.
        let families = rng.pick(&[&[V4U, V6U][..], &[V4U, V6U], &[VPN4], &[EVPN]]);
        let (mut gone, mut fresh) = (Vec::new(), Vec::new());
        for (index, key) in source.keys(families) {
            let list = if rng.one_in(3) { &mut gone } else { &mut fresh };
            list.push((index, key));
        }
        let mut inputs = source.routes(fresh, true);
        if families[0] == EVPN {
            // The RIB shares EVPN rows only among members that take them all.
            for input in &mut inputs {
                input.source = 4;
            }
        }
        let verdicts: Vec<_> = members
            .iter()
            .map(|member| {
                let snapshot = member.session.publish_export_profile();
                admitted(&member.shape, &*snapshot, inputs.clone())
            })
            .collect();
        let (mut announce, mut overrides, mut rows) = (Vec::new(), Vec::new(), Vec::new());
        let (mut vpn, mut evpn, mut rules) = (Vec::new(), Vec::new(), Vec::new());
        for (at, input) in inputs.into_iter().enumerate() {
            // A route one member cannot take leaves the shared list.
            if verdicts.iter().any(|rows| rows[at].1.is_none()) {
                gone.push((input.index, input.key));
                continue;
            }
            let mut rule = 0;
            match input.key.0 {
                VPN4 => vpn.push(input.vpn()),
                EVPN => evpn.push(input.evpn()),
                _ => {
                    announce.push(input.unicast());
                    overrides.push(input.action());
                    rule = u32::try_from(rng.below(3)).unwrap();
                    rules.push(rule);
                }
            }
            let of_member: BTreeMap<u8, Arc<Row>> = (members.iter().zip(&verdicts))
                .map(|(member, rows)| (member.id, rows[at].1.clone().unwrap()))
                .collect();
            rows.push((input, rule, of_member));
        }
        let (announce, overrides) = (Arc::new(announce), Arc::new(overrides));
        let (vpn, evpn, rules) = (Arc::new(vpn), Arc::new(evpn), Arc::new(rules));
        let cell = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
        let first = rng.below(members.len());
        members.rotate_left(first);
        let mut updates = Vec::new();
        for member in &mut members {
            let mut update = empty_outbound_update();
            for (index, key) in &gone {
                if member.table.remove(key).is_some() {
                    withdraw(&mut update, *index, key);
                }
            }
            let skips_rules = rng.one_in(2);
            for (input, rule, of_member) in &rows {
                let row = &of_member[&member.id];
                if input.source != member.id && !(skips_rules && *rule != 0) {
                    let old = member.table.insert(input.key.clone(), Arc::clone(row));
                    // Withdrawn and announced again in one burst.
                    if old.is_some() && rng.one_in(4) {
                        withdraw(&mut update, input.index, &input.key);
                    }
                } else if member.table.remove(&input.key).is_some() {
                    withdraw(&mut update, input.index, &input.key);
                }
            }
            share_withdrawals(&mut update, &mut rng);
            update.announce = Arc::clone(&announce);
            update.next_hop_override = Arc::clone(&overrides);
            update.announce_rules = Arc::clone(&rules);
            update.vpn_announce = Arc::clone(&vpn);
            update.evpn_announce = Arc::clone(&evpn);
            let exclusion = rustbgpd_rib::RuleExclusion::every_rule();
            update.announce_rule_exclusion = skips_rules.then(|| Arc::new(exclusion));
            update.announce_source_exclusion = Some(source_peer(member.id));
            update.shared_group_encode = Some(Arc::clone(&cell));
            update.exact_export_snapshot = Some(member.session.publish_export_profile());
            let markers = random_markers(&mut rng, &mut update, step == steps);
            let table = member.table.clone();
            member.marks.push(Mark {
                at: 0,
                table,
                markers,
            });
            updates.push(update);
        }
        let [a, b, c] = members.as_mut_slice() else {
            panic!("three members")
        };
        let mut next = updates.into_iter();
        tokio::join!(
            a.session.handle_outbound_route_update(next.next().unwrap()),
            b.session.handle_outbound_route_update(next.next().unwrap()),
            c.session.handle_outbound_route_update(next.next().unwrap()),
        );
        // The writer tasks control how many turns this takes, so polling must
        // not draw from the history RNG.
        let mut poll = Rng(rng.next());
        for turn in 0.. {
            assert!(turn < 1_000_000, "an envelope never finishes");
            let mut busy = false;
            for member in &mut members {
                if member.session.pending_outbound.is_some() {
                    busy = true;
                    if !poll.one_in(3) {
                        member.session.advance_pending_outbound();
                    }
                }
            }
            if !busy {
                break;
            }
            tokio::task::yield_now().await;
        }
        for member in &mut members {
            let session = &member.session;
            assert!(session.writer_bulk_tx.is_some(), "the session stays up");
            member.marks.last_mut().unwrap().at = session.writer_bulk_admitted;
        }
    }
    for mut member in members {
        let abrupt = rng.one_in(4);
        if !abrupt {
            // The close lets the writer finish what it was given.
            member.session.close_tcp();
            member.session.join_closed_writer().await;
        }
        drop(member.session);
        let all = member.reader.await.unwrap();
        let mut rest = all.as_slice();
        let mut receiver = member.shape.receiver();
        'marks: for mark in &member.marks {
            while receiver.bytes < mark.at {
                let whole = rest.len() >= 19 && rest.len() >= be(&rest[16..18]) as usize;
                if abrupt && !whole {
                    rest = &[];
                    break 'marks;
                }
                let len = be(&rest[16..18]) as usize;
                let frame = take(&mut rest, len);
                strict(&member.shape, frame);
                receiver.apply(frame);
            }
            assert_eq!(receiver.bytes, mark.at);
            same(&mut receiver, mark);
        }
        assert!(rest.is_empty(), "{} octets too many", rest.len());
    }
}

/// `WIRE_SEED` and `WIRE_SEEDS` choose the first seed and how many follow.
fn seeds(default: u64) -> std::ops::Range<u64> {
    let read = |name: &str| std::env::var(name).ok()?.parse::<u64>().ok();
    let first = read("WIRE_SEED").unwrap_or(0);
    first..first + read("WIRE_SEEDS").unwrap_or(default)
}

#[tokio::test]
async fn private_sessions_write_the_table_the_rib_means() {
    let (mut largest, mut refused) = (0, 0);
    for seed in seeds(40) {
        eprintln!("private seed {seed}");
        let (size, count) = private_history(seed).await;
        largest = largest.max(size);
        refused += count;
    }
    eprintln!("largest message {largest}, {refused} routes refused");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grouped_sessions_write_the_table_the_rib_means() {
    for seed in seeds(40) {
        eprintln!("grouped seed {seed}");
        grouped_history(seed).await;
    }
}
