//! Random `FlowSpec` histories through the injection handlers and a real RIB
//! against a small model of the rules each router must hold.
//!
//! Every router applies its session's updates in wire order: markers,
//! withdrawals, announcements. Rules are keyed by their encoded NLRI. At each
//! settle point the router, a session opened just for the comparison, the
//! RIB's record of what it advertised and the per-peer dispositions must all
//! agree with the model.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use super::*;
use rustbgpd_policy::{
    CommunityMatch, Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications,
};
use rustbgpd_rib::update::{
    ExactExportCandidate, ExactExportEncoder, ExactExportError, ExactExportErrorCode,
    ExactExportResult, ExactExportSnapshot, OutboundRouteUpdate,
};
use rustbgpd_rib::{FlowSpecKey, Route};
use rustbgpd_wire::flowspec::{
    VpnFlowSpecRule, decode_flowspec_nlri, try_encode_flowspec_nlri,
    try_encode_vpn_flowspec_nlri_for_afi,
};
use rustbgpd_wire::{Afi, AsPathSegment, GracefulRestartFamily, RouteRefreshSubtype, Safi};
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Family(Afi, Safi);

impl Ord for Family {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.0 as u16, self.1 as u8).cmp(&(other.0 as u16, other.1 as u8))
    }
}

impl PartialOrd for Family {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl From<(Afi, Safi)> for Family {
    fn from((afi, safi): (Afi, Safi)) -> Self {
        Self(afi, safi)
    }
}

const FAMILIES: [Family; 4] = [
    Family(Afi::Ipv4, Safi::FlowSpec),
    Family(Afi::Ipv6, Safi::FlowSpec),
    Family(Afi::Ipv4, Safi::FlowSpecVpn),
    Family(Afi::Ipv6, Safi::FlowSpecVpn),
];
const UNICAST: [Family; 2] = [
    Family(Afi::Ipv4, Safi::Unicast),
    Family(Afi::Ipv6, Safi::Unicast),
];
/// Steers the "deny" and "tag" export policies.
const MARK: u32 = (65000 << 16) | 0x42;
const TAG: u32 = (65000 << 16) | 0x4d;
const NO_EXPORT: u32 = 0xFFFF_FF01;
const NO_ADVERTISE: u32 = 0xFFFF_FF02;
const RULES: usize = 7;
const OWNER: &str = "ctl";

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap()
    }
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

fn nlri(key: &FlowSpecKey) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(rd) = key.rd {
        let rule = VpnFlowSpecRule {
            rd,
            rule: key.rule.clone(),
        };
        try_encode_vpn_flowspec_nlri_for_afi(&[rule], &mut out, key.afi).unwrap();
    } else {
        try_encode_flowspec_nlri(std::slice::from_ref(&key.rule), &mut out, key.afi).unwrap();
        assert_eq!(
            decode_flowspec_nlri(&out, key.afi).unwrap(),
            std::slice::from_ref(&key.rule)
        );
    }
    out
}

/// What a router acts on: standard and extended communities.
#[derive(Clone, PartialEq, Eq)]
struct Payload {
    communities: BTreeSet<u32>,
    extended: BTreeSet<u64>,
}

impl std::fmt::Debug for Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.communities.len() {
            0..4 => write!(f, "{:x?}", self.communities)?,
            n => write!(f, "{n} communities")?,
        }
        write!(f, " {:x?}", self.extended)
    }
}

impl Payload {
    fn of(attributes: &[PathAttribute]) -> Self {
        let mut payload = Self {
            communities: BTreeSet::new(),
            extended: BTreeSet::new(),
        };
        for attribute in attributes {
            match attribute {
                PathAttribute::Communities(list) => payload.communities.extend(list),
                PathAttribute::ExtendedCommunities(list) => {
                    payload
                        .extended
                        .extend(list.iter().map(|community| community.as_u64()));
                }
                _ => {}
            }
        }
        payload
    }
    fn size(&self) -> usize {
        4 * self.communities.len() + 8 * self.extended.len()
    }
}

/// Refuses a rule whose NLRI and communities exceed the router's limit.
#[derive(Clone)]
struct Limited(usize);

impl ExactExportEncoder for Limited {
    fn owner_id(&self) -> u64 {
        1
    }
    fn snapshot(&self) -> Arc<dyn ExactExportSnapshot> {
        Arc::new(self.clone())
    }
}

impl ExactExportSnapshot for Limited {
    fn owner_id(&self) -> u64 {
        1
    }
    fn generation(&self) -> u64 {
        1
    }
    fn probe_announcement(
        &self,
        candidate: ExactExportCandidate<'_>,
    ) -> Result<ExactExportResult, ExactExportError> {
        let encoded_len = match candidate {
            ExactExportCandidate::FlowSpec(route) => {
                nlri(&route.selection_key()).len() + Payload::of(&route.attributes).size()
            }
            _ => 0,
        };
        if encoded_len > self.0 {
            return Err(ExactExportError::new(
                ExactExportErrorCode::MessageTooLong,
                encoded_len,
            ));
        }
        Ok(ExactExportResult {
            encoded_len,
            max_len: self.0,
            generation: 1,
        })
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Rule `n` of `family` in one of two spellings with the same identity.
fn components(family: Family, n: usize, other: bool) -> Vec<proto::FlowSpecComponent> {
    let v6 = family.0 == Afi::Ipv6;
    let part = |kind: u32, text: &str| {
        let prefix = kind <= 2;
        proto::FlowSpecComponent {
            r#type: kind,
            prefix: if prefix { text.into() } else { String::new() },
            value: if prefix { String::new() } else { text.into() },
            offset: 0,
        }
    };
    let pick = |a: &'static str, b: &'static str| if other { b } else { a };
    let (wide, narrow, source) = if v6 {
        (
            pick("2001:db8:1::/48", "2001:0DB8:1:0:77::1/48"),
            pick("2001:db8:1:8::/64", "2001:db8:1:8::9/64"),
            "2001:db8:ffff::/48",
        )
    } else {
        (
            pick("203.0.113.0/24", "203.0.113.77/24"),
            pick("203.0.113.128/25", "203.0.113.200/25"),
            "192.0.2.0/24",
        )
    };
    match n {
        0 => vec![part(1, wide)],
        1 => vec![part(1, wide), part(4, pick("=80", " 80 "))],
        2 => vec![part(1, narrow), part(3, "=17"), part(5, pick("=53", "53"))],
        3 => vec![part(2, source)],
        // Too long for the limited router.
        4 => {
            let ports: Vec<_> = (0..60).map(|port| format!("={}", 1000 + port)).collect();
            vec![part(1, wide), part(4, &ports.join(pick(",", " , ")))]
        }
        5 => vec![part(1, narrow)],
        _ => vec![
            part(1, wide),
            part(6, pick(">=1024 & <=2048", "=>1024&=<2048")),
        ],
    }
}

fn request(
    family: Family,
    n: usize,
    other: bool,
    rate: f32,
    communities: Vec<u32>,
) -> proto::AddFlowSpecRequest {
    use proto::AddressFamily as A;
    let vpn = family.1 == Safi::FlowSpecVpn;
    let afi_safi = match (family.0, vpn) {
        (Afi::Ipv4, false) => A::Ipv4Flowspec,
        (_, false) => A::Ipv6Flowspec,
        (Afi::Ipv4, true) => A::L3vpnIpv4Flowspec,
        (_, true) => A::L3vpnIpv6Flowspec,
    };
    let mut request = proto::AddFlowSpecRequest {
        afi_safi: afi_safi as i32,
        components: components(family, n, other),
        actions: vec![flowspec_rate(rate)],
        communities,
        ..Default::default()
    };
    if vpn {
        request.rd = format!("65000:{}", 1 + n % 2);
        request.route_targets = vec!["65000:100".into()];
    }
    request
}

fn statement(action: PolicyAction) -> PolicyStatement {
    PolicyStatement {
        prefix: None,
        ge: None,
        le: None,
        action,
        match_community: vec![],
        match_as_path: None,
        match_neighbor_set: None,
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
        modifications: RouteModifications::default(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Export {
    All,
    DenyMarked,
    TagMarked,
    /// Denies rules whose destination lies in the IPv4 test prefix.
    DenyV4Destination,
    Nothing,
}

const EXPORTS: [Export; 5] = [
    Export::All,
    Export::DenyMarked,
    Export::TagMarked,
    Export::DenyV4Destination,
    Export::Nothing,
];

impl Export {
    fn chain(self) -> Option<PolicyChain> {
        let marked = vec![CommunityMatch::Standard { value: MARK }];
        let mut default_action = PolicyAction::Permit;
        let mut entries = vec![];
        match self {
            Self::All => return None,
            Self::DenyMarked => entries.push(PolicyStatement {
                match_community: marked,
                ..statement(PolicyAction::Deny)
            }),
            Self::TagMarked => entries.push(PolicyStatement {
                match_community: marked,
                modifications: RouteModifications {
                    communities_add: vec![TAG],
                    ..Default::default()
                },
                ..statement(PolicyAction::Permit)
            }),
            Self::DenyV4Destination => entries.push(PolicyStatement {
                prefix: Some(unicast_prefixes()[1]),
                ge: Some(24),
                le: Some(32),
                ..statement(PolicyAction::Deny)
            }),
            Self::Nothing => default_action = PolicyAction::Deny,
        }
        Some(PolicyChain::new(vec![Policy {
            entries,
            default_action,
        }]))
    }

    fn apply(self, id: &Id, mut payload: Payload) -> Option<Payload> {
        let marked = payload.communities.contains(&MARK);
        match self {
            Self::DenyMarked if marked => return None,
            Self::TagMarked if marked => {
                payload.communities.insert(TAG);
            }
            Self::DenyV4Destination if id.0.0 == Afi::Ipv4 && id.1 != 3 => return None,
            Self::Nothing => return None,
            _ => {}
        }
        Some(payload)
    }
}

/// A rule's identity in the model.
type Id = (Family, usize);

#[derive(Clone)]
struct Received {
    payload: Payload,
    local_pref: u32,
    path_len: usize,
}

/// A router: its session with the daemon and the rules it filters by.
struct Router {
    /// 0..4; a comparison session adds 10.
    index: usize,
    session: u64,
    rx: Option<mpsc::Receiver<OutboundRouteUpdate>>,
    export: Export,
    capacity: usize,
    /// Encoded rule to payload, and whether it was sent since the last
    /// restart or refresh request.
    rules: BTreeMap<(Family, Vec<u8>), (Payload, bool)>,
    ended: BTreeSet<Family>,
}

impl Router {
    fn new(index: usize, export: Export, capacity: usize) -> Self {
        Self {
            index,
            session: 0,
            rx: None,
            export,
            capacity,
            rules: BTreeMap::new(),
            ended: BTreeSet::new(),
        }
    }
    fn kind(&self) -> usize {
        self.index % 10
    }
    fn peer(&self) -> PeerId {
        address(self.index)
    }
    fn ebgp(&self) -> bool {
        self.kind() < 2
    }
    fn families(&self) -> &'static [Family] {
        if self.kind() == 1 {
            &FAMILIES[..2]
        } else {
            &FAMILIES
        }
    }
    fn limit(&self) -> usize {
        if self.kind() == 0 { 120 } else { usize::MAX }
    }
    fn stale(&mut self, family: Family) {
        for ((of, _), (_, sent)) in &mut self.rules {
            *sent &= *of != family;
        }
    }
    fn sweep(&mut self, family: Family) {
        self.rules
            .retain(|(of, _), (_, sent)| *of != family || *sent);
    }
    fn apply(&mut self, update: &OutboundRouteUpdate) {
        for &(afi, safi, marker) in &update.refresh_markers {
            if marker == RouteRefreshSubtype::BoRR {
                self.stale(Family(afi, safi));
            }
        }
        for key in &update.flowspec_withdraw {
            self.rules.remove(&(key.family().into(), nlri(key)));
        }
        for route in &update.flowspec_announce {
            let key = route.selection_key();
            assert!(
                self.families().contains(&key.family().into()),
                "not negotiated"
            );
            self.rules.insert(
                (key.family().into(), nlri(&key)),
                (Payload::of(&route.attributes), true),
            );
        }
        for &family in &update.end_of_rib {
            self.sweep(family.into());
            self.ended.insert(family.into());
        }
        for &(afi, safi, marker) in &update.refresh_markers {
            if marker == RouteRefreshSubtype::EoRR {
                self.sweep(Family(afi, safi));
            }
        }
    }
    fn drain(&mut self, most: usize) -> usize {
        for done in 0..most {
            let Some(update) = self.rx.as_mut().and_then(|rx| rx.try_recv().ok()) else {
                return done;
            };
            self.apply(&update);
        }
        most
    }
}

fn ip(index: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, u8::try_from(index + 1).unwrap())
}

fn address(index: usize) -> PeerId {
    PeerId::from_addr(ip(index).into())
}

/// Routers 2 and 3 share an AS and are internal; 2 is a reflection client.
fn asn(index: usize) -> u32 {
    65001 + u32::try_from(index.min(2)).unwrap()
}

/// Nested prefixes: four IPv4, then four IPv6, each list from short to long.
/// The second and third are the destinations of the test rules.
fn unicast_prefixes() -> Vec<Prefix> {
    let v4 = [(0, 0, 16), (113, 0, 24), (113, 128, 25), (113, 192, 26)]
        .map(|(c, d, len)| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, c, d), len)));
    let v6 = [(0, 0, 32), (1, 0, 48), (1, 8, 64), (1, 8, 80)].map(|(c, d, len)| {
        Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, c, d, 0, 0, 0, 0),
            len,
        ))
    });
    v4.into_iter().chain(v6).collect()
}

fn family_of(prefix: Prefix) -> Family {
    UNICAST[usize::from(matches!(prefix, Prefix::V6(_)))]
}

/// `a` covers `b`: the test prefixes of one family nest.
fn covers(a: Prefix, b: Prefix) -> bool {
    family_of(a) == family_of(b) && a.prefix_len() <= b.prefix_len()
}

fn destination(id: &Id) -> Option<Prefix> {
    let at = match id.1 {
        3 => return None,
        2 | 5 => 2,
        _ => 1,
    };
    Some(unicast_prefixes()[at + if id.0.0 == Afi::Ipv6 { 4 } else { 0 }])
}

struct World {
    svc: InjectionService,
    rib_tx: mpsc::Sender<RibUpdate>,
    _roster: crate::import_roster::ImportRosterPublisher,
    _keep_expiry: oneshot::Sender<()>,
    routers: Vec<Router>,
    /// Payload, and whether the one owner's lease holds it.
    local: BTreeMap<Id, (Payload, bool)>,
    lease: Option<Instant>,
    /// When the RIB gives up waiting for a router that restarts.
    restart: [Option<Instant>; 4],
    received: BTreeMap<(usize, Id), Received>,
    unicast: BTreeSet<(usize, Prefix)>,
    validation: bool,
    /// Selection waits for every peer's End-of-RIB after a restart.
    deferred: bool,
    sessions: u64,
    log: Vec<String>,
    keys: BTreeMap<Id, (Family, Vec<u8>)>,
    compared: usize,
}

impl World {
    async fn start(rng: &mut Rng) -> Self {
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let validation = rng.one_in(2);
        let deferred = rng.one_in(3);
        let mut manager = rustbgpd_rib::RibManager::new(
            rib_rx,
            mpsc::channel(1).1,
            None,
            Some(Ipv4Addr::new(10, 9, 9, 9)),
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        if validation {
            manager = manager.with_flowspec_validation(65000);
        }
        if deferred {
            manager = manager.with_selection_deferral(rustbgpd_rib::SelectionDeferralConfig {
                timeout: Duration::from_secs(50_000),
                waiters: (0..4)
                    .map(|index| rustbgpd_rib::SelectionDeferralWaiterConfig {
                        peer: address(index).into(),
                        families: FAMILIES.iter().map(|of| (of.0, of.1)).collect(),
                    })
                    .collect(),
            });
        }
        let leases = manager.injection_leases();
        tokio::spawn(manager.run());
        let (keep_expiry, cancelled) = oneshot::channel();
        tokio::spawn(Arc::clone(&leases).run_expiry(rib_tx.clone(), cancelled));
        let mut published = crate::import_roster::ImportRosterPublisher::new();
        publish_managed(&mut published, 4);
        let svc = InjectionService::new(rib_tx.clone(), AuthTier::OperatorOnly, leases)
            .with_peer_roster(published.reader());
        let mut keys = BTreeMap::new();
        for family in FAMILIES {
            for n in 0..RULES {
                let [a, b] = [false, true].map(|other| {
                    let rule = request(family, n, other, 0.0, vec![]);
                    nlri(&build_injected_flowspec(rule).unwrap().selection_key())
                });
                assert_eq!(a, b);
                keys.insert((family, n), (family, a));
            }
        }
        let mut world = Self {
            svc,
            rib_tx,
            _roster: published,
            _keep_expiry: keep_expiry,
            routers: Vec::new(),
            local: BTreeMap::new(),
            lease: None,
            restart: [None; 4],
            received: BTreeMap::new(),
            unicast: BTreeSet::new(),
            validation,
            deferred,
            sessions: 0,
            log: vec![format!("validation {validation} deferred {deferred}")],
            keys,
            compared: 0,
        };
        for (index, capacity) in [64, 1, 2, 64].into_iter().enumerate() {
            let mut router = Router::new(index, EXPORTS[rng.below(3)], capacity);
            world.open(&mut router).await;
            world.routers.push(router);
        }
        world
    }

    async fn send(&self, update: RibUpdate) {
        self.rib_tx.send(update).await.unwrap();
    }

    async fn open(&mut self, router: &mut Router) {
        self.sessions += 1;
        router.session = self.sessions;
        let (outbound_tx, rx) = mpsc::channel(router.capacity);
        router.rx = Some(rx);
        router.ended.clear();
        let (peer, session_id) = (router.peer(), router.session);
        self.send(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id,
            encoder: Arc::new(Limited(router.limit())),
        })
        .await;
        self.send(RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 4000,
            peer_gr_families: UNICAST
                .iter()
                .chain(router.families())
                .map(|&Family(afi, safi)| GracefulRestartFamily {
                    afi,
                    safi,
                    forwarding_preserved: true,
                })
                .collect(),
            peer_enhanced_refresh: router.kind() == 2,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        })
        .await;
        self.send(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id,
            peer_asn: asn(router.kind()),
            peer_router_id: ip(router.index),
            outbound_tx,
            export_policy: router.export.chain(),
            sendable_families: router.families().iter().map(|of| (of.0, of.1)).collect(),
            is_ebgp: router.ebgp(),
            route_reflector_client: router.kind() == 2,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await;
    }

    /// Deliver one batch from `source`, its rules as the model holds them.
    async fn receive(
        &self,
        source: usize,
        rules: Vec<Id>,
        gone: Option<Id>,
        routes: Vec<Prefix>,
        lost: Option<Prefix>,
    ) {
        let peer = address(source);
        let origin_type = if source < 2 {
            RouteOrigin::Ebgp
        } else {
            RouteOrigin::Ibgp
        };
        let path = |len: usize| {
            let rest = (1..len).map(|_| 65100);
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(
                    std::iter::once(asn(source)).chain(rest).collect(),
                )],
            })
        };
        let plain =
            |id: Id| build_injected_flowspec(request(id.0, id.1, false, 0.0, vec![])).unwrap();
        let sent = |id: Id| {
            let row = &self.received[&(source, id)];
            let communities = row.payload.communities.iter().copied().collect();
            let extended = row.payload.extended.iter();
            FlowSpecRoute {
                peer,
                origin_type,
                peer_router_id: ip(source),
                attributes: AttrSet::new(vec![
                    PathAttribute::Origin(Origin::Igp),
                    path(row.path_len),
                    PathAttribute::LocalPref(row.local_pref),
                    PathAttribute::Communities(communities),
                    PathAttribute::ExtendedCommunities(
                        extended.map(|&raw| ExtendedCommunity::new(raw)).collect(),
                    ),
                ]),
                ..plain(id)
            }
        };
        let route = |prefix: Prefix| Route {
            prefix,
            peer,
            next_hop: peer.addr(),
            link_local_next_hop: None,
            next_hop_scope: None,
            attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp), path(1)]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type,
            peer_router_id: ip(source),
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        };
        self.send(RibUpdate::RoutesReceived {
            session_id: self.routers[source].session,
            peer,
            announced: routes.into_iter().map(route).collect(),
            withdrawn: lost.map(|prefix| (prefix, 0)).into_iter().collect(),
            flowspec_announced: rules.into_iter().map(sent).collect(),
            flowspec_withdrawn: gone
                .map(|id| plain(id).selection_key())
                .into_iter()
                .collect(),
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await;
    }

    fn up(&self, index: usize) -> bool {
        self.routers[index].rx.is_some()
    }

    /// RFC 9117 on the nested test prefixes: the best longest covering route
    /// must come from the rule's source, and no neighbor of another AS may
    /// announce a more specific one.
    fn feasible(&self, source: usize, id: &Id) -> bool {
        if !self.validation || id.0.1 == Safi::FlowSpecVpn {
            return true;
        }
        let Some(destination) = destination(id) else {
            return false;
        };
        let best = self
            .unicast
            .iter()
            .filter(|(_, prefix)| covers(*prefix, destination))
            .min_by_key(|(peer, prefix)| (u8::MAX - prefix.prefix_len(), *peer));
        best.is_some_and(|(peer, _)| *peer == source)
            && !self.unicast.iter().any(|(peer, prefix)| {
                covers(destination, *prefix) && *prefix != destination && asn(*peer) != asn(source)
            })
    }

    /// The selected rule and its source, `None` for a local one.
    fn best(&self, id: &Id) -> Option<(Option<usize>, Payload)> {
        let local = self
            .local
            .get(id)
            .map(|(payload, _)| ((-100, 0, false, 0), None, payload.clone()));
        let received = self
            .received
            .iter()
            .filter(|((source, of), _)| of == id && !self.deferred && self.feasible(*source, id))
            .map(|(&(source, _), row)| {
                let pref = -i64::from(row.local_pref);
                let rank = (pref, row.path_len, source >= 2, source + 1);
                (rank, Some(source), row.payload.clone())
            });
        let (_, source, payload) = local.into_iter().chain(received).min_by_key(|row| row.0)?;
        Some((source, payload))
    }

    fn expected(&self, router: &Router) -> BTreeMap<(Family, Vec<u8>), Payload> {
        let mut rules = BTreeMap::new();
        for (id, key) in &self.keys {
            let Some((source, payload)) = self.best(id) else {
                continue;
            };
            if !router.families().contains(&id.0)
                || source == Some(router.index)
                || payload.communities.contains(&NO_ADVERTISE)
                || (router.ebgp() && payload.communities.contains(&NO_EXPORT))
                // Router 3 is the only internal router that is no client.
                || (source == Some(3) && router.kind() == 3)
            {
                continue;
            }
            if let Some(payload) = router.export.apply(id, payload)
                && key.1.len() + payload.size() <= router.limit()
            {
                rules.insert(key.clone(), payload);
            }
        }
        rules
    }

    /// Drop the leased rules once their owner's lease is over, and what a
    /// router sent once its restart took too long. Near a deadline, wait until
    /// it is certainly over, and no other one came near meanwhile. `true` if
    /// anything was over.
    async fn expire(&mut self) -> bool {
        let mut over = false;
        loop {
            let soon = Instant::now() + Duration::from_secs(1);
            let due = |deadline: &Option<Instant>| deadline.is_some_and(|at| at <= soon);
            let (lease, restart) = (due(&self.lease), self.restart.each_ref().map(due));
            if !lease && !restart.contains(&true) {
                return over;
            }
            over = true;
            tokio::time::sleep_until(soon + Duration::from_secs(1)).await;
            if lease {
                self.lease = None;
                self.local.retain(|_, (_, leased)| !*leased);
            }
            self.received.retain(|(from, _), _| !restart[*from]);
            self.unicast.retain(|(from, _)| !restart[*from]);
            for index in (0..4).filter(|&index| restart[index]) {
                self.restart[index] = None;
            }
        }
    }

    /// Read every session until nothing more arrives.
    async fn quiesce(&mut self, mut extra: Option<&mut Router>) {
        self.expire().await;
        let mut quiet = 0;
        for _ in 0..4000 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut moved = 0;
            for router in &mut self.routers {
                moved += router.drain(usize::MAX);
            }
            if let Some(router) = extra.as_deref_mut() {
                moved += router.drain(usize::MAX);
            }
            quiet = if moved == 0 { quiet + 1 } else { 0 };
            if quiet >= 30 {
                // A deadline that passed meanwhile takes another round.
                if !self.expire().await {
                    return;
                }
                quiet = 0;
            }
        }
        panic!("updates never stop");
    }

    fn compare(&self, router: &Router, what: &str) {
        let who = format!("{what} {} ({:?})", router.index, router.export);
        let expected = self.expected(router);
        // During the restart wait no End-of-RIB comes, so the router still
        // has rules of its previous session that nobody sends any more.
        let held: BTreeMap<_, _> = router
            .rules
            .iter()
            .filter(|(key, (_, sent))| !self.deferred || *sent || expected.contains_key(*key))
            .map(|(key, (payload, _))| (key.clone(), payload.clone()))
            .collect();
        assert_eq!(held, expected, "{who}");
        // During the restart wait a refresh request is answered after it.
        assert!(
            self.deferred || router.rules.values().all(|(_, sent)| *sent),
            "{who}: rules not sent again after a restart or refresh: {:?}",
            router.rules
        );
        assert!(
            self.deferred
                || router
                    .families()
                    .iter()
                    .all(|family| router.ended.contains(family)),
            "{who}: End-of-RIB only for {:?}",
            router.ended
        );
    }

    async fn settle(&mut self, rng: &mut Rng) {
        self.quiesce(None).await;
        self.compared += 1;
        for router in self.routers.iter().filter(|router| router.rx.is_some()) {
            self.compare(router, "router");
            let (reply, rows) = oneshot::channel();
            self.send(RibUpdate::QueryAdvertisedFlowSpecRoutes {
                peer: router.peer(),
                filter: None,
                reply,
            })
            .await;
            let recorded: BTreeMap<_, _> = rows
                .await
                .unwrap()
                .routes
                .iter()
                .map(|route| {
                    let key = route.selection_key();
                    (
                        (key.family().into(), nlri(&key)),
                        Payload::of(&route.attributes),
                    )
                })
                .collect();
            assert_eq!(recorded, self.expected(router), "recorded {}", router.index);
        }
        self.local_rules().await;
        self.dispositions(rng).await;
        // A session of the same kind as a router, which originated nothing.
        let like = rng.below(4);
        let mut fresh = Router::new(like + 10, self.routers[like].export, 64);
        self.open(&mut fresh).await;
        self.quiesce(Some(&mut fresh)).await;
        self.compare(&fresh, "fresh session");
        self.send(RibUpdate::PeerDown {
            peer: fresh.peer(),
            session_id: fresh.session,
        })
        .await;
    }

    /// The RIB holds exactly the local rules of the model, also those that no
    /// router gets, each with its payload and owner.
    async fn local_rules(&self) {
        let (reply, rows) = oneshot::channel();
        self.send(RibUpdate::QueryReceivedFlowSpecRoutes {
            peer: PeerId::LOCAL,
            filter: None,
            reply,
        })
        .await;
        let rows = rows.await.unwrap().routes;
        let listed = rows.iter().map(|row| {
            let key = row.route.selection_key();
            let owner = row.injection.as_ref().map(|tag| tag.owner.to_string());
            let payload = Payload::of(&row.route.attributes);
            ((key.family().into(), nlri(&key)), (payload, owner))
        });
        let expected = self.local.iter().map(|(id, (payload, leased))| {
            let owner = leased.then(|| OWNER.to_string());
            (self.keys[id].clone(), (payload.clone(), owner))
        });
        same_rules(listed.collect(), &expected.collect()).unwrap();
    }

    /// The disposition of one local rule toward every router.
    async fn dispositions(&self, rng: &mut Rng) {
        let at = rng.below(self.local.len().max(1));
        let Some(&id) = self.local.keys().nth(at) else {
            return;
        };
        let wanted = request(id.0, id.1, true, 0.0, vec![]);
        let listed = self
            .svc
            .list_flow_spec_export_dispositions(Request::new(
                proto::ListFlowSpecExportDispositionsRequest {
                    afi_safi: wanted.afi_safi,
                    components: wanted.components,
                    rd: wanted.rd,
                    page_size: 100,
                    include_configured: true,
                    ..Default::default()
                },
            ))
            .await
            .unwrap()
            .into_inner();
        let selected = self.best(&id).unwrap().0.is_none();
        for router in &self.routers {
            let address = router.peer().to_string();
            let mut rows = listed.peers.iter();
            let row = rows.find(|row| row.peer_address == address).unwrap();
            let expected = if router.rx.is_none() {
                proto::PathExportDisposition::NotEstablished
            } else if selected && self.expected(router).contains_key(&self.keys[&id]) {
                proto::PathExportDisposition::Committed
            } else {
                proto::PathExportDisposition::Withheld
            };
            assert_eq!(row.disposition, expected as i32, "{id:?}: {row:?}");
        }
    }

    async fn add(&mut self, rng: &mut Rng) {
        use proto::FlowSpecInjectOutcome as Outcome;
        let id = (FAMILIES[rng.below(4)], rng.below(RULES));
        let rate = [0.0, 1000.0, 5000.0][rng.below(3)];
        let rule = request(id.0, id.1, rng.one_in(2), rate, random_communities(rng));
        let payload = Payload::of(&build_injected_flowspec(rule.clone()).unwrap().attributes);
        let held = self.local.get(&id).cloned();
        let leased = rng.one_in(3);
        let seconds = 5 + u32::try_from(rng.below(56)).unwrap();
        // The answer is lost: the request may have reached the RIB or not.
        let lost = rng.one_in(6);
        self.log.push(format!(
            "add {id:?} {payload:?} leased {leased} {seconds} lost {lost}"
        ));
        let call = || async {
            if leased {
                let lease = proto::InjectionLease {
                    owner: OWNER.into(),
                    lease_seconds: seconds,
                };
                self.svc
                    .add_leased_flow_spec(Request::new(proto::AddLeasedFlowSpecRequest {
                        rule: Some(rule.clone()),
                        lease: Some(lease),
                    }))
                    .await
                    .map(|reply| reply.into_inner().result.unwrap().outcome())
            } else {
                self.svc
                    .add_flow_spec(Request::new(rule.clone()))
                    .await
                    .map(|reply| reply.into_inner().outcome())
            }
        };
        if lost {
            tokio::select! {
                biased;
                _ = call() => {}
                () = tokio::task::yield_now() => {}
            }
        }
        let result = call().await;
        if held.as_ref().is_some_and(|(_, by)| *by != leased) {
            assert_eq!(result.unwrap_err().code(), tonic::Code::FailedPrecondition);
            return;
        }
        let expected = match &held {
            None => Outcome::Created,
            Some((old, _)) if *old == payload => Outcome::Unchanged,
            Some(_) => Outcome::Replaced,
        };
        let outcome = result.unwrap();
        assert!(
            outcome == expected || (lost && outcome == Outcome::Unchanged),
            "{outcome:?} instead of {expected:?}"
        );
        if leased {
            let until = Instant::now() + Duration::from_secs(seconds.into());
            self.lease = Some(self.lease.map_or(until, |old| old.max(until)));
        }
        self.local.insert(id, (payload, leased));
    }

    async fn delete(&mut self, rng: &mut Rng) {
        use proto::FlowSpecDeleteOutcome as Outcome;
        let id = if self.local.is_empty() || rng.one_in(4) {
            (FAMILIES[rng.below(4)], rng.below(RULES))
        } else {
            *self.local.keys().nth(rng.below(self.local.len())).unwrap()
        };
        let (allow_missing, by_owner) = (rng.one_in(2), rng.one_in(2));
        let wanted = request(id.0, id.1, rng.one_in(2), 0.0, vec![]);
        self.log.push(format!("delete {id:?} owner {by_owner}"));
        let result = self
            .svc
            .delete_flow_spec(Request::new(proto::DeleteFlowSpecRequest {
                afi_safi: wanted.afi_safi,
                components: wanted.components,
                rd: wanted.rd,
                allow_missing,
                owner: if by_owner {
                    OWNER.into()
                } else {
                    String::new()
                },
                override_owner: false,
            }))
            .await
            .map(|reply| reply.into_inner().outcome());
        match self.local.get(&id) {
            None if allow_missing => assert_eq!(result.unwrap(), Outcome::NotPresent),
            None => assert_eq!(result.unwrap_err().code(), tonic::Code::NotFound),
            Some((_, leased)) if *leased != by_owner => {
                assert_eq!(result.unwrap_err().code(), tonic::Code::FailedPrecondition);
            }
            Some(_) => {
                assert_eq!(result.unwrap(), Outcome::Deleted);
                self.local.remove(&id);
            }
        }
    }

    /// Forget a random part of what `source` sent in `families`; returns the
    /// rest, which it sends again.
    fn keep_some(
        &mut self,
        rng: &mut Rng,
        source: usize,
        families: &[Family],
    ) -> (Vec<Id>, Vec<Prefix>) {
        let (mut rules, mut routes) = (vec![], vec![]);
        // Without End-of-RIB nothing tells that a rule is gone.
        let deferred = self.deferred;
        self.received.retain(|(from, id), _| {
            if *from != source || !families.contains(&id.0) {
                return true;
            }
            let keep = deferred || !rng.one_in(3);
            rules.extend(keep.then_some(*id));
            keep
        });
        self.unicast.retain(|(from, prefix)| {
            if *from != source || !families.contains(&family_of(*prefix)) {
                return true;
            }
            let keep = deferred || !rng.one_in(3);
            routes.extend(keep.then_some(*prefix));
            keep
        });
        (rules, routes)
    }

    async fn end_of_rib(&self, source: usize) {
        let families = self.routers[source].families();
        for &Family(afi, safi) in UNICAST.iter().chain(families) {
            self.send(RibUpdate::EndOfRib {
                peer: address(source),
                session_id: self.routers[source].session,
                afi,
                safi,
            })
            .await;
        }
    }

    async fn rule_from_peer(&mut self, rng: &mut Rng) {
        let source = rng.below(4);
        let families = self.routers[source].families();
        let id = (families[rng.below(families.len())], rng.below(RULES));
        if !self.up(source) {
            return;
        }
        if rng.one_in(3) {
            self.log.push(format!("peer {source} withdraws {id:?}"));
            self.received.remove(&(source, id));
            self.receive(source, vec![], Some(id), vec![], None).await;
            return;
        }
        let rate = flowspec_rate([0.0, 1000.0][rng.below(2)]);
        let row = Received {
            payload: Payload {
                communities: random_communities(rng).into_iter().collect(),
                extended: BTreeSet::from([flowspec_action_to_ec(&rate, 0).unwrap().as_u64()]),
            },
            local_pref: [100, 200][rng.below(2)],
            path_len: 1 + rng.below(2),
        };
        self.log.push(format!(
            "peer {source} sends {id:?} {:?} pref {} path {}",
            row.payload, row.local_pref, row.path_len
        ));
        self.received.insert((source, id), row);
        self.receive(source, vec![id], None, vec![], None).await;
    }

    async fn route_from_peer(&mut self, rng: &mut Rng) {
        let source = rng.below(4);
        let prefix = unicast_prefixes()[rng.below(8)];
        if !self.up(source) {
            return;
        }
        let added = self.unicast.insert((source, prefix));
        self.log
            .push(format!("peer {source} route {prefix} added {added}"));
        if added {
            self.receive(source, vec![], None, vec![prefix], None).await;
        } else {
            self.unicast.remove(&(source, prefix));
            self.receive(source, vec![], None, vec![], Some(prefix))
                .await;
        }
    }

    async fn session(&mut self, rng: &mut Rng, which: Option<usize>) {
        let index = which.unwrap_or_else(|| rng.below(4));
        let (peer, session_id) = (address(index), self.routers[index].session);
        let all: Vec<Family> = UNICAST.iter().chain(&FAMILIES).copied().collect();
        if !self.up(index) {
            self.log.push(format!("peer {index} up"));
            self.restart[index] = None;
            let (rules, prefixes) = self.keep_some(rng, index, &all);
            let mut router = self.routers.remove(index);
            self.open(&mut router).await;
            self.routers.insert(index, router);
            if rng.one_in(2) {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            self.receive(index, rules, None, prefixes, None).await;
            if !self.deferred {
                self.end_of_rib(index).await;
            }
            return;
        }
        let graceful = rng.one_in(2);
        // The restart wait of a family ends with the last session that has
        // it. Router 1 lacks the VPN families: keep them all in one state.
        let others = (0..4).filter(|&other| other != index && self.up(other));
        let others: Vec<usize> = others.collect();
        if self.deferred && others == [1] {
            return;
        }
        self.deferred &= !others.is_empty();
        self.log
            .push(format!("peer {index} down graceful {graceful}"));
        self.routers[index].rx = None;
        if graceful {
            let restart_time = [12, 4000][rng.below(2)];
            self.restart[index] = Some(Instant::now() + Duration::from_secs(restart_time.into()));
            for family in FAMILIES {
                self.routers[index].stale(family);
            }
            self.send(RibUpdate::PeerGracefulRestart {
                peer,
                session_id,
                restart_time,
                stale_routes_time: 4000,
                gr_families: all.iter().map(|of| (of.0, of.1)).collect(),
                peer_notification_gr: false,
                peer_llgr_capable: false,
                peer_llgr_families: vec![],
                llgr_stale_time: 0,
            })
            .await;
        } else {
            self.routers[index].rules.clear();
            self.received.retain(|(from, _), _| *from != index);
            self.unicast.retain(|(from, _)| *from != index);
            self.send(RibUpdate::PeerDown { peer, session_id }).await;
        }
    }

    async fn refresh(&mut self, rng: &mut Rng) {
        let index = rng.below(4);
        let families = self.routers[index].families();
        let family @ Family(afi, safi) = families[rng.below(families.len())];
        let (peer, session_id) = (address(index), self.routers[index].session);
        if !self.up(index) {
            return;
        }
        if rng.one_in(2) {
            self.log.push(format!("peer {index} asks for {family:?}"));
            self.routers[index].stale(family);
            self.send(RibUpdate::RouteRefreshRequest {
                peer,
                session_id,
                afi,
                safi,
                queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            })
            .await;
        } else if index == 2 && !self.deferred {
            // Only router 2 negotiated enhanced refresh.
            self.log.push(format!("peer {index} resends {family:?}"));
            self.send(RibUpdate::BeginRouteRefresh {
                peer,
                session_id,
                afi,
                safi,
            })
            .await;
            let (rules, routes) = self.keep_some(rng, index, &[family]);
            self.receive(index, rules, None, routes, None).await;
            self.send(RibUpdate::EndRouteRefresh {
                peer,
                session_id,
                afi,
                safi,
            })
            .await;
        }
    }

    async fn reload(&mut self, rng: &mut Rng) {
        let index = rng.below(4);
        let export = EXPORTS[rng.below(EXPORTS.len())];
        self.log.push(format!("peer {index} policy {export:?}"));
        self.routers[index].export = export;
        if !self.up(index) {
            return;
        }
        let (reply, done) = oneshot::channel();
        self.send(RibUpdate::ReplacePeerExportPolicy {
            peer: address(index),
            expected_registration: None,
            export_policy: export.chain(),
            reply,
        })
        .await;
        done.await.unwrap().unwrap();
    }

    async fn step(&mut self, rng: &mut Rng) {
        self.expire().await;
        match rng.below(20) {
            0..=3 => self.add(rng).await,
            4..=6 => self.delete(rng).await,
            7..=9 => self.rule_from_peer(rng).await,
            10 | 11 => self.route_from_peer(rng).await,
            12 | 13 => self.reload(rng).await,
            14 | 15 => self.refresh(rng).await,
            16 => {
                let index = rng.below(4);
                self.routers[index].drain(1);
            }
            17 => {
                let wait = Duration::from_millis([1, 200, 9000][rng.below(3)]);
                self.log.push(format!("wait {wait:?}"));
                tokio::time::sleep(wait).await;
            }
            _ => self.session(rng, None).await,
        }
    }
}

/// Family and NLRI of a rule.
type RuleKey = (Family, Vec<u8>);
/// Payload and owner of a local rule.
type RuleState = (Payload, Option<String>);

/// Whether `listed` names every expected rule once, and nothing else.
fn same_rules(
    listed: Vec<(RuleKey, RuleState)>,
    expected: &BTreeMap<RuleKey, RuleState>,
) -> Result<(), String> {
    let count = listed.len();
    let held: BTreeMap<_, _> = listed.into_iter().collect();
    if held != *expected {
        return Err(format!("local rules {held:?}, expected {expected:?}"));
    }
    if count != held.len() {
        return Err(format!("a local rule is listed twice: {held:?}"));
    }
    Ok(())
}

fn random_communities(rng: &mut Rng) -> Vec<u32> {
    match rng.below(8) {
        0 | 1 => vec![MARK],
        2 => vec![NO_EXPORT],
        3 => vec![NO_ADVERTISE],
        // Too long for the limited router beside any rule.
        4 => (0..40).map(|low| (65010 << 16) | low).collect(),
        _ => vec![],
    }
}

thread_local! {
    static STEPS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

async fn history(seed: u64) -> usize {
    let mut rng = Rng(seed);
    let mut world = World::start(&mut rng).await;
    let release = rng.below(30);
    for step in 0..60 {
        if world.deferred && step >= release {
            world.log.push("End-of-RIB from every peer".into());
            for index in 0..4 {
                if !world.up(index) {
                    world.session(&mut rng, Some(index)).await;
                }
                world.end_of_rib(index).await;
            }
            world.deferred = false;
        }
        world.step(&mut rng).await;
        STEPS.with(|steps| steps.borrow_mut().clone_from(&world.log));
        // At least once amid every history.
        if rng.one_in(8) || step == 30 {
            world.log.push("settle".into());
            world.settle(&mut rng).await;
        }
    }
    world.settle(&mut rng).await;
    world.compared
}

#[test]
fn a_wrong_list_of_local_rules_is_found() {
    let rule = |nlri: u8, community, owner: Option<&str>| {
        let payload = Payload::of(&[PathAttribute::Communities(vec![community])]);
        let key = (family_of(unicast_prefixes()[0]), vec![nlri]);
        (key, (payload, owner.map(str::to_string)))
    };
    let (leased, plain) = (rule(1, 7, Some(OWNER)), rule(2, 7, None));
    let expected = BTreeMap::from([leased.clone(), plain.clone()]);
    let check = |second: &[(RuleKey, RuleState)]| {
        let listed = [std::slice::from_ref(&leased), second].concat();
        same_rules(listed, &expected)
    };
    assert_eq!(check(std::slice::from_ref(&plain)), Ok(()));
    for (wrong, second) in [
        ("missing", vec![]),
        ("twice", vec![plain.clone(), plain.clone()]),
        ("unknown", vec![plain.clone(), rule(3, 7, None)]),
        ("payload", vec![rule(2, 8, None)]),
        ("owner", vec![rule(2, 7, Some(OWNER))]),
    ] {
        assert!(check(&second).is_err(), "{wrong}");
    }
}

/// A lease that comes near its end while the model waits for the end of a
/// restart is over too.
#[tokio::test(start_paused = true)]
async fn a_deadline_near_the_end_of_another_wait_is_over_too() {
    let mut world = World::start(&mut Rng(1)).await;
    let id = (FAMILIES[0], 0);
    let rule = build_injected_flowspec(request(id.0, id.1, false, 0.0, vec![])).unwrap();
    world
        .local
        .insert(id, (Payload::of(&rule.attributes), true));
    world.restart[0] = Some(Instant::now() + Duration::from_millis(500));
    world.lease = Some(Instant::now() + Duration::from_millis(1500));
    assert!(world.expire().await);
    assert!(world.local.is_empty() && world.lease.is_none());
}

/// `FLOWSPEC_HISTORIES` sets how many histories run, `FLOWSPEC_SEED` the
/// first and `FLOWSPEC_FAILURES` how many failures to print before stopping.
#[test]
fn random_flowspec_histories_leave_every_router_with_the_model_rules() {
    let read = |name: &str, default: u64| {
        std::env::var(name).map_or(default, |text| text.parse().unwrap())
    };
    let (first, count) = (read("FLOWSPEC_SEED", 1), read("FLOWSPEC_HISTORIES", 40));
    let (mut failures, mut compared) = (0, 0);
    for seed in first..first + count {
        let run = std::panic::catch_unwind(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap()
                .block_on(history(seed))
        });
        if let Ok(settled) = run {
            compared += settled;
            continue;
        }
        failures += 1;
        STEPS.with(|steps| {
            eprintln!(
                "seed {seed} failed after\n  {}",
                steps.borrow().join("\n  ")
            );
        });
        if failures == read("FLOWSPEC_FAILURES", 1) {
            break;
        }
    }
    assert_eq!(failures, 0, "histories failed");
    assert!(compared > usize::try_from(count).unwrap());
}
