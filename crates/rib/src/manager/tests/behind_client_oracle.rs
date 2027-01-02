//! Random histories of clients that fall behind.
//!
//! A client whose writer is full misses withdrawals. The RIB then owes them,
//! and every event that replaces or completes the pending resync must pay
//! them. Each history runs one real actor under a paused clock, with four
//! clients whose bounded queues are read only now and then, while routes,
//! policies, groups, limits and sessions change around them.
//!
//! Once all is quiet, each client's table, built only from the envelopes it
//! read, must equal what the same client gets on a new session with an empty
//! table. An operator's refresh also takes away a row that the RIB does not
//! know about from a client with Enhanced Route Refresh. No envelope may
//! withdraw a key it also announces, or name one key twice. A withdrawal of a
//! key the client never held is allowed: the RIB sends those when it lacks a
//! complete record of the client's table.
//!
//! The stalled-receiver oracle compares every step with a client that never
//! falls behind, and rejects such surplus withdrawals; this one covers the
//! configurations and events where they are allowed.
//!
//! `BEHIND_CLIENT_SEEDS=FIRST..END` selects the seeds and
//! `BEHIND_CLIENT_THREADS` the worker count. A failure is shrunk by deleting
//! operations and printed with its configuration.
//!
//! [`small_pages`] runs the same harness with pages of eight routes.
//!
//! Not modeled: graceful restart, ORF, BGP-LS, received Add-Path and
//! next-hop resolution. A client under an outbound limit may keep any
//! allowed prefixes, so only their number and values are checked.
//!
//! The RIB sends a table in pages only from 1,025 routes. One history in
//! [`PAGED_EVERY`] therefore adds a source of [`FILLER`] routes that never
//! change, and starts one of the four paged sends ([`PAGED_SENDS`]) before it
//! changes other routes. In the rest every table goes out in one turn.

use std::collections::VecDeque;

use rustbgpd_policy::{
    NeighborSetMatch, Policy, PolicyAction, PolicyChain, RouteModifications, sets::PrefixSetEntry,
};
use rustbgpd_wire::RouteRefreshSubtype;

use super::update_groups::deny_statement;
use super::*;
use crate::update::{
    OutboundPrefixLimitConfig, OutboundPrefixLimitPair, OutboundRouteUpdate,
    PeerExportPolicyReplacement,
};

mod contract_pairs;
mod families;
mod limited;
mod own;
mod restart_histories;
mod small_pages;
mod sole_first;
mod wide;

const RS_ASN: u32 = 65_000;
/// Peers `0..CLIENTS` are the clients; the last two only supply routes.
const CLIENTS: usize = 4;
/// The client whose first session starts as the daemon's only neighbor.
const SOLE_FIRST: usize = 0;
/// The neighbor whose live session joins the sole first one.
const SOLE_SECOND: usize = 1;
const PEERS: usize = 6;
const PREFIXES: u8 = 64;
/// Distinct keys of every family other than IPv4 unicast.
const FEW: u8 = 4;
const TICK: Duration = Duration::from_millis(1010);
const QUIET_ROUNDS: usize = 3;
const MAX_ROUNDS: usize = 256;
/// Several of these fail when a forced refresh or a regroup drops the
/// withdrawals of routes that RFC 7947 control hides.
const DEFAULT_SEEDS: u64 = 500;
const PAGED_EVERY: u64 = 6;
/// More than one page, and enough for the threshold of the paged sends.
const FILLER: u16 = 1100;
/// The peer that supplies them.
const FILLER_PEER: usize = PEERS;
/// The work counters of a paged initial replay, forced refresh and dirty
/// resync of a group member, and of an Add-Path client's paged first table.
const PAGED_SENDS: [&str; 4] = [
    "paged_initial_replays",
    "paged_forced_refreshes",
    "paged_dirty_resyncs",
    "paged_first_tables",
];

/// splitmix64.
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % bound
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.index(from.len())]
    }

    fn byte(&mut self, bound: u8) -> u8 {
        u8::try_from(self.below(u64::from(bound))).unwrap()
    }

    fn index(&mut self, bound: usize) -> usize {
        usize::try_from(self.below(bound as u64)).unwrap()
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fam {
    V4,
    V6,
    Vpn,
    Labeled,
    FlowSpec,
    Evpn,
    Rtc,
}

impl Fam {
    const ALL: [Self; 7] = [
        Self::V4,
        Self::V6,
        Self::Vpn,
        Self::Labeled,
        Self::FlowSpec,
        Self::Evpn,
        Self::Rtc,
    ];

    fn afi_safi(self) -> (Afi, Safi) {
        match self {
            Self::V4 => (Afi::Ipv4, Safi::Unicast),
            Self::V6 => (Afi::Ipv6, Safi::Unicast),
            Self::Vpn => (Afi::Ipv4, Safi::MplsVpn),
            Self::Labeled => (Afi::Ipv4, Safi::LabeledUnicast),
            Self::FlowSpec => (Afi::Ipv4, Safi::FlowSpec),
            Self::Evpn => (Afi::L2Vpn, Safi::Evpn),
            Self::Rtc => (Afi::Ipv4, Safi::RtConstrain),
        }
    }

    fn of(family: (Afi, Safi)) -> Self {
        Self::ALL
            .into_iter()
            .find(|fam| fam.afi_safi() == family)
            .expect("a modeled family")
    }

    fn keys(self) -> u8 {
        if self == Self::V4 { PREFIXES } else { FEW }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an independent input of the registration"
)]
struct Client {
    capacity: usize,
    rs: bool,
    per_client_best: bool,
    /// Zero sends one path.
    add_path: u32,
    enhanced: bool,
    /// Bit set of [`Fam::ALL`] it negotiated; IPv4 unicast is always on.
    families: u8,
    /// IPv6 unicast is negotiated but not sent until [`Op::Unlock`].
    withheld: bool,
    /// Routes are ranked by the cost from one node of the topology.
    orr: bool,
    policy: u8,
    limit: u8,
    conditional: bool,
    role: Option<rustbgpd_wire::BgpRole>,
}

impl Client {
    fn families(&self) -> Vec<Fam> {
        Fam::ALL
            .into_iter()
            .enumerate()
            .filter(|(bit, _)| self.families & (1 << bit) != 0)
            .map(|(_, fam)| fam)
            .collect()
    }
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches of one generated history"
)]
#[derive(Clone, Copy, Debug)]
struct Config {
    clients: [Client; CLIENTS],
    ibgp: bool,
    /// Bit set of the peers that start as non-clients of the iBGP reflector.
    non_clients: u8,
    small_pages: bool,
    /// Bytes for records of what a behind client holds; `None` is the
    /// daemon's own limit.
    proof_limit: Option<usize>,
    /// Table size from which first group builds and registrations are paced;
    /// `None` keeps the daemon's own thresholds. The paged sends also need
    /// more than 1,024 routes, whatever this says.
    paced_from: Option<usize>,
    /// Whether [`FILLER_PEER`] supplies its routes.
    filler: bool,
    /// The first client's first session has `sole_neighbor` set and starts
    /// before the other clients.
    sole_client: Option<usize>,
    /// The first client's later sessions have it too: the same session task
    /// dials again and keeps its answer.
    sole_again: bool,
    credit: Option<usize>,
    settle_ms: u64,
    contract: Option<contract_pairs::Pair>,
    limited: limited::Setup,
}

/// What a route carries besides its key: a preference and who may not see it.
type Body = (u8, u8);

#[derive(Clone, Debug)]
enum Op {
    /// One UPDATE that announces and withdraws key ranges.
    Update {
        peer: usize,
        fam: Fam,
        announce: (u8, u8),
        body: Body,
        withdraw: (u8, u8),
    },
    Down(usize),
    /// A new session; ends the current one first.
    Up(usize),
    /// Read some envelopes, or all of them.
    Read(usize, Option<u8>),
    Tick,
    /// Wait for the actor to finish the operations sent so far.
    Sync,
    Refresh(usize),
    /// `rbgp neighbor ADDRESS refresh-out`.
    Command(usize),
    RouteRefresh(usize, Fam),
    Policy(usize, u8),
    /// One reload that gives every live client the same policy.
    Reload(u8),
    Slow(usize, bool),
    Condition(bool),
    /// A reload supplies the next hop for withheld IPv6 routes.
    Unlock(usize),
    /// The cost to the first of the two sources: near or far.
    Topology(bool),
    Attach(usize, bool),
    Limit(usize, u8),
    /// Settle, then check that the sole first session is still private.
    SoleCheck,
    Paged(small_pages::Op),
    Own(own::Op),
}

fn addr(peer: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 77, 0, u8::try_from(peer).unwrap() + 1)
}

fn id(peer: usize) -> PeerId {
    peer_v4(addr(peer))
}

fn asn(peer: usize) -> u32 {
    64_600 + u32::try_from(peer).unwrap()
}

fn v4(index: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(10, 200, index, 0), 24)
}

fn v6(index: u8) -> Prefix {
    Prefix::V6(Ipv6Prefix::new(
        Ipv6Addr::new(0x2001, 0xdb8, u16::from(index), 0, 0, 0, 0, 0),
        48,
    ))
}

/// The prefix whose presence opens the conditional advertisement.
fn condition() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 251), 32)
}

/// The node of the topology that ranks routes for a client with `orr`.
fn vantage() -> IpAddr {
    use crate::orr::fixtures::{A, X};
    IpAddr::V4(Ipv4Addr::new(10, 0, A, X))
}

fn range((first, count): (u8, u8), keys: u8) -> impl Iterator<Item = u8> {
    (0..count.min(keys)).map(move |n| (first + n) % keys)
}

fn attributes(config: &Config, peer: usize, (pref, hide): Body) -> Vec<PathAttribute> {
    if wide::on() {
        return wide::attributes(config, peer, (pref, hide));
    }
    let path = if config.ibgp {
        vec![]
    } else {
        vec![AsPathSegment::AsSequence(vec![asn(peer)])]
    };
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: path }),
        PathAttribute::LocalPref(100 * (u32::from(pref) + 1)),
        PathAttribute::ExtendedCommunities(vec![rt(u16::from(pref))]),
    ];
    // `0:ASN` hides the route from one client, `0:RS_ASN` from all of them.
    let hidden: Vec<u32> = (0..=CLIENTS)
        .filter(|bit| hide & (1 << bit) != 0)
        .map(|bit| if bit == CLIENTS { RS_ASN } else { asn(bit) })
        .collect();
    if hide & small_pages::ONLY_TO_CUSTOMER != 0 {
        attributes.push(PathAttribute::OnlyToCustomer(asn(peer)));
    }
    if !hidden.is_empty() {
        attributes.push(PathAttribute::Communities(hidden));
    }
    attributes
}

/// One received UPDATE for one family.
#[expect(clippy::too_many_lines, reason = "one arm per family")]
fn update(
    config: &Config,
    peer: usize,
    session_id: u64,
    fam: Fam,
    announce: &[(u8, Body)],
    withdraw: &[u8],
) -> RibUpdate {
    macro_rules! finish {
        ($row:expr, $body:expr) => {{
            let mut row = $row;
            row.attributes = if wide::on() && !config.ibgp {
                AttrSet::from_route_server_client(attributes(config, peer, $body))
            } else {
                AttrSet::new(attributes(config, peer, $body))
            };
            row.origin_type = if !wide::external(config, peer) {
                crate::route::RouteOrigin::Ibgp
            } else {
                crate::route::RouteOrigin::Ebgp
            };
            row
        }};
    }
    macro_rules! rows {
        ($make:expr) => {
            rows!($make, |row, _index, _body| row)
        };
        ($make:expr, |$row:ident, $index:ident, $body:ident| $transform:expr) => {
            announce
                .iter()
                .map(|&(i, b)| {
                    let $row = finish!($make(i, b), b);
                    let $index = i;
                    let $body = b;
                    $transform
                })
                .collect::<Vec<_>>()
        };
    }
    let source = addr(peer);
    let unicast = |prefix| {
        let mut row = make_route_with_lp(v4(0), source, 100);
        row.prefix = prefix;
        row.peer_router_id = if wide::on() {
            wide::router(peer)
        } else {
            session_router_id(IpAddr::V4(source))
        };
        if matches!(prefix, Prefix::V6(_)) {
            row.next_hop = IpAddr::V6(source.to_ipv6_mapped());
        }
        row
    };
    let rule = |index| {
        let mut row = make_flowspec_route(source);
        row.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
            rustbgpd_wire::FlowSpecPrefix::V4(v4(index)),
        )];
        row
    };
    // One key per tag, whoever announces it.
    let imet = |index: u8| {
        let mut row = make_evpn_imet(addr(PEERS), u32::from(index));
        row.peer = id(peer);
        row.next_hop = IpAddr::V4(source);
        row.peer_router_id = source;
        row
    };
    let label = |(pref, _): Body| 100 + u32::from(pref);
    let mut message = lifecycle::test_session_routes_received(id(peer), session_id, vec![]);
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        flowspec_announced,
        flowspec_withdrawn,
        evpn_announced,
        evpn_withdrawn,
        ..
    } = &mut message
    else {
        unreachable!()
    };
    match fam {
        Fam::V4 | Fam::V6 => {
            let prefix = |index| match fam {
                Fam::V4 => Prefix::V4(v4(wide::key(index).0)),
                _ => v6(index),
            };
            let path = |index| {
                if fam == Fam::V4 {
                    wide::key(index).1
                } else {
                    0
                }
            };
            *announced = rows!(|index, _| {
                let mut row = unicast(prefix(index));
                row.path_id = path(index);
                row
            });
            *withdrawn = withdraw
                .iter()
                .map(|&index| (prefix(index), path(index)))
                .collect();
        }
        Fam::FlowSpec => {
            *flowspec_announced = rows!(|index, _| rule(index));
            *flowspec_withdrawn = withdraw
                .iter()
                .map(|&index| rule(index).selection_key())
                .collect();
        }
        Fam::Evpn => {
            *evpn_announced = rows!(|index, _| imet(index));
            *evpn_withdrawn = withdraw.iter().map(|&index| imet(index).key()).collect();
        }
        Fam::Vpn => {
            return RibUpdate::VpnRoutesReceived {
                peer: id(peer),
                session_id,
                announced: rows!(
                    |index, body| make_vpn_rib_route(source, index, label(body), 100),
                    |row, index, body| wide::vpn_row(row, index, body)
                ),
                withdrawn: withdraw
                    .iter()
                    .map(|&index| make_vpn_rib_route(source, index, 100, 100).key())
                    .collect(),
            };
        }
        Fam::Labeled => {
            return RibUpdate::LabeledRoutesReceived {
                peer: id(peer),
                session_id,
                announced: rows!(|index, body| {
                    make_labeled_rib_route(source, index, label(body), 100)
                }),
                withdrawn: withdraw
                    .iter()
                    .map(|&index| make_labeled_rib_route(source, index, 100, 100).key())
                    .collect(),
            };
        }
        Fam::Rtc => {
            let interest = |index: u8| make_rtc_rib_route(source, u16::from(index), 100);
            return RibUpdate::RtcRoutesReceived {
                peer: id(peer),
                session_id,
                announced: rows!(|index, _| interest(index)),
                withdrawn: withdraw
                    .iter()
                    .map(|&index| interest(index).key())
                    .collect(),
            };
        }
    }
    message
}

const POLICIES: u8 = 6;

fn policy(variant: u8) -> Option<PolicyChain> {
    let chain = |entries, default_action| {
        Some(PolicyChain::new(vec![Policy {
            entries,
            default_action,
        }]))
    };
    let modify = |modifications| {
        let mut statement = deny_statement(v4(0));
        statement.prefix = None;
        statement.action = PolicyAction::Permit;
        statement.modifications = modifications;
        vec![statement]
    };
    match variant {
        90 | 91 => Some(contract_pairs::validation_policy(variant == 91)),
        0 => None,
        1 => chain(vec![], PolicyAction::Deny),
        2 => chain(
            (0..PREFIXES)
                .step_by(2)
                .map(|index| deny_statement(v4(index)))
                .collect(),
            PolicyAction::Permit,
        ),
        3 => chain(
            modify(RouteModifications {
                communities_add: vec![0xfde9_0007],
                ..Default::default()
            }),
            PolicyAction::Deny,
        ),
        // Without the control communities the shared row no longer shows
        // which clients they hide it from.
        4 => chain(
            modify(RouteModifications {
                communities_remove: (0..CLIENTS).map(asn).collect(),
                ..Default::default()
            }),
            PolicyAction::Deny,
        ),
        wide::CHECKED | wide::CHECKED_PRIVATE => {
            Some(wide::validation_policy(variant == wide::CHECKED_PRIVATE))
        }
        wide::LIMITED => Some(wide::limited_policy()),
        small_pages::LISTED => Some(small_pages::listed_chain()),
        // Depends on the client, so it cannot share a group.
        _ => {
            let mut statement = deny_statement(v4(0));
            statement.match_neighbor_set = Some(
                NeighborSetMatch {
                    addresses: vec![],
                    remote_asns: vec![asn(0)],
                    peer_groups: vec![],
                }
                .into(),
            );
            chain(vec![statement], PolicyAction::Permit)
        }
    }
}

fn conditional_set(
    attached: [bool; CLIENTS],
    settle_ms: u64,
) -> crate::ConditionalAdvertisementSet {
    let name: Arc<str> = Arc::from("gate");
    let mut statements: Vec<_> = (0..PREFIXES / 2)
        .map(|index| deny_statement(v4(index)))
        .collect();
    for statement in &mut statements {
        statement.action = PolicyAction::Permit;
    }
    crate::ConditionalAdvertisementSet {
        definitions: vec![crate::ConditionalAdvertisement {
            name: name.clone(),
            advertise_policy: PolicyChain::new(vec![Policy {
                entries: statements,
                default_action: PolicyAction::Deny,
            }]),
            advertise_if: crate::ConditionalAdvertiseIf::Present,
            condition_prefixes: vec![PrefixSetEntry::exact(Prefix::V4(condition()))],
            condition_policy: None,
            settle_time: Duration::from_millis(settle_ms),
            retiring: false,
        }],
        attachments: (0..CLIENTS)
            .filter(|&client| attached[client])
            .map(|client| (IpAddr::V4(addr(client)).into(), vec![name.clone()]))
            .collect(),
    }
}

/// A family, its key rendered once, and the path ID.
type Key = (Fam, String, u32);
type Table = BTreeMap<Key, String>;

/// A row that only the client knows about ([`Link::plant`]).
const UNSENT: &str = "unsent";

/// One session and the table its peer built from the envelopes it read.
struct Link {
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    session_id: u64,
    enhanced: bool,
    held: Table,
    /// The families whose End-of-RIB has not arrived.
    joining: BTreeSet<Fam>,
    /// Every filler route is due before IPv4's End-of-RIB: no policy or limit
    /// kept one back.
    filler_due: bool,
    /// The most IPv4 prefixes it may hold. Amid its first table the client can
    /// grow past a new limit before that is active. The RIB then holds back
    /// further prefixes: the allowance is what the client had, less every
    /// withdrawal, down to the limit.
    allowance: usize,
    /// The outbound limit, or `usize::MAX`.
    limit: usize,
    /// New limits, each with the envelopes that were unread when it came.
    new_limits: VecDeque<(usize, usize)>,
    /// It held more than a new limit once.
    outgrown: bool,
    /// Keys an open RFC 7313 refresh window has not replaced yet.
    unreplaced: BTreeMap<Fam, BTreeSet<Key>>,
    watch: limited::Watch,
}

fn unicast_key(prefix: Prefix, path_id: u32) -> Key {
    let fam = match prefix {
        Prefix::V4(_) => Fam::V4,
        Prefix::V6(_) => Fam::V6,
    };
    (fam, prefix.to_string(), path_id)
}

/// An envelope's withdrawn keys and announced rows.
fn rows(update: &OutboundRouteUpdate) -> (Vec<Key>, Vec<(Key, String)>) {
    let mut withdrawn: Vec<Key> = update
        .unicast_withdrawals()
        .map(|&(prefix, path_id)| unicast_key(prefix, path_id))
        .collect();
    let mut announced = Vec::new();
    // Most rows share the attributes of the row before.
    let mut last: Option<(&Arc<AttrSet>, String)> = None;
    for (i, row) in update.announce.iter().enumerate() {
        if update.announces(i) {
            let next_hop = update.next_hop_override.get(i).cloned().flatten();
            let attributes = match last.take() {
                Some((set, text)) if *set == row.attributes => text,
                _ => format!("{:?}", row.attributes.to_vec()),
            };
            announced.push((
                unicast_key(row.prefix, row.path_id),
                format!("{} {} {attributes} {next_hop:?}", row.peer, row.next_hop),
            ));
            last = Some((&row.attributes, attributes));
        }
    }
    macro_rules! family {
        ($fam:expr, $announce:ident, $withdraw:ident, |$row:ident| $key:expr, $extra:expr) => {
            withdrawn.extend(
                update
                    .$withdraw
                    .iter()
                    .map(|key| ($fam, format!("{key:?}"), 0)),
            );
            announced.extend(update.$announce.iter().map(|$row| {
                let attributes = $row.attributes.to_vec();
                (
                    ($fam, format!("{:?}", $key), 0),
                    format!("{} {attributes:?} {:?}", $row.peer, $extra),
                )
            }));
        };
    }
    family!(
        Fam::Vpn,
        vpn_announce,
        vpn_withdraw,
        |row| row.key(),
        (row.next_hop, &row.nlri.labels)
    );
    family!(
        Fam::Labeled,
        labeled_announce,
        labeled_withdraw,
        |row| row.key(),
        (row.next_hop, &row.nlri.labels)
    );
    family!(
        Fam::FlowSpec,
        flowspec_announce,
        flowspec_withdraw,
        |row| row.selection_key(),
        ()
    );
    family!(
        Fam::Evpn,
        evpn_announce,
        evpn_withdraw,
        |row| row.key(),
        row.next_hop
    );
    family!(
        Fam::Rtc,
        rtc_announce,
        rtc_withdraw,
        |row| row.key(),
        row.next_hop
    );
    (withdrawn, announced)
}

impl Link {
    /// Read up to `limit` envelopes and return how many there were.
    fn read(&mut self, limit: Option<u8>) -> Result<usize, String> {
        let mut read = 0;
        while limit.is_none_or(|limit| read < usize::from(limit)) {
            let Ok(update) = self.rx.try_recv() else {
                break;
            };
            read += 1;
            self.apply(&update)?;
        }
        Ok(read)
    }

    fn marked(&self, update: &OutboundRouteUpdate, kind: RouteRefreshSubtype) -> Vec<Fam> {
        update
            .refresh_markers
            .iter()
            // Transport drops the markers toward an RFC 2918 peer.
            .filter(|marker| self.enhanced && marker.2 == kind)
            .map(|&(afi, safi, _)| Fam::of((afi, safi)))
            .collect()
    }

    /// Hold a row in each family that the RIB did not send. Only a refresh
    /// with markers takes it away.
    fn plant(&mut self, families: Vec<Fam>) {
        if self.enhanced {
            // A family whose filter has not come yet is left out of the answer.
            // So is one whose first request the RIB holds back in a restart
            // hold, which the client cannot tell before End-of-RIB.
            let waits =
                |fam| self.watch.waits(fam) || (self.watch.on() && self.joining.contains(&fam));
            let families = families.into_iter().filter(|&fam| !waits(fam));
            let rows = families.map(|fam| (fam, UNSENT.into(), 0));
            self.held.extend(rows.map(|key| (key, String::new())));
        }
    }

    fn apply(&mut self, update: &OutboundRouteUpdate) -> Result<(), String> {
        for fam in self.marked(update, RouteRefreshSubtype::BoRR) {
            if self.joining.contains(&fam) {
                return Err(format!("begin: a {fam:?} refresh before End-of-RIB"));
            }
            let keys = self.held.keys().filter(|key| key.0 == fam);
            let keys = keys.cloned().collect();
            self.unreplaced.insert(fam, keys);
        }
        let (withdrawn, announced) = rows(update);
        // A forced replay owes a row to both its pages and the change log, so an
        // envelope may announce it twice, but only with the same content.
        let mut named = BTreeMap::new();
        let gone = withdrawn.iter().map(|key| (key, None));
        for (key, value) in gone.chain(announced.iter().map(|(key, value)| (key, Some(value)))) {
            if let Some(first) = named.insert(key, value)
                && (first.is_none() || first != value)
            {
                return Err(format!(
                    "conflict: one envelope names {key:?} twice: {first:?}, {value:?}"
                ));
            }
        }
        for key in &withdrawn {
            self.held.remove(key);
        }
        self.lower_allowance();
        let keys: Vec<Key> = if self.watch.on() {
            self.watch.lower_allowance(&self.held);
            announced.iter().map(|row| row.0.clone()).collect()
        } else {
            Vec::new()
        };
        for (key, value) in announced {
            if let Some(keys) = self.unreplaced.get_mut(&key.0) {
                keys.remove(&key);
            }
            self.held.insert(key, value);
        }
        let count = self.ipv4_prefixes();
        if count > self.allowance {
            let (limit, allowance) = (self.limit, self.allowance);
            return Err(format!(
                "limit: {count} prefixes, {allowance} allowed under {limit}"
            ));
        }
        for &family in &update.end_of_rib {
            let joined = self.joining.remove(&Fam::of(family));
            if joined && family == Fam::V4.afi_safi() && self.filler_due {
                let filler = |key: &&Key| {
                    key.0 == Fam::V4 && key.1.starts_with("10.2") && !key.1.starts_with("10.200.")
                };
                let held = self.held.keys().filter(filler).count();
                if held != usize::from(FILLER) {
                    return Err(format!("order: End-of-RIB behind {held} filler routes"));
                }
            }
        }
        for fam in self.marked(update, RouteRefreshSubtype::EoRR) {
            for key in self.unreplaced.remove(&fam).unwrap_or_default() {
                self.held.remove(&key);
            }
        }
        self.lower_allowance();
        for (unread, _) in &mut self.new_limits {
            *unread -= 1;
        }
        self.start_limits();
        if self.watch.on() {
            self.watch.read(&self.held, &keys)?;
        }
        Ok(())
    }

    /// Distinct IPv4 prefixes, counted only for a client under a limit.
    fn ipv4_prefixes(&self) -> usize {
        if self.allowance == usize::MAX {
            return 0;
        }
        let keys = self.held.keys().filter(|key| key.0 == Fam::V4);
        let keys = keys.filter(|key| key.1 != UNSENT);
        keys.map(|key| &key.1).collect::<BTreeSet<_>>().len()
    }

    fn lower_allowance(&mut self) {
        if self.allowance > self.limit {
            self.allowance = self.ipv4_prefixes().clamp(self.limit, self.allowance);
        }
    }

    /// `unread` as for [`new_limit_from`].
    fn set_limit(&mut self, unread: [usize; 2], limit: u8) {
        let limit = most(limit);
        let old = self.new_limits.back().map_or(self.limit, |last| last.1);
        self.new_limits
            .push_back((new_limit_from(old, limit, unread), limit));
        self.start_limits();
    }

    fn start_limits(&mut self) {
        while let Some((_, limit)) = self.new_limits.pop_front_if(|(unread, _)| *unread == 0) {
            self.limit = limit;
            // Count under any limit: the client may have had none so far.
            self.allowance = 0;
            self.allowance = self.ipv4_prefixes().max(limit);
            self.outgrown |= self.allowance > limit;
        }
    }
}

/// How many unread envelopes come before the first one under a new limit.
/// `unread` counts them ahead of the request and behind its answer. The RIB
/// can send a page after the first count and ahead of the activation, or after
/// the activation and ahead of the second count. Nothing tells the two apart,
/// so a page between the counts may use the larger limit.
fn new_limit_from(old: usize, new: usize, [before, after]: [usize; 2]) -> usize {
    if new > old { before } else { after }
}

/// Zero is no limit.
fn most(limit: u8) -> usize {
    match limit {
        0 => usize::MAX,
        limit => usize::from(limit),
    }
}

/// Each key's paths. RFC 7911 path IDs are opaque, so they do not compare.
fn paths(table: &Table) -> BTreeMap<(Fam, &str), Vec<&str>> {
    let mut paths = BTreeMap::<_, Vec<_>>::new();
    for ((fam, key, _), value) in table {
        paths
            .entry((*fam, key.as_str()))
            .or_default()
            .push(value.as_str());
    }
    for values in paths.values_mut() {
        values.sort_unstable();
    }
    paths
}

struct Reload {
    policy: u8,
    pending: Vec<PeerId>,
    cost: Option<crate::update::PacedMemberCost>,
}

struct Harness {
    config: Config,
    tx: mpsc::Sender<RibUpdate>,
    actor: tokio::task::JoinHandle<()>,
    sessions: Vec<Option<Link>>,
    next_session: u64,
    routes: [BTreeMap<(Fam, u8), Body>; PEERS + 1],
    policies: [u8; CLIENTS],
    limits: [u8; CLIENTS],
    limits6: [u8; CLIENTS],
    /// What each client filters, by family.
    filters: [[limited::Filter; 2]; CLIENTS],
    non_clients: u8,
    attached: [bool; CLIENTS],
    withheld: [bool; CLIENTS],
    condition: bool,
    txn: u64,
    /// Sources whose session ended with their routes retained.
    restarted: BTreeSet<usize>,
    /// Until then the routes of a source that is away count as fresh ones.
    fresh_until: Option<tokio::time::Instant>,
    reload: Option<Reload>,
    /// The final sessions have room for everything.
    unbounded: bool,
    /// Operations on a client that was behind.
    behind: usize,
    /// Operations on a client whose table was going out in pages.
    paging: usize,
    /// Ended sessions that held more than a new outbound limit.
    outgrown: usize,
    own: own::State,
    /// The session that started as the sole first session.
    sole_session: Option<u64>,
}

impl Harness {
    async fn new(config: Config) -> Self {
        let (tx, rx) = mpsc::channel(512);
        let cluster = config.ibgp.then_some(Ipv4Addr::new(192, 0, 2, 1));
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, cluster, BgpMetrics::new());
        if let Some(pair) = config.contract {
            manager = contract_pairs::configure(manager, pair);
        }
        manager = wide::configure(&config, manager);
        // The outcome must not depend on the host's speed.
        manager.flush_poll_budget = Duration::MAX;
        manager.outbound_row_credit_override = config.credit;
        if let Some(limit) = config.proof_limit {
            manager.pending_group_admitted.set_test_daemon_limit(limit);
        }
        if let Some(rows) = config.paced_from {
            manager.first_group_build_min_routes = rows;
            manager.initial_dump_defer_min_routes = rows;
            manager.initial_member_replays.min_routes = Some(rows);
        }
        if config.small_pages {
            small_pages::prepare(&mut manager);
            // One turn joins the pages of a first table.
            if wide::on() && config.credit != Some(16) {
                manager.flush_poll_budget = Duration::from_mins(1);
            }
        }
        let wide = wide::on() && !config.limited.stop;
        let recorder = manager.metrics.rib_actor_slice_recorder();
        let suspended = Arc::clone(&manager.actor_suspended);
        let actor = tokio::spawn(async move {
            if wide {
                let manager = crate::manager::slice_timing::TimedActor::new(
                    manager.run_actor(),
                    recorder,
                    suspended,
                )
                .await;
                wide::leftovers(&manager);
            } else {
                Box::pin(manager.run()).await;
            }
        });
        let mut harness = Self {
            config,
            tx,
            actor,
            sessions: (0..=FILLER_PEER).map(|_| None).collect(),
            next_session: 1,
            routes: Default::default(),
            policies: config.clients.map(|client| client.policy),
            limits: config.clients.map(|client| client.limit),
            limits6: config.limited.limits6,
            filters: Default::default(),
            non_clients: config.non_clients,
            attached: config.clients.map(|client| client.conditional),
            withheld: config.clients.map(|client| client.withheld),
            condition: false,
            txn: 0,
            restarted: BTreeSet::new(),
            fresh_until: None,
            reload: None,
            unbounded: false,
            behind: 0,
            paging: 0,
            outgrown: 0,
            own: own::State::default(),
            sole_session: None,
        };
        harness.start_own().await;
        harness.install_limits(None).await.expect("no session yet");
        harness.install_conditions().await;
        if config.filler {
            harness.up(FILLER_PEER).await;
            harness.fill().await;
        }
        for peer in (0..PEERS).rev() {
            if peer < CLIENTS && config.sole_client.is_some_and(|first| peer != first) {
                continue;
            }
            harness.up(peer).await;
        }
        harness
    }

    async fn send(&self, update: RibUpdate) {
        self.tx.send(update).await.expect("RIB actor alive");
    }

    async fn ask<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> RibUpdate) -> T {
        let (reply, response) = oneshot::channel();
        self.send(command(reply)).await;
        response.await.expect("RIB actor alive")
    }

    async fn sync(&self) {
        // Any query will do. This one costs a copy of every route.
        if self.config.filler {
            self.dirty(0).await;
            return;
        }
        self.ask(|reply| RibUpdate::QueryBestRoutes {
            deadline: full_snapshot_query_deadline(),
            reply,
        })
        .await;
    }

    /// Install the limits, of which `client` has a new one. Returns whether
    /// the RIB accepted them; it refuses to go below a client's usage. The
    /// daemon saves its configuration ahead of the activation, so more of a
    /// table can go out in between.
    async fn install_limits(&mut self, client: Option<usize>) -> Result<bool, String> {
        self.txn += 1;
        let txn = self.txn;
        let limited = (0..CLIENTS).filter(|&client| self.limits[client] != 0);
        let neighbors = limited.map(|client| {
            let limits = OutboundPrefixLimitPair {
                ipv4: std::num::NonZeroU32::new(u32::from(self.limits[client])),
                ipv6: None,
            };
            (id(client).endpoint().expect("a live peer"), limits)
        });
        let config = OutboundPrefixLimitConfig {
            neighbors: neighbors.collect(),
            ..Default::default()
        };
        let both = self.config.limited.limits(self.limits, self.limits6);
        let config = both.unwrap_or(config);
        let prepared = self
            .ask(|reply| RibUpdate::PrepareOutboundPrefixLimits { txn, config, reply })
            .await;
        if prepared.is_err() {
            return Ok(false);
        }
        if let Some(client) = client {
            for _ in 0..4 {
                let Some(session) = &mut self.sessions[client] else {
                    break;
                };
                if !session.joining.contains(&Fam::V4) {
                    break;
                }
                session.read(Some(1))?;
                self.tick().await?;
            }
        }
        let unread = client.and_then(|client| self.sessions[client].as_ref());
        let before = unread.map_or(0, |session| session.rx.len());
        let applied = self
            .ask(|reply| RibUpdate::ApplyOutboundPrefixLimits {
                txn,
                activate: true,
                reply,
            })
            .await;
        if applied.is_err() {
            return Ok(false);
        }
        if let Some(client) = client
            && let Some(session) = &mut self.sessions[client]
        {
            session.set_limit([before, session.rx.len()], self.limits[client]);
        }
        Ok(true)
    }

    async fn install_conditions(&self) {
        let mut set = conditional_set(self.attached, self.config.settle_ms);
        self.config.limited.conditions(&mut set);
        self.ask(|reply| RibUpdate::InstallConditionalAdvertisements {
            set,
            prior_gates: BTreeMap::new(),
            swapping_datasets: vec![],
            reply,
        })
        .await;
    }

    async fn down(&mut self, peer: usize) {
        // The dying session discards its queue.
        if let Some(session) = self.sessions[peer].take() {
            self.outgrown += usize::from(session.outgrown);
            self.send(RibUpdate::PeerDown {
                peer: id(peer),
                session_id: session.session_id,
            })
            .await;
        }
    }

    #[expect(clippy::too_many_lines, reason = "one linear registration")]
    async fn up(&mut self, peer: usize) {
        self.down(peer).await;
        self.restarted.remove(&peer);
        let session_id = self.next_session;
        self.next_session += 1;
        let is_sole = self.config.sole_client == Some(peer)
            && (self.sole_session.is_none() || self.config.sole_again);
        if is_sole {
            self.sole_session = Some(session_id);
        }
        let client = self.config.clients.get(peer).copied();
        let families = client.map_or_else(|| Fam::ALL.to_vec(), |client| client.families());
        let enhanced = client.is_some_and(|client| client.enhanced);
        let capacity = match client {
            Some(client) if !self.unbounded => client.capacity,
            _ => 4096,
        };
        let withheld = client.is_some() && self.withheld[peer] && families.contains(&Fam::V6);
        let sendable = families.iter().filter(|&&fam| !withheld || fam != Fam::V6);
        let (tx, rx) = mpsc::channel(capacity);
        let mut up = lifecycle::test_peer_up(id(peer), session_id, tx);
        let RibUpdate::PeerUp {
            peer_asn,
            peer_router_id,
            export_policy,
            sendable_families,
            is_ebgp,
            route_reflector_client,
            sole_neighbor,
            per_client_best,
            add_path_send_families,
            orr_vantage,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *peer_asn = if self.config.ibgp { RS_ASN } else { asn(peer) };
        *peer_router_id = addr(peer);
        *sendable_families = sendable.clone().map(|fam| fam.afi_safi()).collect();
        *is_ebgp = !self.config.ibgp;
        *route_reflector_client = self.config.ibgp && self.non_clients & (1 << peer) == 0;
        *sole_neighbor = is_sole;
        if let Some(client) = client {
            *export_policy = policy(self.policies[peer]);
            *per_client_best = client.per_client_best;
            *orr_vantage = client.orr.then(vantage);
            if client.add_path != 0 {
                let unicast = sendable.filter(|fam| matches!(fam, Fam::V4 | Fam::V6));
                *add_path_send_families =
                    add_path_limits(unicast.map(|fam| fam.afi_safi()), client.add_path);
            }
        }
        for mut update in reconnect_registration(id(peer), session_id, up) {
            if self.config.small_pages && client.is_none() {
                small_pages::keep_routes_across_a_restart(&mut update);
            }
            if let Some(pair) = self.config.contract {
                contract_pairs::add_session_options(pair, peer, &mut update);
            }
            wide::registration(&self.config, peer, &mut update);
            self.config.limited.registration(peer, &mut update);
            match &mut update {
                RibUpdate::SetPeerExportContext { local_role, .. } => {
                    *local_role = client.and_then(|client| client.role);
                }
                RibUpdate::SetPeerRsControl { rs_control_asn, .. } => {
                    *rs_control_asn = client.is_some_and(|client| client.rs).then_some(RS_ASN);
                }
                RibUpdate::SetPeerGracefulRestartContext {
                    peer_enhanced_refresh,
                    ..
                } => *peer_enhanced_refresh = enhanced,
                RibUpdate::SetPeerWithheldFamilies { families, .. } if !withheld => {
                    families.clear();
                }
                _ => {}
            }
            self.send(update).await;
        }
        let limit = client.map_or(usize::MAX, |_| most(self.limits[peer]));
        self.sessions[peer] = Some(Link {
            rx,
            session_id,
            enhanced,
            held: Table::new(),
            joining: families.iter().copied().collect(),
            filler_due: client.is_some()
                && self.config.filler
                && self.policies[peer] != 1
                && self.limits[peer] == 0,
            allowance: limit,
            limit,
            new_limits: VecDeque::new(),
            outgrown: false,
            unreplaced: BTreeMap::new(),
            watch: limited::Watch::default(),
        });
        let mut tables = BTreeMap::<Fam, Vec<(u8, Body)>>::new();
        for (&(fam, index), &body) in &self.routes[peer] {
            tables.entry(fam).or_default().push((index, body));
        }
        for (fam, table) in tables {
            self.send(update(&self.config, peer, session_id, fam, &table, &[]))
                .await;
        }
        for fam in families {
            if wide::withholds(&self.config, peer, session_id)
                || self
                    .config
                    .contract
                    .is_some_and(|pair| pair.withholds_v4_eor(peer, fam))
            {
                continue;
            }
            let (afi, safi) = fam.afi_safi();
            self.send(RibUpdate::EndOfRib {
                peer: id(peer),
                session_id,
                afi,
                safi,
            })
            .await;
        }
        self.registered(peer).await;
        self.limited_registered(peer).await;
        if peer == PEERS - 1 {
            self.set_condition(self.condition).await;
        }
    }

    async fn fill(&self) {
        let source = addr(FILLER_PEER);
        let attributes = AttrSet::new(attributes(&self.config, FILLER_PEER, (0, 0)));
        let rows = (0..FILLER).map(|index| {
            let [high, low] = index.to_be_bytes();
            let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 201 + high, low, 0), 24);
            let mut row = make_route_with_lp(prefix, source, 100);
            row.attributes = attributes.clone();
            row
        });
        let session = self.sessions[FILLER_PEER].as_ref().expect("the filler");
        self.send(lifecycle::test_session_routes_received(
            id(FILLER_PEER),
            session.session_id,
            rows.collect(),
        ))
        .await;
        self.topology(true).await;
        self.sync().await;
    }

    /// Links from the vantage to each source: one of cost 10 to the second,
    /// and a cheaper or a dearer one to the first.
    async fn topology(&self, near: bool) {
        use crate::orr::fixtures::{A, X, Y, link_route, v4_interface, v4_neighbor};
        let speaker = if wide::on() { CLIENTS + 1 } else { FILLER_PEER };
        let Some(session) = &self.sessions[speaker] else {
            return;
        };
        let links = [
            (X, CLIENTS, if near { 1 } else { 100 }),
            (Y, CLIENTS + 1, 10),
        ];
        self.send(RibUpdate::BgpLsRoutesReceived {
            session_id: session.session_id,
            peer: id(speaker),
            announced: links
                .map(|(remote, source, cost)| {
                    let interface = v4_interface(Ipv4Addr::new(10, 0, A, remote));
                    let neighbor = v4_neighbor(addr(source));
                    link_route(addr(speaker), A, remote, Some(cost), &[interface, neighbor])
                })
                .into(),
            withdrawn: vec![],
        })
        .await;
    }

    /// The last source supplies the condition's prefix.
    async fn set_condition(&mut self, present: bool) {
        self.condition = present;
        let Some(session) = &self.sessions[PEERS - 1] else {
            return;
        };
        let mut row = make_route_with_lp(condition(), addr(PEERS - 1), 100);
        row.attributes = AttrSet::new(attributes(&self.config, PEERS - 1, (0, 0)));
        let rows = if present { vec![row] } else { vec![] };
        let mut update =
            lifecycle::test_session_routes_received(id(PEERS - 1), session.session_id, rows);
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update
            && !present
        {
            withdrawn.push((Prefix::V4(condition()), 0));
        }
        self.send(update).await;
    }

    async fn reload_step(&mut self) {
        let Some(reload) = self.reload.take() else {
            return;
        };
        let replacements = replacements(&reload.pending, reload.policy);
        let outcome = self
            .ask(|reply| RibUpdate::ApplyPacedExportPolicies {
                replacements,
                cost: reload.cost,
                reply,
            })
            .await
            .expect("a paced policy command applies");
        if !outcome.pending.is_empty() {
            self.reload = Some(Reload {
                pending: outcome.pending,
                cost: outcome.cost,
                ..reload
            });
        }
    }

    /// The peer manager runs one configuration change at a time.
    async fn finish_reload(&mut self) {
        while self.reload.is_some() {
            self.reload_step().await;
        }
    }

    async fn receive(
        &mut self,
        peer: usize,
        fam: Fam,
        announce: (u8, u8),
        body: Body,
        withdraw: (u8, u8),
    ) {
        let Some(session) = &self.sessions[peer] else {
            return;
        };
        let client = self.config.clients.get(peer);
        if client.is_some_and(|client| !client.families().contains(&fam)) {
            return;
        }
        let announced: Vec<_> = range(announce, fam.keys())
            .map(|index| (index, body))
            .collect();
        let withdrawn: Vec<_> = range(withdraw, fam.keys())
            .filter(|index| !announced.iter().any(|row| row.0 == *index))
            .filter(|index| self.routes[peer].contains_key(&(fam, *index)))
            .collect();
        if announced.is_empty() && withdrawn.is_empty() {
            return;
        }
        let session_id = session.session_id;
        let message = update(&self.config, peer, session_id, fam, &announced, &withdrawn);
        for index in withdrawn {
            self.routes[peer].remove(&(fam, index));
        }
        for (index, body) in announced {
            self.routes[peer].insert((fam, index), body);
        }
        self.send(message).await;
    }

    #[expect(clippy::too_many_lines, reason = "one match arm per operation")]
    async fn apply(&mut self, op: &Op) -> Result<(), String> {
        if let Op::Refresh(client)
        | Op::Command(client)
        | Op::RouteRefresh(client, _)
        | Op::Policy(client, _)
        | Op::Slow(client, _)
        | Op::Attach(client, _)
        | Op::Unlock(client)
        | Op::Limit(client, _) = *op
        {
            if self.sessions[client].is_none() {
                return Ok(());
            }
            self.behind += usize::from(self.dirty(client).await);
            if self.config.filler {
                self.paging += usize::from(self.owed(client).await.paged);
            }
        }
        match *op {
            Op::Update {
                peer,
                fam,
                announce,
                body,
                withdraw,
            } => self.receive(peer, fam, announce, body, withdraw).await,
            Op::Down(peer) => self.down(peer).await,
            Op::Up(peer) => self.up(peer).await,
            Op::Read(client, limit) => {
                if let Some(session) = &mut self.sessions[client] {
                    session.read(limit)?;
                }
            }
            Op::Tick => {
                self.reload_step().await;
                self.tick().await?;
            }
            Op::Sync => self.sync().await,
            Op::Paged(small_pages::Op::Limited(op)) => self.apply_limited(op).await?,
            Op::Paged(op) => self.apply_paged(op).await,
            Op::Own(op) => self.apply_own(op).await,
            Op::Refresh(client) => {
                let _ = self
                    .ask(|reply| RibUpdate::RefreshPeerOutbound {
                        peer: id(client),
                        reply,
                        done: None,
                    })
                    .await;
            }
            Op::Command(client) => {
                let peer = id(client);
                let accepted = self
                    .ask(|reply| RibUpdate::OperatorRefreshOutbound { peer, reply })
                    .await;
                // Refused while the registration waits. The client has not
                // read the answer yet.
                if accepted.is_ok() {
                    let session = self.sessions[client].as_mut().expect("a live client");
                    session.plant(self.config.clients[client].families());
                }
            }
            Op::RouteRefresh(client, fam) => {
                let session = self.sessions[client].as_mut().expect("a live client");
                if self.config.clients[client].families().contains(&fam) {
                    session.watch.refreshed(fam, session.rx.len());
                    let session_id = session.session_id;
                    let (afi, safi) = fam.afi_safi();
                    self.send(RibUpdate::RouteRefreshRequest {
                        peer: id(client),
                        session_id,
                        afi,
                        safi,
                        queued: Arc::default(),
                    })
                    .await;
                }
            }
            Op::Policy(client, variant) => {
                self.finish_reload().await;
                self.policies[client] = variant;
                self.hide_filler(client, variant == 1);
                let replaced = self
                    .ask(|reply| RibUpdate::ReplacePeerExportPolicy {
                        peer: id(client),
                        expected_registration: None,
                        export_policy: policy(variant),
                        reply,
                    })
                    .await;
                // A registration that still waits takes the recorded policy.
                assert!(matches!(
                    replaced,
                    Ok(()) | Err(crate::update::RibCommandError::NotFound(_))
                ));
            }
            Op::Reload(variant) => {
                self.finish_reload().await;
                self.policies = [variant; CLIENTS];
                let live: Vec<_> = (0..CLIENTS)
                    .filter(|&client| self.sessions[client].is_some())
                    .map(id)
                    .collect();
                if live.is_empty() {
                    return Ok(());
                }
                for client in 0..CLIENTS {
                    self.hide_filler(client, variant == 1);
                }
                let replacements = replacements(&live, variant);
                let pending = self
                    .ask(
                        |reply| RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                            replacements,
                            reply,
                        },
                    )
                    .await
                    .expect("live peers take the reload");
                if !pending.is_empty() {
                    self.reload = Some(Reload {
                        policy: variant,
                        pending,
                        cost: None,
                    });
                }
            }
            Op::Slow(client, slow) => {
                let session = self.sessions[client].as_ref().expect("a live client");
                self.send(RibUpdate::PeerSlowState {
                    peer: id(client),
                    session_id: session.session_id,
                    slow,
                })
                .await;
            }
            Op::Condition(present) => self.set_condition(present).await,
            Op::Unlock(client) => {
                let config = self.config.clients[client];
                if config.families().contains(&Fam::V6)
                    && std::mem::take(&mut self.withheld[client])
                {
                    let session = self.sessions[client].as_mut().expect("a live client");
                    session.joining.insert(Fam::V6);
                    let session_id = session.session_id;
                    self.send(RibUpdate::PeerFamilySendable {
                        peer: id(client),
                        session_id,
                        family: Fam::V6.afi_safi(),
                        add_path_send_limit: (config.add_path != 0).then_some(config.add_path),
                    })
                    .await;
                }
            }
            Op::Topology(near) => self.topology(near).await,
            Op::Attach(client, attached) => {
                self.finish_reload().await;
                self.attached[client] = attached;
                self.install_conditions().await;
            }
            Op::Limit(client, limit) => {
                self.finish_reload().await;
                let previous = std::mem::replace(&mut self.limits[client], limit);
                self.hide_filler(client, true);
                if !self.install_limits(Some(client)).await? {
                    self.limits[client] = previous;
                }
            }
            Op::SoleCheck => {
                // A client that never asked for a filtered family waits for it.
                self.ask_for_the_rest().await;
                self.settle().await?;
                self.check_sole().await?;
            }
        }
        Ok(())
    }

    fn hide_filler(&mut self, client: usize, hidden: bool) {
        if let Some(session) = &mut self.sessions[client] {
            session.filler_due &= !hidden;
        }
    }

    async fn dirty(&self, peer: usize) -> bool {
        self.ask(|reply| RibUpdate::TestQueryPeerOutboundDirty {
            peer: id(peer),
            reply,
        })
        .await
    }

    async fn owed(&self, peer: usize) -> crate::update::OutboundOwed {
        self.ask(|reply| RibUpdate::TestQueryPeerOutboundOwed {
            peer: id(peer),
            reply,
        })
        .await
    }

    /// Pass one resync interval. The sources always keep up.
    async fn tick(&mut self) -> Result<(), String> {
        tokio::time::advance(TICK).await;
        if self.config.small_pages {
            // One page goes out on each turn of the actor.
            small_pages::turns(200).await;
        }
        self.sync().await;
        self.sync().await;
        for source in self.sessions[CLIENTS..].iter_mut().flatten() {
            source.read(None)?;
        }
        Ok(())
    }

    /// Whether every live client has its whole table and the RIB owes it
    /// nothing. A registration that waits its turn does not show as owed.
    async fn clean(&self) -> bool {
        for (client, session) in self.sessions[..CLIENTS].iter().enumerate() {
            let Some(session) = session else { continue };
            if !session.joining.is_empty() {
                return false;
            }
            let owed = self.owed(client).await;
            if self.dirty(client).await
                || owed.paged
                || owed.resync
                || owed.live_operation
                || !owed.refresh.is_empty()
                || !owed.end_of_rib.is_empty()
                || !owed.owed.is_empty()
            {
                return false;
            }
        }
        true
    }

    async fn settle(&mut self) -> Result<(), String> {
        self.finish_reload().await;
        let mut quiet = 0;
        for _ in 0..MAX_ROUNDS {
            let mut read = 0;
            for session in self.sessions.iter_mut().flatten() {
                read += session.read(None)?;
            }
            self.tick().await?;
            quiet = if read == 0 && self.clean().await {
                quiet + 1
            } else {
                0
            };
            if quiet == QUIET_ROUNDS {
                return Ok(());
            }
        }
        let mut left = Vec::new();
        for (client, session) in self.sessions[..CLIENTS].iter().enumerate() {
            let Some(session) = session else { continue };
            let (joining, owed) = (&session.joining, self.owed(client).await);
            let dirty = self.dirty(client).await;
            left.push(format!(
                "client {client}: dirty {dirty}, joining {joining:?}, {owed:?}"
            ));
        }
        Err(format!(
            "liveness: not quiet after {MAX_ROUNDS} rounds\n{}",
            left.join("\n")
        ))
    }

    async fn check(&mut self) -> Result<(), String> {
        for source in std::mem::take(&mut self.restarted) {
            self.up(source).await;
        }
        self.ask_for_the_rest().await;
        self.settle().await?;
        self.check_sole().await?;
        let open = self.check_usage().await?;
        let limits = std::mem::take(&mut self.limits);
        let limits6 = std::mem::take(&mut self.limits6);
        let mut held = Vec::new();
        for (client, session) in self.sessions[..CLIENTS].iter().enumerate() {
            let Some(session) = session else { continue };
            if !session.unreplaced.is_empty() {
                return Err(format!("window: client {client}'s refresh never ended"));
            }
            held.push((client, session.held.clone(), session.allowance));
        }
        // Every client gets a new session, on groups built again.
        for client in 0..CLIENTS {
            self.down(client).await;
        }
        let removed = self.install_limits(None).await?;
        assert!(removed, "no client is left to refuse");
        self.unbounded = true;
        for &(client, ..) in &held {
            self.up(client).await;
        }
        self.settle().await?;
        self.check_sole().await?;
        if self.config.limited.on() {
            limited::note_wanted(&self.sessions);
        }
        for (client, held, allowance) in &held {
            let fresh = self.sessions[*client].as_ref().expect("reconnected");
            let held = limited::complete(*client, held, &fresh.held, limits6[*client], &open)?;
            compare(&held, &fresh.held, usize::from(limits[*client]), *allowance)
                .map_err(|(kind, what)| format!("{kind}: client {client} {what}"))?;
        }
        self.check_conditions().await
    }
}

/// Zero is no limit on the IPv4 prefixes. `allowance` is that of
/// [`Link::allowance`].
fn compare(
    held: &Table,
    fresh: &Table,
    limit: usize,
    allowance: usize,
) -> Result<(), (&'static str, String)> {
    if limit == 0 && held == fresh {
        return Ok(());
    }
    let (held, fresh) = (paths(held), paths(fresh));
    for (key, value) in &held {
        match fresh.get(key) {
            None => return Err(("stale", format!("keeps {key:?} {value:?}"))),
            Some(want) if want != value => {
                return Err(("outdated", format!("has {key:?} {value:?}, not {want:?}")));
            }
            Some(_) => {}
        }
    }
    for (key, value) in &fresh {
        if !held.contains_key(key) && (limit == 0 || key.0 != Fam::V4) {
            return Err(("missing", format!("lacks {key:?} {value:?}")));
        }
    }
    let count = |table: &BTreeMap<(Fam, &str), Vec<&str>>| {
        table.keys().filter(|key| key.0 == Fam::V4).count()
    };
    let (count, want) = (count(&held), count(&fresh).min(limit));
    if limit != 0 && (count < want || count > allowance) {
        return Err(("limit", format!("has {count} prefixes, not {want}")));
    }
    Ok(())
}

fn replacements(peers: &[PeerId], variant: u8) -> Vec<PeerExportPolicyReplacement> {
    peers
        .iter()
        .map(|&peer| PeerExportPolicyReplacement {
            peer,
            export_policy: policy(variant),
            original_registration: None,
        })
        .collect()
}

fn random_client(rng: &mut Rng) -> Client {
    Client {
        capacity: rng.pick(&[1, 1, 2, 3, 6]),
        rs: !rng.one_in(4),
        per_client_best: rng.one_in(5),
        add_path: rng.pick(&[0, 0, 0, 0, 2, 8]),
        enhanced: rng.one_in(2),
        families: if rng.one_in(2) { 1 } else { 1 | rng.byte(128) },
        policy: rng.pick(&[0, 0, 0, 0, 0, 1, 2, 3, 4, 5]),
        withheld: false,
        orr: false,
        limit: rng.pick(&[0, 0, 0, 0, 0, 0, 10, 50]),
        conditional: rng.one_in(8),
        role: None,
    }
}

fn random_config(rng: &mut Rng) -> Config {
    let mut clients = std::array::from_fn(|_| random_client(rng));
    let ibgp = rng.one_in(6);
    for other in 1..CLIENTS {
        // Members of one group.
        if rng.one_in(2) {
            clients[other] = Client {
                capacity: clients[other].capacity,
                ..clients[0]
            };
        }
    }
    for client in &mut clients {
        client.rs &= !ibgp;
        client.per_client_best &= !ibgp && client.add_path == 0;
    }
    Config {
        clients,
        ibgp,
        non_clients: 0,
        small_pages: false,
        proof_limit: rng.pick(&[None, None, Some(0), Some(0), Some(0), Some(0), Some(8192)]),
        paced_from: rng.pick(&[None, Some(1), Some(1), Some(32)]),
        credit: rng.pick(&[None, None, Some(16)]),
        settle_ms: rng.pick(&[0, 2500]),
        filler: false,
        sole_client: None,
        sole_again: false,
        contract: None,
        limited: limited::Setup::default(),
    }
}

/// Let `victim`'s table go out in pages: by a paged send of `send`'s kind if
/// nothing else of the configuration rules it out.
fn paged_config(rng: &mut Rng, config: &mut Config, victim: usize, send: usize) {
    config.filler = true;
    config.paced_from = Some(1);
    config.proof_limit = rng.pick(&[None, None, None, None, None, Some(65_536)]);
    config.credit = rng.pick(&[None, None, Some(256)]);
    for client in &mut config.clients {
        client.capacity = rng.pick(&[1, 1, 2]);
        if !rng.one_in(4) {
            client.families &= 0b11;
        }
    }
    let client = &mut config.clients[victim];
    client.limit = 0;
    client.conditional = false;
    client.policy = rng.pick(&[0, 0, 2, 3, 4]);
    if PAGED_SENDS[send] == "paged_first_tables" {
        client.add_path = rng.pick(&[2, 8]);
        client.per_client_best = false;
        client.orr = rng.one_in(2);
        if rng.one_in(2) {
            client.families |= 0b10;
            client.withheld = true;
        }
    } else {
        client.add_path = 0;
        client.families &= 0b11;
        if client.per_client_best {
            client.policy = 0;
        }
    }
}

fn random_range(rng: &mut Rng) -> (u8, u8) {
    (rng.byte(PREFIXES), rng.pick(&[1, 1, 2, 8, 64, 64]))
}

/// The client and the family that most operations aim at.
#[derive(Clone, Copy)]
struct Aim {
    victim: usize,
    fam: Fam,
}

fn random_update(rng: &mut Rng, config: &Config, Aim { victim, fam }: Aim) -> Op {
    let peer = if rng.one_in(6) {
        rng.index(CLIENTS)
    } else {
        rng.pick(&[CLIENTS, CLIENTS + 1])
    };
    let fam = if rng.one_in(3) {
        rng.pick(&config.clients[victim].families())
    } else {
        fam
    };
    let hide = match rng.below(6) {
        0..=2 => 0,
        3 => 1 << victim,
        4 => 1 << rng.byte(5),
        _ => rng.byte(32),
    };
    let body = (rng.byte(3), hide);
    let withdraws = rng.one_in(3);
    Op::Update {
        peer,
        fam,
        announce: if withdraws && !rng.one_in(3) {
            (0, 0)
        } else {
            random_range(rng)
        },
        body,
        withdraw: if withdraws { random_range(rng) } else { (0, 0) },
    }
}

/// Something other than a route change that may complete `client`'s resync.
fn random_event(rng: &mut Rng, config: &Config, client: usize) -> Op {
    match rng.below(16) {
        0..=1 => Op::Refresh(client),
        2 => Op::Command(client),
        3..=4 => Op::RouteRefresh(client, rng.pick(&config.clients[client].families())),
        5..=8 => Op::Policy(client, rng.byte(POLICIES)),
        9 => Op::Reload(rng.byte(POLICIES)),
        10..=11 => Op::Slow(client, !rng.one_in(3)),
        12 if config.clients[client].withheld => Op::Unlock(client),
        12 if config.clients[client].orr => Op::Topology(rng.one_in(2)),
        12 => Op::Condition(rng.one_in(2)),
        13 => Op::Attach(client, rng.one_in(2)),
        _ => Op::Limit(client, rng.pick(&[0, 5, 20, 40, 80])),
    }
}

fn random_op(rng: &mut Rng, config: &Config, aim: Aim) -> Op {
    let source = rng.pick(&[CLIENTS, CLIENTS + 1]);
    let other = rng.index(CLIENTS);
    match rng.below(40) {
        0..=11 => random_update(rng, config, aim),
        12..=14 => Op::Down(source),
        15 => Op::Up(source),
        16 => Op::Down(other),
        17 => Op::Up(other),
        18 => Op::Read(
            rng.pick(&[other, aim.victim]),
            rng.pick(&[None, Some(1), Some(2)]),
        ),
        19..=20 => Op::Tick,
        21..=26 => Op::Sync,
        27..=29 => random_event(rng, config, other),
        _ => random_event(rng, config, aim.victim),
    }
}

/// Fill the victim's queue.
fn fill_queue(rng: &mut Rng, config: &Config, aim: Aim) -> Vec<Op> {
    let mut ops = Vec::new();
    let peer = rng.pick(&[CLIENTS, CLIENTS + 1]);
    let first = rng.byte(PREFIXES);
    for turn in 0..=config.clients[aim.victim].capacity {
        ops.push(Op::Update {
            peer,
            fam: Fam::V4,
            announce: (first, 2),
            // Always the best route, and always a new one.
            body: (3 + u8::from(turn % 2 == 0), 0),
            withdraw: (0, 0),
        });
        ops.push(Op::Sync);
    }
    ops
}

/// Change routes behind the victim, then let events act.
fn behind_ops(rng: &mut Rng, config: &Config, aim: Aim) -> Vec<Op> {
    let mut ops = Vec::new();
    for _ in 0..=rng.below(3) {
        let source = rng.pick(&[CLIENTS, CLIENTS + 1]);
        ops.push(match rng.below(6) {
            0..=1 => Op::Down(source),
            // Still the best route, but no longer for the victim.
            2 => Op::Update {
                peer: source,
                fam: Fam::V4,
                announce: random_range(rng),
                body: (4, 1 << aim.victim),
                withdraw: (0, 0),
            },
            _ => random_update(rng, config, aim),
        });
        if rng.one_in(2) {
            ops.push(Op::Sync);
        }
    }
    for _ in 0..=rng.below(5) {
        ops.push(match rng.below(8) {
            // Room again, but the resync is still due.
            0 => Op::Read(aim.victim, rng.pick(&[None, Some(1)])),
            1 => random_update(rng, config, aim),
            2 => random_op(rng, config, aim),
            _ => random_event(rng, config, aim.victim),
        });
    }
    ops
}

/// Start one paged send to the victim and act on it between its pages.
fn paged_ops(rng: &mut Rng, config: &Config, aim: Aim, send: usize) -> Vec<Op> {
    let client = config.clients[aim.victim];
    let mut ops = Vec::new();
    if client.withheld {
        // Routes that the client gets once it is sent IPv6.
        ops.push(Op::Update {
            peer: CLIENTS,
            fam: Fam::V6,
            announce: (0, FEW),
            body: (0, 0),
            withdraw: (0, 0),
        });
    }
    ops.extend(match PAGED_SENDS[send] {
        "paged_forced_refreshes" => vec![Op::Refresh(aim.victim)],
        "paged_dirty_resyncs" => {
            let mut ops = fill_queue(rng, config, aim);
            ops.push(Op::Read(aim.victim, None));
            ops.push(Op::Tick);
            ops
        }
        _ => {
            let mut ops = vec![Op::Up(aim.victim)];
            // A limit that the table outgrows before it is active.
            if !client.withheld && rng.one_in(4) {
                ops.push(Op::Limit(aim.victim, rng.pick(&[5, 20])));
            }
            // The registration takes a few turns. Then the table starts, and
            // the full queue keeps it open.
            if !rng.one_in(4) {
                ops.extend(std::iter::repeat_n(Op::Tick, 6));
            }
            ops
        }
    });
    if client.withheld {
        ops.push(Op::Unlock(aim.victim));
    }
    if client.orr {
        for change in 0..rng.below(12) {
            ops.push(Op::Topology(change % 2 == 1));
            ops.push(Op::Tick);
            ops.push(Op::Read(aim.victim, rng.pick(&[None, Some(1)])));
        }
    }
    for _ in 0..=rng.below(2) {
        // The first page is queued, and the next one waits for room.
        if !rng.one_in(4) {
            ops.push(Op::Sync);
        }
        ops.extend(behind_ops(rng, config, aim));
        ops.push(Op::Read(aim.victim, Some(1)));
    }
    ops
}

fn history(seed: u64) -> (Config, Vec<Op>) {
    let mut rng = Rng(seed);
    let mut config = random_config(&mut rng);
    let victim = rng.index(CLIENTS);
    let paged = seed
        .is_multiple_of(PAGED_EVERY)
        .then(|| rng.index(PAGED_SENDS.len()));
    if let Some(send) = paged {
        paged_config(&mut rng, &mut config, victim, send);
    }
    let fam = if rng.one_in(2) {
        rng.pick(&config.clients[victim].families())
    } else {
        Fam::V4
    };
    let aim = Aim { victim, fam };
    let mut ops = Vec::new();
    // Without an RT-Constrain interest a client gets no VPN routes.
    for client in 0..CLIENTS {
        if !rng.one_in(4) {
            ops.push(Op::Update {
                peer: client,
                fam: Fam::Rtc,
                announce: (0, FEW),
                body: (0, 0),
                withdraw: (0, 0),
            });
        }
    }
    ops.extend((0..=rng.below(6)).map(|_| random_update(&mut rng, &config, aim)));
    // Start most histories with every client up to date.
    if paged.is_some() || !rng.one_in(6) {
        for _ in 0..if paged.is_some() { 8 } else { 3 } {
            ops.push(Op::Tick);
            ops.extend((0..CLIENTS).map(|client| Op::Read(client, None)));
        }
    }
    if let Some(send) = paged {
        ops.extend(paged_ops(&mut rng, &config, aim, send));
    } else if rng.one_in(3) {
        let count = 4 + rng.below(20);
        ops.extend((0..count).map(|_| random_op(&mut rng, &config, aim)));
    } else {
        ops.extend(fill_queue(&mut rng, &config, aim));
        ops.extend(behind_ops(&mut rng, &config, aim));
    }
    (config, ops)
}

/// What the histories exercised.
#[derive(Clone, Copy, Debug, Default)]
struct Reach {
    /// Operations that found their client behind.
    behind: usize,
    /// Operations that found their client's table going out in pages.
    paging: usize,
    /// Sessions that held more than a new outbound limit.
    outgrown: usize,
    /// How many of each of [`PAGED_SENDS`] started.
    sends: [usize; PAGED_SENDS.len()],
}

/// The paged sends this thread's actors started so far.
fn paged_sends() -> [usize; PAGED_SENDS.len()] {
    let work = crate::manager::slice_timing::group_work();
    PAGED_SENDS.map(|send| work.get(send).copied().unwrap_or(0))
}

/// What the history exercised, or what went wrong.
fn run(config: Config, ops: &[Op]) -> Result<Reach, String> {
    if config.limited.stop {
        let mut whole = config;
        whole.limited.stop = false;
        run(whole, ops)?;
    }
    let before = paged_sends();
    let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("a paused runtime");
        runtime.block_on(async {
            let mut harness = Box::pin(Harness::new(config)).await;
            for op in ops {
                harness.apply(op).await?;
            }
            // The new sessions of the check start paged replays of their own.
            let after = paged_sends();
            if config.limited.stop {
                harness.stop().await?;
            } else {
                harness.check().await?;
                harness.check_own().await?;
                if wide::on() {
                    harness.delete_all().await?;
                }
            }
            let Harness {
                tx,
                actor,
                behind,
                paging,
                outgrown,
                ..
            } = harness;
            drop(tx);
            actor.await.expect("the actor ends cleanly");
            Ok(Reach {
                behind,
                paging,
                outgrown,
                sends: std::array::from_fn(|send| after[send] - before[send]),
            })
        })
    }));
    checked.unwrap_or_else(|panic| {
        let text = panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(ToString::to_string));
        Err(format!("panic: {}", text.unwrap_or_default()))
    })
}

/// The failure's kind, which shrinking must keep.
fn kind(reason: &str) -> &str {
    reason.split(':').next().unwrap_or(reason)
}

/// Delete operations, in halving chunks, while the history still fails.
fn shrink(config: Config, mut ops: Vec<Op>, reason: &str) -> Vec<Op> {
    let mut chunk = ops.len().div_ceil(2).max(1);
    loop {
        let before = ops.len();
        let mut start = 0;
        while start < ops.len() {
            let mut fewer = ops.clone();
            fewer.drain(start..(start + chunk).min(ops.len()));
            if run(config, &fewer).is_err_and(|error| kind(&error) == kind(reason)) {
                ops = fewer;
            } else {
                start += chunk;
            }
        }
        if chunk == 1 && ops.len() == before {
            return ops;
        }
        chunk = chunk.div_ceil(2);
    }
}

fn seeds() -> std::ops::Range<u64> {
    let Ok(range) = std::env::var("BEHIND_CLIENT_SEEDS") else {
        return 0..DEFAULT_SEEDS;
    };
    let (first, end) = range.split_once("..").expect("FIRST..END");
    first.parse().unwrap()..end.parse().unwrap()
}

#[test]
fn clients_that_fell_behind_end_with_a_new_sessions_table() {
    let seeds = seeds();
    let threads = std::env::var("BEHIND_CLIENT_THREADS").map_or(2, |n| n.parse().unwrap());
    let next = std::sync::atomic::AtomicU64::new(seeds.start);
    let reach = std::sync::Mutex::new(Reach::default());
    let failures = std::sync::Mutex::new(Vec::new());
    let relaxed = std::sync::atomic::Ordering::Relaxed;
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, relaxed);
                    if seed >= seeds.end {
                        break;
                    }
                    let (config, ops) = history(seed);
                    match run(config, &ops) {
                        Ok(one) => {
                            let mut all = reach.lock().unwrap();
                            all.behind += one.behind;
                            all.paging += one.paging;
                            all.outgrown += one.outgrown;
                            for (all, one) in all.sends.iter_mut().zip(one.sends) {
                                *all += one;
                            }
                        }
                        Err(reason) => failures.lock().unwrap().push((seed, reason)),
                    }
                }
            });
        }
    });
    let (histories, reach) = (seeds.end - seeds.start, reach.into_inner().unwrap());
    let mut failures = failures.into_inner().unwrap();
    failures.sort();
    eprintln!(
        "{histories} histories, {} failed, {} operations on a client that was behind, \
         {} between the pages of its table, {} sessions above a new limit",
        failures.len(),
        reach.behind,
        reach.paging,
        reach.outgrown,
    );
    for (send, count) in PAGED_SENDS.iter().zip(reach.sends) {
        eprintln!("{send}: {count}");
    }
    for (seed, reason) in &failures {
        eprintln!("seed {seed}: {reason}");
    }
    if let Some((seed, reason)) = failures.first() {
        let (config, ops) = history(*seed);
        let ops = shrink(config, ops, reason);
        let reason = run(config, &ops).expect_err("the shrunk history fails");
        panic!("seed {seed}: {reason}\n{config:#?}\n{ops:#?}");
    }
    // A default run that never catches a client behind or above its limit, or
    // never sends its table in pages, does not check that.
    if histories >= DEFAULT_SEEDS {
        assert!(reach.behind as u64 > histories / 2, "{reach:?}");
        assert!(reach.paging as u64 > histories / 20, "{reach:?}");
        assert!(reach.outgrown > 0, "{reach:?}");
        assert!(reach.sends.iter().all(|&count| count > 0), "{reach:?}");
    }
}
