//! Histories of the families that a route reflector carries beside unicast:
//! VPN and labeled unicast for both address families, EVPN Types 1 to 5,
//! BGP-LS and BGP-LS VPN, RT-Constrain and VPN `FlowSpec`.
//!
//! Sessions end, restart gracefully and turn long-lived, sources refresh
//! their tables, interests, policies, roles and the sessions' encoding
//! change, and clients come late or read late. Some routes are too long for
//! some sessions. Once all is quiet, each client's table, each listing of
//! what it was sent and the count of that must equal the table of a new
//! session, and each selected route must have the marks of the received one.
use std::any::Any;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rustbgpd_policy::CommunityMatch;
use rustbgpd_wire::{ExtendedCommunity as Ec, LlgrFamily};

use super::*;
use crate::route::{LabeledRibRoute, RtcRibRoute};
use crate::update::{
    ExactExportCandidate, ExactExportEncoder, ExactExportError, ExactExportErrorCode,
    ExactExportResult, ExactExportSnapshot, LocalEvpnOrigin,
};

const HISTORIES: u64 = 300;
const LONG_TIME: u16 = 60_000;
/// The most bytes that a session with a small limit takes.
const SMALL: usize = 125;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum F {
    V4,
    Vpn4,
    Vpn6,
    Lab4,
    Lab6,
    Evpn,
    Ls,
    LsVpn,
    Rtc,
    Rule,
}

impl F {
    const ALL: [Self; 10] = [
        Self::V4,
        Self::Vpn4,
        Self::Vpn6,
        Self::Lab4,
        Self::Lab6,
        Self::Evpn,
        Self::Ls,
        Self::LsVpn,
        Self::Rtc,
        Self::Rule,
    ];

    fn family(self) -> (Afi, Safi) {
        match self {
            Self::V4 => (Afi::Ipv4, Safi::Unicast),
            Self::Vpn4 => (Afi::Ipv4, Safi::MplsVpn),
            Self::Vpn6 => (Afi::Ipv6, Safi::MplsVpn),
            Self::Lab4 => (Afi::Ipv4, Safi::LabeledUnicast),
            Self::Lab6 => (Afi::Ipv6, Safi::LabeledUnicast),
            Self::Evpn => (Afi::L2Vpn, Safi::Evpn),
            Self::Ls => (Afi::BgpLs, Safi::BgpLs),
            Self::LsVpn => (Afi::BgpLs, Safi::BgpLsVpn),
            Self::Rtc => (Afi::Ipv4, Safi::RtConstrain),
            Self::Rule => (Afi::Ipv4, Safi::FlowSpecVpn),
        }
    }

    fn of(family: (Afi, Safi)) -> Self {
        *Self::ALL
            .iter()
            .find(|fam| fam.family() == family)
            .expect("a modeled family")
    }

    fn bit(self) -> u16 {
        1 << Self::ALL.iter().position(|&fam| fam == self).unwrap()
    }

    fn keys(self) -> u8 {
        match self {
            Self::V4 | Self::Lab6 => 12,
            Self::Evpn | Self::Vpn4 | Self::Lab4 => 28,
            Self::Vpn6 | Self::Ls => 18,
            Self::LsVpn | Self::Rule => 10,
            Self::Rtc => 8,
        }
    }
}

const EVERY: u16 = (1 << F::ALL.len()) - 1;

fn members(bits: u16) -> impl Iterator<Item = F> + Clone {
    F::ALL.into_iter().filter(move |fam| bits & fam.bit() != 0)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Body {
    pref: u8,
    target: u8,
    mark: u8,
    size: u8,
    label: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Client,
    Plain,
    External,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches of one session"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Peer {
    families: u16,
    role: Role,
    policy: u8,
    capacity: usize,
    enhanced: bool,
    /// It understands long-lived stale routes.
    long_lived: bool,
    small: bool,
    honors: bool,
    add_path: u32,
    orr: bool,
}

#[derive(Clone, Copy, Debug)]
struct Config {
    /// Shared next hops and short validation pages for in-flight changes.
    hop_page: Option<usize>,
    peers: [Peer; PEERS],
    credit: Option<usize>,
    paced_from: Option<usize>,
    /// Families that wait for the two sources when the daemon starts.
    holds: [u16; 2],
    /// Seconds that long-lived stale routes stay.
    long_time: u32,
    /// Routes of a neighbor that never returns stay in the final tables.
    stays: bool,
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Update(usize, F, (u8, u8), Body, (u8, u8)),
    /// The source's next row of this family from here on gets another label
    /// and nothing else.
    Relabel(usize, F, u8),
    Down(usize),
    /// A new session that leaves out the rows with this remainder and maybe
    /// keeps its End-of-RIB for later.
    Up(usize, u8, bool),
    /// The session ends and its routes stay; `true` for a second only.
    Restart(usize, bool),
    /// The next OPEN does not keep these families.
    Omit(usize, u16),
    Role(usize, Role),
    End(usize),
    Resend(usize, F, u8),
    Delete(usize),
    Read(usize, Option<u8>),
    Tick,
    Turns(u8),
    Refresh(usize),
    Command(usize),
    Request(usize, F),
    Policy(usize, u8),
    Reload(u8),
    Slow(usize, bool),
    /// The session's encoding grows or shrinks by some bytes a route.
    Encoding(usize, u8),
    Inject(u8, Body),
    Uninject(u8),
    Topology(bool),
    NextHop(u16),
}

/// A session's encoder. Only the length of a route and the session's limit
/// decide whether it fits.
struct Limits {
    owner: u64,
    state: Mutex<Arc<Encoding>>,
}

#[derive(Clone)]
struct Encoding {
    owner: u64,
    generation: u64,
    extra: usize,
    max: usize,
}

impl Limits {
    fn new(small: bool, extra: u8, owner: u64) -> Arc<Self> {
        Arc::new(Self {
            owner,
            state: Mutex::new(Arc::new(Encoding {
                owner,
                generation: 1,
                extra: extra.into(),
                max: if small { SMALL } else { 4096 },
            })),
        })
    }

    fn set(&self, extra: u8) {
        let mut now = self.state.lock().unwrap();
        *now = Arc::new(Encoding {
            owner: self.owner,
            generation: now.generation + 1,
            extra: extra.into(),
            max: now.max,
        });
    }
}

impl ExactExportEncoder for Limits {
    fn owner_id(&self) -> u64 {
        self.owner
    }

    fn snapshot(&self) -> Arc<dyn ExactExportSnapshot> {
        self.state.lock().unwrap().clone()
    }
}

static REFUSED: AtomicUsize = AtomicUsize::new(0);

impl Encoding {
    fn length(&self, attributes: &AttrSet) -> usize {
        let med = attributes
            .iter()
            .cloned()
            .find_map(|attribute| match attribute {
                PathAttribute::Med(med) => Some(med as usize),
                _ => None,
            });
        100 + med.unwrap_or(0) + self.extra
    }

    fn result(&self, encoded_len: usize) -> Result<ExactExportResult, ExactExportError> {
        if encoded_len > self.max {
            REFUSED.fetch_add(1, Ordering::Relaxed);
            return Err(ExactExportError::new(
                ExactExportErrorCode::MessageTooLong,
                "too long",
            ));
        }
        Ok(ExactExportResult {
            encoded_len,
            max_len: self.max,
            generation: self.generation,
        })
    }
}

impl ExactExportSnapshot for Encoding {
    fn owner_id(&self) -> u64 {
        self.owner
    }

    fn generation(&self) -> u64 {
        self.generation
    }

    fn probe_announcement(
        &self,
        candidate: ExactExportCandidate<'_>,
    ) -> Result<ExactExportResult, ExactExportError> {
        let attributes = match candidate {
            ExactExportCandidate::Unicast { route, .. } => &route.attributes,
            ExactExportCandidate::FlowSpec(route) => &route.attributes,
            ExactExportCandidate::Evpn(route) => &route.attributes,
            ExactExportCandidate::BgpLs(route) => &route.attributes,
            ExactExportCandidate::Vpn(route) => &route.attributes,
            ExactExportCandidate::Labeled(route) => &route.attributes,
            ExactExportCandidate::Rtc(route) => &route.attributes,
        };
        self.result(self.length(attributes))
    }

    fn reuse_successful_probes(
        &self,
        source: &dyn ExactExportSnapshot,
        lengths: &[usize],
    ) -> Option<Vec<Result<ExactExportResult, ExactExportError>>> {
        let source = source.as_any().downcast_ref::<Self>()?;
        (source.extra == self.extra).then(|| lengths.iter().map(|&len| self.result(len)).collect())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

type Key = (F, String, u32);
type Table = BTreeMap<Key, String>;

fn cell(
    peer: PeerId,
    next_hop: IpAddr,
    attributes: &AttrSet,
    llgr: bool,
    rest: impl std::fmt::Debug,
) -> String {
    format!(
        "{peer} {next_hop} {:?} long-lived {llgr} {rest:?}",
        attributes.to_vec()
    )
}

fn vpn_row(row: &VpnRibRoute) -> (Key, String) {
    let key = format!("{:?}", row.nlri.key());
    (
        (F::of(row.afi_safi()), key, row.path_id),
        cell(
            row.peer,
            row.next_hop,
            &row.attributes,
            row.status.is_llgr_stale(),
            &row.nlri.labels,
        ),
    )
}

fn labeled_row(row: &LabeledRibRoute) -> (Key, String) {
    let key = format!("{:?}", row.nlri.key());
    (
        (F::of(row.afi_safi()), key, row.path_id),
        cell(
            row.peer,
            row.next_hop,
            &row.attributes,
            row.is_llgr_stale,
            &row.nlri.labels,
        ),
    )
}

fn evpn_row(row: &EvpnRibRoute) -> (Key, String) {
    (
        (F::Evpn, format!("{:?}", row.key()), 0),
        cell(
            row.peer,
            row.next_hop,
            &row.attributes,
            row.is_llgr_stale,
            &row.route,
        ),
    )
}

fn ls_row(row: &BgpLsRibRoute) -> (Key, String) {
    let fam = F::of(row.family.to_afi_safi());
    (
        (fam, format!("{:?}", row.key().nlri), row.path_id),
        cell(
            row.peer,
            row.next_hop,
            &row.attributes,
            row.is_llgr_stale,
            (),
        ),
    )
}

fn rtc_row(row: &RtcRibRoute) -> (Key, String) {
    (
        (F::Rtc, format!("{:?}", row.nlri), row.path_id),
        cell(
            row.peer,
            row.next_hop,
            &row.attributes,
            row.is_llgr_stale,
            (),
        ),
    )
}

fn unicast_row(row: &Route) -> (Key, String) {
    (
        (F::V4, row.prefix.to_string(), row.path_id),
        cell(
            row.peer,
            row.next_hop,
            &row.attributes,
            row.status.is_llgr_stale(),
            (),
        ),
    )
}

fn rule_row(row: &crate::route::FlowSpecRoute) -> (Key, String) {
    let key = (F::Rule, format!("{:?}", row.selection_key()), 0);
    let none = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    (
        key,
        cell(row.peer, none, &row.attributes, row.is_llgr_stale, ()),
    )
}

/// An envelope's withdrawn keys and announced rows. `now` is the session's
/// encoding, for an envelope that does not name one.
fn rows(update: &OutboundRouteUpdate, now: usize) -> (Vec<Key>, Vec<(Key, String)>) {
    let mut gone: Vec<Key> = update
        .unicast_withdrawals()
        .map(|(prefix, path)| (F::V4, prefix.to_string(), *path))
        .collect();
    gone.extend(update.vpn_withdraw.iter().map(|key| {
        let fam = F::of(key.afi_safi());
        (fam, format!("{:?}", key.nlri_key), key.path_id)
    }));
    gone.extend(update.labeled_withdraw.iter().map(|key| {
        let fam = F::of(key.afi_safi());
        (fam, format!("{:?}", key.prefix), key.path_id)
    }));
    gone.extend(update.bgpls_withdraw.iter().map(|key| {
        let fam = F::of(key.family.to_afi_safi());
        (fam, format!("{:?}", key.nlri), key.path_id)
    }));
    let evpn = update.evpn_withdraw.iter();
    gone.extend(evpn.map(|key| (F::Evpn, format!("{key:?}"), 0)));
    let rtc = update.rtc_withdraw.iter();
    gone.extend(rtc.map(|key| (F::Rtc, format!("{:?}", key.nlri), key.path_id)));
    let rules = update.flowspec_withdraw.iter();
    gone.extend(rules.map(|key| (F::Rule, format!("{key:?}"), 0)));
    let mut sent: Vec<(Key, String)> = Vec::new();
    for (i, row) in update.announce.iter().enumerate() {
        if update.announces(i) {
            sent.push(unicast_row(row));
        }
    }
    let shown = |peer| update.announce_source_exclusion != Some(peer);
    let vpn = update.vpn_announce.iter().filter(|row| shown(row.peer));
    sent.extend(vpn.map(vpn_row));
    sent.extend(update.labeled_announce.iter().map(labeled_row));
    sent.extend(update.evpn_announce.iter().map(evpn_row));
    sent.extend(update.bgpls_announce.iter().map(ls_row));
    sent.extend(update.rtc_announce.iter().map(rtc_row));
    sent.extend(update.flowspec_announce.iter().map(rule_row));
    let extra = update
        .exact_export_snapshot
        .as_ref()
        .and_then(|snapshot| snapshot.as_any().downcast_ref::<Encoding>())
        .map_or(now, |snapshot| snapshot.extra);
    for (_, value) in &mut sent {
        *value = format!("{value} #{extra}");
    }
    (gone, sent)
}

/// The rows that do not fit in a message of the encoding they were sent for.
fn too_long(update: &OutboundRouteUpdate) -> usize {
    let snapshot = update.exact_export_snapshot.as_ref();
    let Some(encoding) = snapshot.and_then(|now| now.as_any().downcast_ref::<Encoding>()) else {
        return 0;
    };
    let shown = |peer| update.announce_source_exclusion != Some(peer);
    let unicast = update.announce.iter().enumerate();
    let unicast = unicast.filter(|(i, _)| update.announces(*i));
    let vpn = update.vpn_announce.iter().filter(|row| shown(row.peer));
    unicast
        .map(|(_, row)| &row.attributes)
        .chain(vpn.map(|row| &row.attributes))
        .chain(update.labeled_announce.iter().map(|row| &row.attributes))
        .chain(update.evpn_announce.iter().map(|row| &row.attributes))
        .chain(update.bgpls_announce.iter().map(|row| &row.attributes))
        .chain(update.rtc_announce.iter().map(|row| &row.attributes))
        .chain(update.flowspec_announce.iter().map(|row| &row.attributes))
        .filter(|attributes| encoding.length(attributes) > encoding.max)
        .count()
}

/// Whether the envelope carries route rows, which need a session snapshot.
fn has_route_payload(update: &OutboundRouteUpdate) -> bool {
    !update.announce.is_empty()
        || !update.shared_withdraw.is_empty()
        || !update.withdraw.is_empty()
        || !update.flowspec_announce.is_empty()
        || !update.flowspec_withdraw.is_empty()
        || !update.evpn_announce.is_empty()
        || !update.evpn_withdraw.is_empty()
        || !update.bgpls_announce.is_empty()
        || !update.bgpls_withdraw.is_empty()
        || !update.vpn_announce.is_empty()
        || !update.vpn_withdraw.is_empty()
        || !update.labeled_announce.is_empty()
        || !update.labeled_withdraw.is_empty()
        || !update.rtc_announce.is_empty()
        || !update.rtc_withdraw.is_empty()
}

struct Link {
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    session_id: u64,
    limits: Arc<Limits>,
    enhanced: bool,
    held: Table,
    joining: BTreeSet<F>,
    unreplaced: BTreeMap<F, BTreeSet<Key>>,
    /// Families whose own End-of-RIB it has not sent.
    withheld: u16,
}

impl Link {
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

    fn apply(&mut self, update: &OutboundRouteUpdate) -> Result<(), String> {
        if has_route_payload(update) {
            let Some(snapshot) = update
                .exact_export_snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.as_any().downcast_ref::<Encoding>())
            else {
                return Err("snapshot: route payload without this session's snapshot".to_string());
            };
            if snapshot.owner != self.limits.owner {
                return Err("snapshot: route payload with another session's snapshot".to_string());
            }
        }
        let marked = |kind| {
            let markers = update.refresh_markers.iter();
            markers
                .filter(move |marker| marker.2 == kind)
                .map(|&(afi, safi, _)| F::of((afi, safi)))
        };
        if self.enhanced {
            for fam in marked(RouteRefreshSubtype::BoRR) {
                if self.joining.contains(&fam) {
                    return Err(format!("begin: a {fam:?} refresh before End-of-RIB"));
                }
                let keys = self.held.keys().filter(|key| key.0 == fam).cloned();
                self.unreplaced.insert(fam, keys.collect());
            }
        }
        let now = self.limits.state.lock().unwrap().extra;
        if too_long(update) > 0 {
            return Err("length: a row that does not fit was sent".to_string());
        }
        let (gone, sent) = rows(update, now);
        let mut named = BTreeMap::new();
        for (key, value) in &sent {
            if named
                .insert(key.clone(), value.clone())
                .is_some_and(|other| other != *value)
            {
                return Err(format!("conflict: {key:?} announced twice"));
            }
        }
        for key in &gone {
            if named.contains_key(key) {
                return Err(format!("conflict: {key:?} withdrawn and announced"));
            }
            self.held.remove(key);
        }
        for (key, value) in sent {
            if let Some(keys) = self.unreplaced.get_mut(&key.0) {
                keys.remove(&key);
            }
            self.held.insert(key, value);
        }
        for &family in &update.end_of_rib {
            self.joining.remove(&F::of(family));
        }
        if self.enhanced {
            for fam in marked(RouteRefreshSubtype::EoRR) {
                for key in self.unreplaced.remove(&fam).unwrap_or_default() {
                    self.held.remove(&key);
                }
            }
        }
        Ok(())
    }
}

fn paths(table: &Table) -> BTreeMap<(F, &str), Vec<&str>> {
    let mut paths = BTreeMap::<_, Vec<_>>::new();
    for ((fam, key, _), value) in table {
        let list = paths.entry((*fam, key.as_str())).or_default();
        list.push(value.as_str());
    }
    for values in paths.values_mut() {
        values.sort_unstable();
    }
    paths
}

fn compare(held: &Table, fresh: &Table) -> Result<(), String> {
    let (held, fresh) = (paths(held), paths(fresh));
    for (key, value) in &held {
        match fresh.get(key) {
            None => return Err(format!("keeps {key:?} {value:?}")),
            Some(want) if want != value => {
                return Err(format!("has {key:?} {value:?}, not {want:?}"));
            }
            Some(_) => {}
        }
    }
    for (key, value) in &fresh {
        if !held.contains_key(key) {
            return Err(format!("lacks {key:?} {value:?}"));
        }
    }
    Ok(())
}

fn attributes(peer: usize, role: Role, fam: F, index: u8, body: Body) -> Vec<PathAttribute> {
    let first = if role == Role::External {
        asn(peer)
    } else {
        64_900
    };
    let mut list = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![first])],
        }),
        PathAttribute::LocalPref([100, 100, 200, 150][usize::from(body.pref % 4)]),
    ];
    let mut targets = vec![];
    if body.target < 5 {
        targets.push(rt(body.target.into()));
    }
    if body.target == 4 {
        targets.push(rt(0));
    }
    if fam == F::Evpn && index % 7 == 2 {
        // MAC Mobility
        let sequence = u64::from(body.label);
        targets.push(Ec::new(0x0600_0000_0000_0000 | sequence));
    }
    if fam == F::Evpn && index % 7 == 5 && body.target < 5 {
        targets.push(Ec::es_import_rt([2, 0, 0, 0, 0, body.target]));
    }
    if !targets.is_empty() {
        list.push(PathAttribute::ExtendedCommunities(targets));
    }
    if body.size != 0 {
        list.push(PathAttribute::Med(10 * u32::from(body.size)));
    }
    let community = match body.mark {
        1 => Some(0xFFFF_FF01),
        2 => Some(0xFFFF_FF02),
        3 => Some(0xFFFF_0006),
        4 => Some(0xFFFF_0007),
        5 => Some(0xfde9_0009),
        _ => None,
    };
    if let Some(community) = community {
        list.push(PathAttribute::Communities(vec![community]));
    }
    list
}

fn evpn_route(index: u8, label: u8) -> EvpnRoute {
    use rustbgpd_wire::{
        EvpnEadPerEs, EvpnEadPerEvi, EvpnEs, EvpnIpPrefixRoute, EvpnIpPrefixValue,
    };
    let rd = RouteDistinguisher([0, 1, 10, 0, 0, 1, 0, 1]);
    let (kind, n) = (index % 7, index / 7);
    let esi = EthernetSegmentIdentifier([0, 1, 1, 1, 1, 1, 1, 1, 1, n]);
    let ip = Ipv4Addr::new(10, 9, 0, n);
    let label = MplsLabel::new(10_000 + u32::from(label));
    match kind {
        0 => EvpnRoute::EadPerEs(EvpnEadPerEs {
            rd,
            esi,
            ethernet_tag: EthernetTagId(u32::MAX),
            label: MplsLabel::new(0),
        }),
        1 => EvpnRoute::EadPerEvi(EvpnEadPerEvi {
            rd,
            esi,
            ethernet_tag: EthernetTagId(0),
            label,
        }),
        2 => EvpnRoute::MacIp(EvpnMacIp {
            rd,
            esi: if n.is_multiple_of(2) {
                esi
            } else {
                EthernetSegmentIdentifier::ZERO
            },
            ethernet_tag: EthernetTagId(0),
            mac: MacAddress([2, 0, 0, 0, 0, n]),
            ip: (n != 0).then_some(IpAddr::V4(ip)),
            label1: label,
            label2: (n % 2 == 1).then(|| MplsLabel::new(50_000)),
        }),
        3 => EvpnRoute::Imet(EvpnImet {
            rd,
            ethernet_tag: EthernetTagId(n.into()),
            originator_ip: IpAddr::V4(ip),
        }),
        4 => EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
            rd,
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            prefix: EvpnIpPrefixValue::V4(v4(n)),
            gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            label,
        }),
        5 => EvpnRoute::Es(EvpnEs {
            rd,
            esi,
            originator_ip: IpAddr::V4(ip),
        }),
        _ => EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
            rd,
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            prefix: EvpnIpPrefixValue::V6(net6(n)),
            gateway: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            label,
        }),
    }
}

fn net6(n: u8) -> Ipv6Prefix {
    Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, n.into(), 0, 0, 0, 0, 0), 48)
}

fn interest(source: Ipv4Addr, index: u8) -> RtcRibRoute {
    let mut row = make_rtc_rib_route(source, u16::from(index), 100);
    let wider = |value, bits| rustbgpd_wire::RtcNlri::new(65001, value, bits).unwrap();
    row.nlri = match index {
        // All of the two-octet targets of AS 65001.
        5 => wider(0x0002_FDE9_0000_0000, 64),
        6 => rustbgpd_wire::RtcNlri::DEFAULT,
        7 => wider(Ec::es_import_rt([2, 0, 0, 0, 0, 1]).as_u64(), 96),
        _ => row.nlri,
    };
    row
}

/// The last quarter of these keys are second paths of the first ones.
fn base(fam: F, index: u8) -> (u8, u32) {
    let several = matches!(fam, F::Vpn4 | F::Vpn6 | F::Lab4 | F::Lab6);
    let single = fam.keys() / 4 * 3;
    if several && index >= single {
        (index - single, 1)
    } else {
        (index, 0)
    }
}

/// One received UPDATE for one family.
#[expect(clippy::too_many_lines, reason = "one arm per family")]
fn message(
    shared_hops: bool,
    peer: usize,
    role: Role,
    session_id: u64,
    fam: F,
    announce: &[(u8, Body)],
    withdraw: &[u8],
) -> RibUpdate {
    let source = addr(peer);
    let hop = |body: Body| {
        if shared_hops {
            addr((peer + usize::from(body.size)) % PEERS)
        } else {
            source
        }
    };
    macro_rules! list {
        ($make:expr) => {
            announce
                .iter()
                .map(|&(index, body)| {
                    let mut row = $make(index, body);
                    row.attributes = AttrSet::new(attributes(peer, role, fam, index, body));
                    row.peer_router_id = source;
                    row.origin_type = if role == Role::External {
                        crate::route::RouteOrigin::Ebgp
                    } else {
                        crate::route::RouteOrigin::Ibgp
                    };
                    row
                })
                .collect::<Vec<_>>()
        };
    }
    macro_rules! gone {
        ($make:expr, $key:ident) => {
            withdraw
                .iter()
                .map(|&index| $make(index, Body::default()).$key())
                .collect()
        };
    }
    let from = id(peer);
    match fam {
        F::V4 | F::Evpn | F::Rule => {
            let mut update = lifecycle::test_session_routes_received(from, session_id, vec![]);
            let RibUpdate::RoutesReceived {
                announced,
                withdrawn,
                flowspec_announced,
                flowspec_withdrawn,
                evpn_announced,
                evpn_withdrawn,
                ..
            } = &mut update
            else {
                unreachable!()
            };
            match fam {
                F::V4 => {
                    *announced = list!(|index, body| {
                        let mut route = make_route_with_lp(v4(index), source, 100);
                        route.next_hop = hop(body).into();
                        route
                    });
                    let keys = withdraw.iter().map(|&index| (Prefix::V4(v4(index)), 0));
                    *withdrawn = keys.collect();
                }
                F::Evpn => {
                    let make = |index, body: Body| {
                        let mut row = make_evpn_imet(source, 0);
                        row.route = evpn_route(index, body.label);
                        row
                    };
                    *evpn_announced = list!(make);
                    *evpn_withdrawn = gone!(make, key);
                }
                _ => {
                    let make = |index, _: Body| {
                        let mut row = make_flowspec_route(source);
                        row.rd = Some(RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]));
                        row.rule.components =
                            vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                                rustbgpd_wire::FlowSpecPrefix::V4(v4(index)),
                            )];
                        row
                    };
                    *flowspec_announced = list!(make);
                    *flowspec_withdrawn = gone!(make, selection_key);
                }
            }
            update
        }
        F::Vpn4 | F::Vpn6 => {
            let make = |index, body: Body| {
                let (at, path) = base(fam, index);
                let mut row = make_vpn_rib_route(source, at, 100 + u32::from(body.label), 100);
                if fam == F::Vpn6 {
                    row.nlri.prefix = VpnPrefix::v6(net6(at).addr, 48).unwrap();
                    row.next_hop = IpAddr::V6(hop(body).to_ipv6_mapped());
                } else {
                    row.next_hop = hop(body).into();
                }
                row.path_id = path;
                row
            };
            RibUpdate::VpnRoutesReceived {
                peer: from,
                session_id,
                announced: list!(make),
                withdrawn: gone!(make, key),
            }
        }
        F::Lab4 | F::Lab6 => {
            let make = |index, body: Body| {
                let (at, path) = base(fam, index);
                let mut row = make_labeled_rib_route(source, at, 100 + u32::from(body.label), 100);
                if fam == F::Lab6 {
                    row.nlri.prefix = Prefix::V6(net6(at));
                    row.next_hop = IpAddr::V6(source.to_ipv6_mapped());
                }
                row.path_id = path;
                row
            };
            RibUpdate::LabeledRoutesReceived {
                peer: from,
                session_id,
                announced: list!(make),
                withdrawn: gone!(make, key),
            }
        }
        F::Ls | F::LsVpn => {
            let make = |index, _: Body| {
                let mut row = make_bgpls_route(source, index, 100);
                if fam == F::LsVpn {
                    row.family = BgpLsFamily::LinkStateVpn;
                    row.nlri.route_distinguisher = Some([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]);
                }
                row
            };
            RibUpdate::BgpLsRoutesReceived {
                peer: from,
                session_id,
                announced: list!(make),
                withdrawn: gone!(make, key),
            }
        }
        F::Rtc => {
            let make = |index, _: Body| interest(source, index);
            RibUpdate::RtcRoutesReceived {
                peer: from,
                session_id,
                announced: list!(make),
                withdrawn: gone!(make, key),
            }
        }
    }
}

const POLICIES: u8 = 11;

fn policy(variant: u8) -> Option<PolicyChain> {
    let mut statement = deny_statement(v4(0));
    statement.prefix = None;
    let mut otherwise = PolicyAction::Permit;
    let edit = |modifications| {
        let mut statement = deny_statement(v4(0));
        statement.prefix = None;
        statement.action = PolicyAction::Permit;
        statement.modifications = modifications;
        statement
    };
    match variant {
        0 => return None,
        1 => otherwise = PolicyAction::Deny,
        2 => statement.match_local_pref_ge = Some(150),
        3 => {
            statement = edit(RouteModifications {
                communities_add: vec![0xfde9_0007],
                ..Default::default()
            });
        }
        4 => {
            statement = edit(RouteModifications {
                extended_communities_add: vec![rt(3)],
                extended_communities_remove: vec![rt(1)],
                ..Default::default()
            });
        }
        5 => {
            statement = edit(RouteModifications {
                communities_add: vec![0xFFFF_FF02],
                ..Default::default()
            });
            statement.match_community = vec![CommunityMatch::Standard { value: 0xfde9_0009 }];
        }
        6 => {
            statement.match_local_pref_ge = Some(150);
            statement.match_neighbor_set = Some(
                NeighborSetMatch {
                    addresses: vec![IpAddr::V4(addr(0))],
                    remote_asns: vec![],
                    peer_groups: vec![],
                }
                .into(),
            );
        }
        7 => {
            statement = edit(RouteModifications {
                set_med: Some(30),
                ..Default::default()
            });
        }
        8 => statement.match_evpn_route_type = Some(2),
        9 => {
            statement = edit(RouteModifications {
                communities_remove: vec![0xFFFF_0006],
                ..Default::default()
            });
        }
        _ => {
            statement = edit(RouteModifications {
                set_med: Some(0),
                communities_remove: vec![0xfde9_0009],
                ..Default::default()
            });
            statement.match_med_ge = Some(20);
        }
    }
    Some(PolicyChain::new(vec![Policy {
        entries: if variant == 1 {
            vec![]
        } else {
            vec![statement]
        },
        default_action: otherwise,
    }]))
}

/// The routes that each client could not be sent.
type Refusals = BTreeMap<PeerId, BTreeSet<String>>;

struct Harness {
    config: Config,
    refusals: Arc<Mutex<Refusals>>,
    tx: mpsc::Sender<RibUpdate>,
    actor: tokio::task::JoinHandle<()>,
    sessions: Vec<Option<Link>>,
    next_session: u64,
    routes: [BTreeMap<(F, u8), Body>; PEERS],
    policies: [u8; PEERS],
    roles: [Role; PEERS],
    extra: [u8; PEERS],
    omits: [u16; PEERS],
    /// Neighbors whose session ended with their routes retained.
    restarted: BTreeSet<usize>,
    reload: Option<Reload>,
    /// The final sessions have room for everything.
    unbounded: bool,
    /// Operations on a client that was behind.
    behind: usize,
}

fn long_lived(stale_time: u32) -> Vec<LlgrFamily> {
    F::ALL
        .map(|fam| LlgrFamily {
            afi: fam.family().0,
            safi: fam.family().1,
            forwarding_preserved: true,
            stale_time,
        })
        .to_vec()
}

impl Harness {
    /// `empties` when no neighbor is left in the end.
    async fn new(config: Config, empties: bool) -> Self {
        let (tx, rx) = mpsc::channel(512);
        let cluster = Some(Ipv4Addr::new(192, 0, 2, 1));
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, cluster, BgpMetrics::new());
        if config.holds != [0, 0] {
            let waiters = (0..2).filter(|&at| config.holds[at] != 0);
            manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
                timeout: Duration::from_secs(25),
                waiters: waiters
                    .map(|at| crate::SelectionDeferralWaiterConfig {
                        peer: id(CLIENTS + at).into(),
                        families: members(config.holds[at]).map(F::family).collect(),
                    })
                    .collect(),
            });
        }
        manager.outbound_row_credit_override = config.credit;
        if let Some(rows) = config.paced_from {
            manager.first_group_build_min_routes = rows;
            manager.initial_dump_defer_min_routes = rows;
            manager.initial_member_replays.min_routes = Some(rows);
        }
        small_pages::prepare(&mut manager);
        manager.actor_turn_check = None;
        if let Some(rows) = config.hop_page {
            crate::loc_rib::TEST_PAGE_ROWS.set(rows);
            manager.actor_turn_check = Some(check_hop_winners);
        }
        let refusals = Arc::new(Mutex::new(Refusals::new()));
        let last = Arc::clone(&refusals);
        let recorder = manager.metrics.rib_actor_slice_recorder();
        let suspended = Arc::clone(&manager.actor_suspended);
        let actor = tokio::spawn(async move {
            let manager = crate::manager::slice_timing::TimedActor::new(
                manager.run_actor(),
                recorder,
                suspended,
            )
            .await;
            if config.hop_page.is_some() {
                assert!(manager.validation_walk.is_none(), "repair unfinished");
                let down = manager.down_next_hops.as_deref();
                for rib in manager.ribs.values() {
                    let check = |status: crate::route::PathStatus, origin, hop| {
                        assert_eq!(
                            status.next_hop_down(),
                            down.is_some_and(|set| crate::manager::next_hop_down(set, origin, hop)),
                            "unrepaired {hop}"
                        );
                    };
                    for row in rib.iter() {
                        check(row.status, row.origin_type, row.next_hop);
                    }
                    for row in rib.iter_vpn() {
                        check(row.status, row.origin_type, row.next_hop);
                    }
                }
            }
            if empties {
                wide::leftovers(&manager);
            } else {
                marks(&manager);
            }
            for (&peer, keys) in &manager.peer_unexportable {
                let keys = keys.iter().map(|key| format!("{key:?}")).collect();
                last.lock().unwrap().insert(peer, keys);
            }
        });
        let mut harness = Self {
            config,
            refusals,
            tx,
            actor,
            sessions: (0..PEERS).map(|_| None).collect(),
            next_session: 1,
            routes: Default::default(),
            policies: config.peers.map(|peer| peer.policy),
            roles: config.peers.map(|peer| peer.role),
            extra: [0; PEERS],
            omits: [0; PEERS],
            restarted: BTreeSet::new(),
            reload: None,
            unbounded: false,
            behind: 0,
        };
        for peer in (0..PEERS).rev() {
            let hold = peer >= CLIENTS && config.holds[peer - CLIENTS] != 0;
            harness.up(peer, 9, hold).await;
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

    async fn down(&mut self, peer: usize) {
        if let Some(session) = self.sessions[peer].take() {
            self.send(RibUpdate::PeerDown {
                peer: id(peer),
                session_id: session.session_id,
            })
            .await;
        }
    }

    #[expect(clippy::too_many_lines, reason = "one linear registration")]
    async fn up(&mut self, peer: usize, skip: u8, hold: bool) {
        self.down(peer).await;
        let returns = self.restarted.remove(&peer);
        let session_id = self.next_session;
        self.next_session += 1;
        let config = self.config.peers[peer];
        let role = self.roles[peer];
        let capacity = if self.unbounded {
            4096
        } else {
            config.capacity
        };
        let (tx, rx) = mpsc::channel(capacity);
        let mut up = lifecycle::test_peer_up(id(peer), session_id, tx);
        let RibUpdate::PeerUp {
            peer_asn,
            peer_router_id,
            export_policy,
            sendable_families,
            is_ebgp,
            route_reflector_client,
            interpret_rfc1997,
            add_path_send_families,
            orr_vantage,
            negotiated_llgr_families,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *peer_asn = if role == Role::External {
            asn(peer)
        } else {
            65_000
        };
        *peer_router_id = addr(peer);
        *sendable_families = members(config.families).map(F::family).collect();
        *is_ebgp = role == Role::External;
        *route_reflector_client = role == Role::Client;
        *interpret_rfc1997 = config.honors;
        *export_policy = policy(self.policies[peer]);
        *orr_vantage = config.orr.then(vantage);
        if config.add_path != 0 {
            let fams = [F::Vpn4, F::Vpn6, F::Lab4, F::Lab6].into_iter();
            let fams = fams.filter(|fam| config.families & fam.bit() != 0);
            *add_path_send_families = add_path_limits(fams.map(F::family), config.add_path);
        }
        if config.long_lived {
            *negotiated_llgr_families = members(config.families).map(F::family).collect();
        }
        let limits = Limits::new(config.small, self.extra[peer], session_id);
        let omits = std::mem::take(&mut self.omits[peer]);
        for mut update in reconnect_registration(id(peer), session_id, up) {
            match &mut update {
                RibUpdate::SetPeerExportEncoder { encoder, .. } => *encoder = limits.clone(),
                RibUpdate::SetPeerGracefulRestartContext {
                    peer_enhanced_refresh,
                    peer_restart_state,
                    peer_gr_helper,
                    peer_restart_time,
                    peer_gr_families,
                    peer_llgr_families,
                    local_llgr_stale_time,
                    ..
                } => {
                    *peer_enhanced_refresh = config.enhanced;
                    *peer_restart_state = returns;
                    *peer_gr_helper = true;
                    *peer_restart_time = LONG_TIME;
                    let kept = members(config.families & !omits).map(F::family);
                    *peer_gr_families = preserved(kept);
                    if config.long_lived {
                        *peer_llgr_families = long_lived(self.config.long_time);
                        *local_llgr_stale_time = self.config.long_time;
                    }
                }
                RibUpdate::SetPeerWithheldFamilies { families, .. } => families.clear(),
                _ => {}
            }
            self.send(update).await;
        }
        self.sessions[peer] = Some(Link {
            rx,
            session_id,
            limits,
            enhanced: config.enhanced,
            held: Table::new(),
            joining: members(config.families).collect(),
            unreplaced: BTreeMap::new(),
            withheld: if hold { config.families } else { 0 },
        });
        self.routes[peer].retain(|(_, index), _| index % 4 != skip);
        for fam in members(config.families) {
            let table = self.table(peer, fam);
            if !table.is_empty() {
                self.send(message(
                    self.config.hop_page.is_some(),
                    peer,
                    role,
                    session_id,
                    fam,
                    &table,
                    &[],
                ))
                .await;
            }
        }
        if !hold {
            self.end(peer, config.families).await;
        }
    }

    fn table(&self, peer: usize, fam: F) -> Vec<(u8, Body)> {
        let rows = self.routes[peer].iter().filter(|((of, _), _)| *of == fam);
        rows.map(|((_, index), body)| (*index, *body)).collect()
    }

    async fn end(&mut self, peer: usize, families: u16) {
        let Some(session) = &mut self.sessions[peer] else {
            return;
        };
        session.withheld = 0;
        let session_id = session.session_id;
        for fam in members(families) {
            let (afi, safi) = fam.family();
            self.send(RibUpdate::EndOfRib {
                peer: id(peer),
                session_id,
                afi,
                safi,
            })
            .await;
        }
    }

    /// The session of `peer`, if it negotiated `fam`.
    fn session(&self, peer: usize, fam: F) -> Option<u64> {
        let negotiated = self.config.peers[peer].families & fam.bit() != 0;
        let session = self.sessions[peer].as_ref().filter(|_| negotiated);
        session.map(|session| session.session_id)
    }

    async fn receive(&mut self, peer: usize, fam: F, add: (u8, u8), body: Body, del: (u8, u8)) {
        let Some(session_id) = self.session(peer, fam) else {
            return;
        };
        let announced: Vec<_> = range(add, fam.keys()).map(|index| (index, body)).collect();
        let withdrawn: Vec<_> = range(del, fam.keys())
            .filter(|index| !announced.iter().any(|row| row.0 == *index))
            .collect();
        if announced.is_empty() && withdrawn.is_empty() {
            return;
        }
        let role = self.roles[peer];
        let update = message(
            self.config.hop_page.is_some(),
            peer,
            role,
            session_id,
            fam,
            &announced,
            &withdrawn,
        );
        for index in withdrawn {
            self.routes[peer].remove(&(fam, index));
        }
        for (index, body) in announced {
            self.routes[peer].insert((fam, index), body);
        }
        self.send(update).await;
    }

    async fn reload_step(&mut self) {
        let Some(reload) = self.reload.take() else {
            return;
        };
        let outcome = self
            .ask(|reply| RibUpdate::ApplyPacedExportPolicies {
                replacements: replacements(&reload.pending, reload.policy),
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

    async fn finish_reload(&mut self) {
        while self.reload.is_some() {
            self.reload_step().await;
        }
    }

    #[expect(clippy::too_many_lines, reason = "one match arm per operation")]
    async fn apply(&mut self, op: Op) -> Result<(), String> {
        if let Op::Request(client, _)
        | Op::Refresh(client)
        | Op::Command(client)
        | Op::Policy(client, _)
        | Op::Slow(client, _)
        | Op::Encoding(client, _)
        | Op::Update(client, F::Rtc, ..) = op
        {
            if self.sessions[client].is_none() {
                return Ok(());
            }
            self.behind += usize::from(self.dirty(client).await);
        }
        match op {
            Op::Update(peer, fam, add, body, del) => self.receive(peer, fam, add, body, del).await,
            Op::Relabel(peer, fam, from) => {
                let row = self.routes[peer].range((fam, from)..).next();
                let row = row.filter(|((of, _), _)| *of == fam);
                if let Some((&(_, index), &body)) = row {
                    let label = (body.label + 1) % 3;
                    let body = Body { label, ..body };
                    self.receive(peer, fam, (index, 1), body, (0, 0)).await;
                }
            }
            Op::Down(peer) => self.down(peer).await,
            Op::Up(peer, skip, hold) => self.up(peer, skip, hold).await,
            Op::Restart(peer, short) => {
                let Some(session) = self.sessions[peer].take() else {
                    return Ok(());
                };
                self.restarted.insert(peer);
                let config = self.config.peers[peer];
                let time = if short { 1 } else { LONG_TIME };
                let long = if config.long_lived {
                    self.config.long_time
                } else {
                    0
                };
                self.send(RibUpdate::PeerGracefulRestart {
                    peer: id(peer),
                    session_id: session.session_id,
                    restart_time: time,
                    stale_routes_time: time.into(),
                    gr_families: members(config.families).map(F::family).collect(),
                    peer_notification_gr: false,
                    peer_llgr_capable: long != 0,
                    peer_llgr_families: if long == 0 { vec![] } else { long_lived(long) },
                    llgr_stale_time: long,
                })
                .await;
            }
            Op::Omit(peer, families) => self.omits[peer] = families,
            Op::Role(peer, role) => {
                // A neighbor that changes sides is configured anew.
                if (role == Role::External) != (self.roles[peer] == Role::External) {
                    self.delete(peer).await;
                }
                self.roles[peer] = role;
                self.up(peer, 9, false).await;
            }
            Op::End(peer) => {
                let link = self.sessions[peer].as_ref();
                let families = link.map_or(0, |link| link.withheld);
                self.end(peer, families).await;
            }
            Op::Resend(peer, fam, skip) => {
                let Some(session_id) = self.session(peer, fam) else {
                    return Ok(());
                };
                let (afi, safi) = fam.family();
                let from = id(peer);
                self.send(RibUpdate::BeginRouteRefresh {
                    peer: from,
                    session_id,
                    afi,
                    safi,
                })
                .await;
                self.routes[peer].retain(|(of, index), _| *of != fam || index % 4 != skip);
                let table = self.table(peer, fam);
                if !table.is_empty() {
                    let role = self.roles[peer];
                    self.send(message(
                        self.config.hop_page.is_some(),
                        peer,
                        role,
                        session_id,
                        fam,
                        &table,
                        &[],
                    ))
                    .await;
                }
                self.send(RibUpdate::EndRouteRefresh {
                    peer: from,
                    session_id,
                    afi,
                    safi,
                })
                .await;
            }
            Op::Delete(peer) => self.delete(peer).await,
            Op::Read(client, limit) => {
                if let Some(session) = &mut self.sessions[client] {
                    session.read(limit)?;
                }
            }
            Op::Tick => {
                self.reload_step().await;
                self.tick().await?;
            }
            Op::Turns(count) => small_pages::turns(count).await,
            Op::Refresh(client) => self.refresh(client).await,
            Op::Command(client) => {
                let peer = id(client);
                let _ = self
                    .ask(|reply| RibUpdate::OperatorRefreshOutbound { peer, reply })
                    .await;
            }
            Op::Request(client, fam) => {
                if let Some(session_id) = self.session(client, fam) {
                    let (afi, safi) = fam.family();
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
                self.policies[..CLIENTS].fill(variant);
                let live = (0..CLIENTS).filter(|&client| self.sessions[client].is_some());
                let live: Vec<_> = live.map(id).collect();
                if live.is_empty() {
                    return Ok(());
                }
                let pending = self
                    .ask(
                        |reply| RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                            replacements: replacements(&live, variant),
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
            Op::Encoding(client, extra) => {
                self.extra[client] = extra;
                let session = self.sessions[client].as_ref().expect("a live client");
                session.limits.set(extra);
                self.refresh(client).await;
            }
            Op::Inject(index, body) => {
                let mut row = make_evpn_imet(Ipv4Addr::new(192, 0, 2, 77), 0);
                row.route = evpn_route(index, body.label);
                row.peer = crate::manager::helpers::LOCAL_PEER;
                row.origin_type = crate::route::RouteOrigin::Local;
                row.peer_router_id = Ipv4Addr::UNSPECIFIED;
                let mut list = attributes(CLIENTS, Role::Client, F::Evpn, index, body);
                list[1] = PathAttribute::AsPath(AsPath { segments: vec![] });
                row.attributes = AttrSet::new(list);
                let (reply, _response) = oneshot::channel();
                self.send(RibUpdate::InjectEvpn {
                    route: row,
                    origin: LocalEvpnOrigin::Api,
                    reply,
                })
                .await;
            }
            Op::Uninject(index) => {
                let (reply, _response) = oneshot::channel();
                self.send(RibUpdate::WithdrawEvpn {
                    key: evpn_route(index, 0).key(),
                    origin: LocalEvpnOrigin::Api,
                    reply,
                })
                .await;
            }
            Op::Topology(near) => self.topology(near).await,
            Op::NextHop(mask) => {
                let down = (0..PEERS)
                    .flat_map(|peer| {
                        let ip = addr(peer);
                        [IpAddr::V4(ip), IpAddr::V6(ip.to_ipv6_mapped())]
                    })
                    .enumerate()
                    .filter_map(|(i, hop)| (mask & (1 << i) != 0).then_some(hop));
                self.send(RibUpdate::NextHopSnapshot {
                    down: Arc::new(down.collect()),
                })
                .await;
            }
        }
        Ok(())
    }

    async fn refresh(&self, client: usize) {
        // Refused while the registration waits.
        let _ = self
            .ask(|reply| RibUpdate::RefreshPeerOutbound {
                peer: id(client),
                reply,
                done: None,
            })
            .await;
    }

    async fn delete(&mut self, peer: usize) {
        self.down(peer).await;
        self.restarted.remove(&peer);
        self.send(RibUpdate::PeerDeleted {
            peer: id(peer),
            label: None,
            keep_series: false,
        })
        .await;
    }

    /// The links that rank routes for clients with a vantage point.
    async fn topology(&self, near: bool) {
        use crate::orr::fixtures::{A, X, Y, link_route, v4_interface, v4_neighbor};
        let speaker = CLIENTS + 1;
        let Some(session_id) = self.session(speaker, F::Ls) else {
            return;
        };
        let links = [
            (X, CLIENTS, if near { 1 } else { 100 }),
            (Y, CLIENTS + 1, 10),
        ];
        self.send(RibUpdate::BgpLsRoutesReceived {
            session_id,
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

    async fn dirty(&self, peer: usize) -> bool {
        self.ask(|reply| RibUpdate::TestQueryPeerOutboundDirty {
            peer: id(peer),
            reply,
        })
        .await
    }

    /// Pass one resync interval. The sources always keep up.
    async fn tick(&mut self) -> Result<(), String> {
        tokio::time::advance(TICK).await;
        small_pages::turns(200).await;
        self.dirty(0).await;
        self.dirty(0).await;
        for source in self.sessions[CLIENTS..].iter_mut().flatten() {
            source.read(None)?;
        }
        Ok(())
    }

    /// Whether every live session has its table and the RIB owes it nothing.
    async fn clean(&self) -> Result<(), String> {
        for (client, session) in self.sessions.iter().enumerate() {
            let Some(session) = session else { continue };
            let owed = self
                .ask(|reply| RibUpdate::TestQueryPeerOutboundOwed {
                    peer: id(client),
                    reply,
                })
                .await;
            let dirty = self.dirty(client).await;
            if !session.joining.is_empty()
                || dirty
                || owed.paged
                || owed.resync
                || owed.live_operation
                || !owed.refresh.is_empty()
                || !owed.end_of_rib.is_empty()
                || !owed.owed.is_empty()
            {
                let joining = &session.joining;
                return Err(format!(
                    "{client}: dirty {dirty}, joining {joining:?}, {owed:?}"
                ));
            }
        }
        Ok(())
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
            quiet = if read == 0 && self.clean().await.is_ok() {
                quiet + 1
            } else {
                0
            };
            if quiet == QUIET_ROUNDS {
                return Ok(());
            }
        }
        let left = self.clean().await.err().unwrap_or_default();
        Err(format!("liveness: not quiet, {left}"))
    }

    /// What the RIB lists as sent to `client`.
    async fn listed(&self, client: usize) -> Table {
        let mut table = Table::new();
        let page = self
            .ask(|reply| RibUpdate::QueryRoutesPage {
                accept_releasing: false,
                live: false,
                scope: RouteQueryScope::Advertised { peer: id(client) },
                filter: None,
                after: None,
                expected_version: None,
                page_size: 1000,
                reply,
            })
            .await
            .expect("one page");
        table.extend(page.routes.iter().map(unicast_row));
        macro_rules! list {
            ($query:ident, $row:ident) => {
                let page = self
                    .ask(|reply| RibUpdate::$query {
                        scope: RouteQueryScope::Advertised { peer: id(client) },
                        filter: None,
                        after: None,
                        expected_version: None,
                        page_size: 1000,
                        reply,
                    })
                    .await
                    .expect("one page");
                table.extend(page.routes.iter().map($row));
            };
        }
        list!(QueryFlowSpecRoutesPage, rule_row);
        list!(QueryVpnRoutesPage, vpn_row);
        list!(QueryLabeledRoutesPage, labeled_row);
        list!(QueryEvpnRoutesPage, evpn_row);
        list!(QueryBgpLsRoutesPage, ls_row);
        list!(QueryRtcRoutesPage, rtc_row);
        table
    }

    /// The listing and the count of what `client` was sent.
    async fn check_reads(&self, client: usize, held: &Table) -> Result<(), String> {
        let plain: Table = held
            .iter()
            .map(|(key, value)| {
                let (value, _) = value.rsplit_once(" #").expect("an encoding");
                (key.clone(), value.to_owned())
            })
            .collect();
        let listed = self.listed(client).await;
        if plain != listed {
            let what = compare(&plain, &listed).err();
            return Err(format!(
                "listing: client {client}, against the list, {what:?}"
            ));
        }
        let mut want = BTreeMap::<F, u64>::new();
        for (fam, ..) in held.keys() {
            *want.entry(*fam).or_default() += 1;
        }
        let counts = self
            .ask(|reply| RibUpdate::QueryBmpPeerStats { reply })
            .await
            .adj_rib_out_post;
        let counted: BTreeMap<F, u64> = counts
            .get(&id(client))
            .into_iter()
            .flatten()
            .filter(|(_, count)| *count != 0)
            .map(|&(family, count)| (F::of(family), count))
            .collect();
        if want != counted {
            return Err(format!(
                "count: client {client} has {want:?}, counted {counted:?}"
            ));
        }
        Ok(())
    }

    /// Compare each client with what the RIB says and, with `again`, with a
    /// new session of its own.
    async fn check(&mut self, again: bool) -> Result<Vec<(usize, Table)>, String> {
        if !self.config.stays {
            for peer in self.restarted.clone() {
                self.up(peer, 9, false).await;
            }
        }
        for peer in 0..PEERS {
            self.apply(Op::End(peer)).await?;
        }
        self.settle().await?;
        let mut held = Vec::new();
        for (client, session) in self.sessions.iter().enumerate() {
            let Some(session) = session else { continue };
            if !session.unreplaced.is_empty() {
                return Err(format!("window: the refresh of {client} never ended"));
            }
            held.push((client, session.held.clone()));
        }
        for (client, held) in &held {
            self.check_reads(*client, held).await?;
        }
        if !again {
            return Ok(held);
        }
        let clients = held.iter().map(|row| row.0);
        let clients: Vec<_> = clients.filter(|&client| client < CLIENTS).collect();
        for &client in &clients {
            self.down(client).await;
        }
        self.unbounded = true;
        for &client in &clients {
            self.up(client, 9, false).await;
        }
        self.settle().await?;
        for (client, held) in &held {
            tally(held);
            let fresh = self.sessions[*client].as_ref().expect("reconnected");
            compare(held, &fresh.held).map_err(|what| format!("table: client {client} {what}"))?;
        }
        Ok(held)
    }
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

static ROWS: [AtomicUsize; F::ALL.len()] = [const { AtomicUsize::new(0) }; F::ALL.len()];
static LONG: AtomicUsize = AtomicUsize::new(0);
/// Selected routes of a neighbor that restarts, and sent rows that were
/// marked so at another time than the selected one.
static STALE: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];

fn tally(held: &Table) {
    for (key, value) in held {
        let at = F::ALL.iter().position(|fam| *fam == key.0).unwrap();
        ROWS[at].fetch_add(1, Ordering::Relaxed);
        let long = value.contains("long-lived true");
        LONG.fetch_add(usize::from(long), Ordering::Relaxed);
    }
}

/// Each selected route is a received one, marks included, and no received
/// key is without a selected route.
fn marks(manager: &RibManager) {
    let mut wrong = Vec::new();
    macro_rules! family {
        ($iter:ident, $get:ident, $best:expr, $($field:ident),+ $(,)?) => {
            for best in manager.loc_rib.$iter() {
                let same = (manager.ribs.get(&best.peer))
                    .and_then(|rib| rib.$get(&best.key()))
                    .is_some_and(|row| {
                        row.is_stale == best.is_stale
                            && row.attributes == best.attributes
                            && row.next_hop == best.next_hop
                            && row.origin_type == best.origin_type
                            && row.peer_router_id == best.peer_router_id
                            $(&& row.$field == best.$field)+
                    });
                if !same {
                    wrong.push(format!("{best:?}"));
                }
                STALE[0].fetch_add(usize::from(best.is_stale), Ordering::Relaxed);
            }
            for row in manager.ribs.values().flat_map(|rib| rib.$iter()) {
                if $best(row).is_none() {
                    wrong.push(format!("not selected: {row:?}"));
                }
            }
            for (peer, out) in &manager.adj_ribs_out {
                for row in out.$iter() {
                    match $best(row) {
                        None => wrong.push(format!("{peer} keeps {row:?}")),
                        Some(best) if best.peer == row.peer && best.is_stale != row.is_stale => {
                            STALE[1].fetch_add(1, Ordering::Relaxed);
                        }
                        Some(_) => {}
                    }
                }
            }
        };
    }
    let loc = &manager.loc_rib;
    family!(
        iter_vpn,
        get_vpn,
        |row: &VpnRibRoute| loc.get_vpn(&row.nlri.key()),
        status,
        nlri,
        link_local_next_hop,
        next_hop_scope
    );
    family!(
        iter_labeled,
        get_labeled,
        |row: &LabeledRibRoute| loc.get_labeled(&row.nlri.key()),
        is_llgr_stale,
        nlri,
        link_local_next_hop,
        next_hop_scope
    );
    family!(
        iter_evpn,
        get_evpn,
        |row: &EvpnRibRoute| loc.get_evpn(&row.key()),
        is_llgr_stale,
        route,
        link_local_next_hop
    );
    family!(
        iter_bgpls,
        get_bgpls,
        |row: &BgpLsRibRoute| loc.get_bgpls(&row.key()),
        is_llgr_stale,
        family,
        nlri
    );
    family!(
        iter_rtc,
        get_rtc,
        |row: &RtcRibRoute| loc.get_rtc(&row.key()),
        is_llgr_stale,
        nlri
    );
    assert!(wrong.is_empty(), "marks: {wrong:#?}");
}

fn random_body(rng: &mut Rng) -> Body {
    Body {
        pref: rng.byte(4),
        target: rng.byte(6),
        mark: rng.pick(&[0, 0, 0, 0, 0, 1, 2, 3, 4, 5]),
        size: rng.pick(&[0, 0, 1, 2, 3]),
        label: rng.byte(3),
    }
}

fn random_peer(rng: &mut Rng) -> Peer {
    let vpn = F::V4.bit() | F::Vpn4.bit() | F::Vpn6.bit();
    let (evpn, rtc) = (F::Evpn.bit(), F::Rtc.bit());
    Peer {
        families: rng.pick(&[
            EVERY,
            EVERY,
            EVERY & !rtc,
            vpn,
            vpn | rtc,
            evpn | rtc,
            evpn,
            F::V4.bit(),
            F::Vpn4.bit() | evpn | rtc,
            vpn | F::Lab4.bit() | F::Lab6.bit(),
            F::Ls.bit() | F::LsVpn.bit() | F::Rule.bit(),
        ]),
        role: rng.pick(&[Role::Client, Role::Client, Role::Plain, Role::External]),
        policy: if rng.one_in(2) { 0 } else { rng.byte(POLICIES) },
        capacity: rng.pick(&[1, 2, 3, 6, 64]),
        enhanced: rng.one_in(2),
        long_lived: !rng.one_in(3),
        small: rng.one_in(3),
        honors: !rng.one_in(4),
        add_path: rng.pick(&[0, 0, 0, 2, u32::MAX]),
        orr: rng.one_in(6),
    }
}

fn random_family(rng: &mut Rng, config: &Config, peer: usize) -> F {
    let families: Vec<F> = members(config.peers[peer].families).collect();
    rng.pick(&families)
}

fn random_update(rng: &mut Rng, config: &Config, peer: usize) -> Op {
    let fam = random_family(rng, config, peer);
    let none = (0, 0);
    let span = |rng: &mut Rng| (rng.byte(fam.keys()), rng.pick(&[1, 2, 5, 12, 28]));
    let (add, del) = match rng.below(4) {
        0 => (none, span(rng)),
        1 => (span(rng), span(rng)),
        _ => (span(rng), none),
    };
    Op::Update(peer, fam, add, random_body(rng), del)
}

fn random_op(rng: &mut Rng, config: &Config) -> Op {
    let client = rng.index(CLIENTS);
    let source = CLIENTS + rng.index(2);
    let any = rng.pick(&[source, source, client]);
    match rng.below(48) {
        0..=10 => random_update(rng, config, any),
        11..=14 => {
            let (span, none) = ((rng.byte(8), 1 + rng.byte(3)), (0, 0));
            let (add, del) = if rng.one_in(3) {
                (none, span)
            } else {
                (span, none)
            };
            Op::Update(client, F::Rtc, add, random_body(rng), del)
        }
        15 => Op::Down(any),
        16..=18 => Op::Up(any, rng.byte(8), rng.one_in(3)),
        19..=21 => Op::Restart(any, rng.one_in(2)),
        22 => Op::Omit(any, u16::try_from(rng.index(1 << F::ALL.len())).unwrap()),
        23 => Op::Role(any, rng.pick(&[Role::Client, Role::Plain, Role::External])),
        24 => Op::End(any),
        25..=26 => Op::Resend(any, random_family(rng, config, any), rng.byte(8)),
        27 => Op::Delete(any),
        28..=31 => Op::Read(client, rng.pick(&[Some(1), Some(2), None])),
        32..=34 => Op::Tick,
        35..=37 => Op::Turns(1 + rng.byte(12)),
        38 => Op::Refresh(client),
        39 => Op::Command(client),
        40..=41 => Op::Request(client, random_family(rng, config, client)),
        42 => Op::Policy(client, rng.byte(POLICIES)),
        43 => Op::Reload(rng.byte(POLICIES)),
        44 => Op::Slow(client, rng.one_in(2)),
        45 => Op::Encoding(client, rng.pick(&[0, 10])),
        46 => {
            let index = rng.byte(F::Evpn.keys());
            if rng.one_in(3) {
                Op::Uninject(index)
            } else {
                Op::Inject(index, random_body(rng))
            }
        }
        _ => Op::Topology(rng.one_in(2)),
    }
}

fn history(seed: u64) -> (Config, Vec<Op>) {
    let mut rng = Rng(seed ^ 0x0fa3_1e5d_0000_77aa);
    let mut peers: [Peer; PEERS] = std::array::from_fn(|_| random_peer(&mut rng));
    for client in 1..CLIENTS {
        if !rng.one_in(3) {
            peers[client] = Peer {
                capacity: peers[client].capacity,
                small: peers[client].small,
                ..peers[0]
            };
        }
    }
    for source in &mut peers[CLIENTS..] {
        source.families = EVERY;
        source.capacity = 4096;
        source.policy = 0;
        source.orr = false;
    }
    let mut holds = [0; 2];
    if rng.one_in(4) {
        for hold in &mut holds {
            *hold = (u16::from(rng.byte(255)) | u16::from(rng.byte(4)) << 8) & EVERY;
        }
    }
    let config = Config {
        hop_page: None,
        peers,
        credit: rng.pick(&[Some(16), Some(16), Some(40), None]),
        paced_from: rng.pick(&[Some(1), Some(1), Some(32)]),
        holds,
        long_time: rng.pick(&[3, 50_000]),
        stays: rng.one_in(2),
    };
    let mut ops = vec![Op::Topology(true)];
    for fam in F::ALL {
        let body = random_body(&mut rng);
        ops.push(Op::Update(CLIENTS, fam, (0, fam.keys()), body, (0, 0)));
        let body = random_body(&mut rng);
        let span = (rng.byte(fam.keys()), 6);
        ops.push(Op::Update(CLIENTS + 1, fam, span, body, (0, 0)));
    }
    for client in 0..CLIENTS {
        let span = (rng.byte(8), rng.byte(4));
        ops.push(Op::Update(
            client,
            F::Rtc,
            span,
            random_body(&mut rng),
            (0, 0),
        ));
    }
    for _ in 0..10 + rng.index(50) {
        let client = rng.index(CLIENTS);
        match rng.below(16) {
            // It returns without some interest and never ends its table.
            0 => ops.extend([
                Op::Restart(client, true),
                Op::Up(client, rng.byte(4), true),
                Op::Tick,
                Op::Tick,
                Op::Tick,
                Op::Tick,
            ]),
            1 => ops.push(Op::Resend(client, F::Rtc, rng.byte(4))),
            2 => {
                let fam = rng.pick(&[F::Vpn4, F::Vpn6, F::Lab4, F::Lab6, F::Evpn]);
                ops.push(Op::Relabel(
                    CLIENTS + rng.index(2),
                    fam,
                    rng.byte(fam.keys()),
                ));
            }
            // Its encoding changes, and again while the table is resent.
            3 => ops.extend([
                Op::Encoding(client, rng.pick(&[0, 10])),
                Op::Turns(rng.byte(8)),
                Op::Read(client, rng.pick(&[Some(1), None])),
                Op::Encoding(client, rng.pick(&[0, 10])),
            ]),
            _ => ops.push(random_op(&mut rng, &config)),
        }
    }
    (config, ops)
}

fn run(config: Config, ops: &[Op]) -> Result<usize, String> {
    let (behind, kept, _) = run_once(config, ops, false)?;
    let (_, fresh, _) = run_once(config, ops, true)?;
    if config.stays && kept != fresh {
        return Err(format!("refusals: {kept:?}, a new session has {fresh:?}"));
    }
    Ok(behind)
}

/// Returns the operations on a client that was behind and the refused routes.
/// The clients start over before the end with `again`.
type HistoryResult = (usize, Refusals, Vec<(usize, Table)>);
fn run_once(config: Config, ops: &[Op], again: bool) -> Result<HistoryResult, String> {
    let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("a paused runtime");
        runtime.block_on(async {
            let empties = again && !config.stays;
            let mut harness = Box::pin(Harness::new(config, empties)).await;
            for &op in ops {
                harness.apply(op).await?;
            }
            let held = harness.check(again).await?;
            if empties {
                for peer in 0..PEERS {
                    harness.delete(peer).await;
                }
                for _ in 0..4 {
                    harness.tick().await?;
                }
            }
            let Harness {
                tx,
                actor,
                behind,
                refusals,
                ..
            } = harness;
            drop(tx);
            if let Err(error) = actor.await {
                std::panic::resume_unwind(error.into_panic());
            }
            let refusals = std::mem::take(&mut *refusals.lock().unwrap());
            Ok((behind, refusals, held))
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

#[test]
fn reflected_families_end_with_a_new_sessions_table() {
    let seeds = std::env::var("BEHIND_CLIENT_SEEDS").map_or(0..HISTORIES, |_| seeds());
    let threads = std::env::var("BEHIND_CLIENT_THREADS").map_or(2, |n| n.parse().unwrap());
    let next = AtomicU64::new(seeds.start);
    let behind = AtomicUsize::new(0);
    let failures = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= seeds.end {
                        break;
                    }
                    let (config, ops) = history(seed);
                    match run(config, &ops) {
                        Ok(one) => {
                            behind.fetch_add(one, Ordering::Relaxed);
                        }
                        Err(reason) => failures.lock().unwrap().push((seed, reason)),
                    }
                }
            });
        }
    });
    let mut failures = failures.into_inner().unwrap();
    failures.sort();
    let histories = seeds.end - seeds.start;
    eprintln!(
        "{histories} histories, {} failed, {behind:?} operations on a client that was behind, \
         rows by family {ROWS:?}, long-lived {LONG:?}, refused {REFUSED:?}, \
         selected stale and sent with another mark {STALE:?}",
        failures.len(),
    );
    for (seed, reason) in &failures {
        let reason: String = reason.chars().take(700).collect();
        eprintln!("seed {seed}: {reason}");
    }
    if let Some((seed, reason)) = failures.first() {
        let (config, ops) = history(*seed);
        let ops = shrink(config, ops, reason);
        let reason = run(config, &ops).expect_err("the shrunk history fails");
        panic!("seed {seed}: {reason}\n{config:#?}\n{ops:#?}");
    }
    // A default run that misses one of these checks nothing about it.
    if histories >= HISTORIES {
        let seen = |count: &AtomicUsize| count.load(Ordering::Relaxed) > 0;
        assert!(seen(&behind) && seen(&LONG) && seen(&REFUSED));
        assert!(ROWS.iter().chain(&STALE[..1]).all(seen));
    }
}

/// A turn can finish between destinations, not between their siblings.
fn check_hop_winners(manager: &RibManager) {
    if manager.source_departure.is_some() || !manager.pending_route_batches.is_empty() {
        return;
    }
    let mut unicast = HashMap::new();
    let mut vpn = HashMap::new();
    for rib in manager.ribs.values() {
        for row in rib.iter() {
            let best = unicast.entry(row.prefix).or_insert(row);
            if crate::best_path::best_path_cmp(row, best, crate::ValidationRanking::Off).is_lt() {
                *best = row;
            }
        }
        for row in rib.iter_vpn() {
            let best = vpn.entry(row.nlri.key()).or_insert(row);
            if crate::loc_rib::vpn_tiebreak(row, best).is_lt() {
                *best = row;
            }
        }
    }
    if !manager.selection_deferred((Afi::Ipv4, Safi::Unicast)) && !manager.release_owns_selection()
    {
        for (key, want) in unicast {
            let best = manager.loc_rib.get(&key).unwrap();
            assert_eq!(
                (best.peer, best.path_id, best.next_hop, best.status),
                (want.peer, want.path_id, want.next_hop, want.status),
                "{key:?}"
            );
        }
    }
    for (key, want) in vpn {
        if manager.selection_deferred(want.afi_safi()) {
            continue;
        }
        let best = manager.loc_rib.get_vpn(&key).unwrap();
        assert_eq!(
            (best.peer, best.path_id, best.next_hop, best.status),
            (want.peer, want.path_id, want.next_hop, want.status),
            "{key:?}"
        );
    }
}

/// Reuse the mixed histories, including RTC interest, GR, joins, refresh
/// and policy changes. Only the final reachability snapshot is installed
/// on the second daemon, before it learns any routes.
#[test]
fn next_hop_histories_match_a_fresh_reflector() {
    // Bursts must queue behind a walk; a departed peer must not truncate
    // discovery of the remaining sources. Include both orderings repeatedly.
    for seed in (0_u64..48)
        .chain(900_000..900_006)
        .chain([900_028, 900_095])
    {
        let (mut config, ops) = history(seed);
        let burst = seed >= 900_000;
        let mut rng = if burst {
            Rng(seed.wrapping_mul(0x9e37_79b9) ^ 0x51ce_b00c)
        } else {
            Rng(seed ^ 0xbcda_1042)
        };
        if burst {
            config.hop_page = Some(rng.pick(&[1, 1, 2, 3, 7, 1024]));
        }
        let mut lived = Vec::new();
        let mut last = 0;
        for (at, &op) in ops.iter().enumerate() {
            if burst && at > 8 && rng.one_in(3) {
                for _ in 0..rng.pick(&[1, 1, 2, 4]) {
                    last = match rng.below(6) {
                        0 => 0,
                        1 => (1 << (PEERS * 2)) - 1,
                        _ => u16::try_from(rng.below(1 << (PEERS * 2))).unwrap(),
                    };
                    lived.push(Op::NextHop(last));
                    if rng.one_in(2) {
                        lived.push(Op::Turns(rng.byte(6)));
                    }
                }
            } else if !burst && rng.one_in(4) {
                last = u16::try_from(rng.below(1 << (PEERS * 2))).unwrap();
                lived.push(Op::NextHop(last));
            }
            lived.push(op);
        }
        if burst {
            run_once(config, &lived, false).unwrap_or_else(|why| panic!("seed {seed}: {why}"));
        }
        let mut fresh = vec![Op::NextHop(last)];
        fresh.extend(ops);
        let run = |steps: &[Op]| {
            run_once(config, steps, true).unwrap_or_else(|why| panic!("seed {seed}: {why}"))
        };
        let (_, _, before) = run(&lived);
        let (_, _, after) = run(&fresh);
        assert_eq!(before.len(), after.len(), "seed {seed}");
        for ((peer, held), (other, expected)) in before.iter().zip(&after) {
            assert_eq!(peer, other, "seed {seed}");
            compare(held, expected).unwrap_or_else(|why| panic!("seed {seed} peer {peer}: {why}"));
        }
    }
}
