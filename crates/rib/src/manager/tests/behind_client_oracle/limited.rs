//! The paged and the wide histories with outbound limits and outbound route
//! filters in every mix.
//!
//! Clients push filters for IPv4 and IPv6 in every form that the wire allows:
//! single entries, removals, a new list in one message, several groups, a
//! malformed entry and a group above the entry limit, each with `IMMEDIATE`
//! or `DEFER`. Some clients wait with their first ROUTE-REFRESH. Limits cover
//! both families and come from the neighbor or its peer group. Conditions are
//! present or absent, exact or a range, one or two at a time.
//!
//! Besides the comparison with a new session: no envelope that follows a
//! filter change names a route the filter denies, no route comes before the
//! first ROUTE-REFRESH, an IPv6 table never passes its limit, and once all is
//! quiet the reported usage is what the client holds and a limit that reports
//! nothing withheld withholds nothing.
//!
//! A `DEFER` change leaves old rows until the next refresh, so the comparison
//! asks for one first. All other changes must settle without help.

use std::cell::RefCell;

use rustbgpd_wire::{AddressPrefixOrf, OrfAction, OrfMatch, WhenToRefresh};

use super::small_pages::Op as Paged;
use super::*;

const LIMITED_HISTORIES: u64 = 240;
/// Each runs twice, with and without the stop.
const STOP_HISTORIES: u64 = 120;
const V4_FILTER: u8 = 1;
const V6_FILTER: u8 = 2;
/// The client sends no ROUTE-REFRESH by itself when it connects.
const LATE: u8 = 4;
const UNICAST: [Fam; 2] = [Fam::V4, Fam::V6];

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Setup {
    on: bool,
    filters: [u8; CLIENTS],
    pub(super) limits6: [u8; CLIENTS],
    /// Clients whose limits come from a peer group.
    grouped: u8,
    condition: u8,
    /// The history ends with a stop of the daemon.
    pub(super) stop: bool,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Change {
    Add(u8, u64),
    Remove(u8),
    RemoveAll,
    /// A new list in one group.
    List(u64),
    /// Two groups of one message.
    Two(u64),
    Malformed(u64),
    /// A group above the entry limit, then an accepted one or none.
    TooMany(Option<u64>),
    /// A When-to-refresh value that RFC 5291 does not define.
    Unknown,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Op {
    Filter {
        client: usize,
        six: bool,
        defer: bool,
        change: Change,
    },
    Limit6(usize, u8),
}

/// Permit, prefix, minimum and maximum length.
type Entry = (bool, Prefix, u8, u8);

/// What a client's session installed, read as RFC 5292 section 6 says.
#[derive(Clone, Debug, Default)]
pub(super) struct Filter(BTreeMap<u32, Entry>);

impl Filter {
    fn permits(&self, route: Prefix) -> bool {
        let bits = |prefix: Prefix| match prefix {
            Prefix::V4(p) => (u128::from(u32::from(p.addr)) << 96, 32),
            Prefix::V6(p) => (u128::from(p.addr), 128),
        };
        let (address, most) = bits(route);
        let length = route.prefix_len();
        let found = self.0.values().find(|(_, prefix, min, max)| {
            let own = prefix.prefix_len();
            let same = own == 0 || (bits(*prefix).0 ^ address) >> (128 - u32::from(own)) == 0;
            let fits = match (*min, *max) {
                (0, 0) => length == own,
                (min, 0) => (min..=most).contains(&length),
                (min, max) => (min..=max).contains(&length),
            };
            same && length >= own && fits
        });
        self.0.is_empty() || found.is_some_and(|entry| entry.0)
    }
}

/// What one session's client checks in the envelopes it reads.
#[derive(Default)]
pub(super) struct Watch {
    /// The list in use and those that came since, each with the envelopes
    /// that were unread then. Empty when nothing is checked.
    lists: [VecDeque<(usize, Filter)>; 2],
    /// The family waits for the client's first ROUTE-REFRESH.
    closed: [bool; 2],
    /// The envelopes that were unread when that request went out. They are
    /// older, so they may not have routes of the family either.
    early: [usize; 2],
    /// A `DEFER` change that no refresh followed.
    deferred: [bool; 2],
    /// The IPv6 limit in use and those since, in the same way.
    limits6: VecDeque<(usize, usize)>,
    /// The most IPv6 prefixes the client may hold, as [`Link::allowance`].
    allowance6: usize,
}

fn prefixes(table: &Table, fam: Fam) -> BTreeSet<&str> {
    let keys = table.keys();
    keys.filter(|key| key.0 == fam && key.1 != UNSENT)
        .map(|key| key.1.as_str())
        .collect()
}

fn parse(key: &Key) -> Prefix {
    let (address, length) = key.1.split_once('/').unwrap();
    let length = length.parse().unwrap();
    match address.parse().unwrap() {
        IpAddr::V4(address) => Prefix::V4(Ipv4Prefix::new(address, length)),
        IpAddr::V6(address) => Prefix::V6(Ipv6Prefix::new(address, length)),
    }
}

/// One more envelope was read: start what waited only for it.
fn advance<T>(queue: &mut VecDeque<(usize, T)>) {
    for (unread, _) in queue.iter_mut().skip(1) {
        *unread -= 1;
    }
    start(queue);
}

fn start<T>(queue: &mut VecDeque<(usize, T)>) {
    while queue.get(1).is_some_and(|next| next.0 == 0) {
        queue.pop_front();
    }
}

impl Watch {
    pub(super) fn on(&self) -> bool {
        !self.limits6.is_empty()
    }

    /// Whether `fam` still waits for the client's first ROUTE-REFRESH.
    pub(super) fn waits(&self, fam: Fam) -> bool {
        let family = UNICAST.iter().position(|unicast| *unicast == fam);
        family.is_some_and(|family| self.closed[family])
    }

    /// The client applied one envelope, which announced `rows`, and now holds
    /// `held`.
    pub(super) fn read(&mut self, held: &Table, rows: &[Key]) -> Result<(), String> {
        for key in rows {
            let Some(family) = UNICAST.iter().position(|fam| *fam == key.0) else {
                continue;
            };
            if self.closed[family] || self.early[family] > 0 {
                return Err(format!("gate: {key:?} before the first ROUTE-REFRESH"));
            }
            // The RIB can send more between its answer and the count of unread
            // envelopes, so any list since then may apply.
            let prefix = parse(key);
            if !self.lists[family]
                .iter()
                .any(|(_, list)| list.permits(prefix))
            {
                return Err(format!("filter: {key:?} is denied"));
            }
        }
        for lists in &mut self.lists {
            advance(lists);
        }
        for early in &mut self.early {
            *early = early.saturating_sub(1);
        }
        let now = prefixes(held, Fam::V6).len();
        if now > self.allowance6 {
            let allowance = self.allowance6;
            return Err(format!("limit6: {now} IPv6 prefixes, {allowance} allowed"));
        }
        self.lower_allowance(held);
        let waiting = self.limits6.len();
        advance(&mut self.limits6);
        if self.limits6.len() != waiting {
            self.allowance6 = self.limits6[0].1.max(now);
        }
        Ok(())
    }

    /// A withdrawal above the limit makes no room for another prefix.
    pub(super) fn lower_allowance(&mut self, held: &Table) {
        let least = prefixes(held, Fam::V6).len().max(self.limits6[0].1);
        self.allowance6 = self.allowance6.min(least);
    }

    /// `unread` as for [`new_limit_from`].
    fn set_limit6(&mut self, unread: [usize; 2], limit: u8, held: &Table) {
        let limit = most(limit);
        let old = self.limits6.back().map_or(limit, |last| last.1);
        self.limits6
            .push_back((new_limit_from(old, limit, unread), limit));
        start(&mut self.limits6);
        if self.limits6.len() == 1 {
            self.allowance6 = limit.max(prefixes(held, Fam::V6).len());
        }
    }

    /// The client asked for `fam`, with `unread` envelopes still to read.
    pub(super) fn refreshed(&mut self, fam: Fam, unread: usize) {
        if let Some(family) = UNICAST.iter().position(|unicast| *unicast == fam) {
            if std::mem::take(&mut self.closed[family]) {
                self.early[family] = unread;
            }
            self.deferred[family] = false;
        }
    }
}

/// Under a limit the client has as many prefixes as the limit admits, and all
/// of them if the RIB says that it withholds none (`open`). Returns `held`
/// with the IPv6 rows that only the limit keeps back.
pub(super) fn complete(
    client: usize,
    held: &Table,
    fresh: &Table,
    limit6: u8,
    open: &[(usize, Fam)],
) -> Result<Table, String> {
    for fam in UNICAST {
        let (has, wants) = (prefixes(held, fam), prefixes(fresh, fam));
        if open.contains(&(client, fam)) && has.len() < wants.len() {
            return Err(format!(
                "silent: client {client} lacks {:?} and no limit blocks",
                wants.difference(&has).collect::<Vec<_>>()
            ));
        }
        if fam == Fam::V6 && has.len() < wants.len().min(most(limit6)) {
            return Err(format!(
                "limit6: client {client} has {has:?} of {wants:?} under {limit6}"
            ));
        }
    }
    let has = prefixes(held, Fam::V6);
    let mut all = held.clone();
    if limit6 != 0 {
        let withheld = fresh
            .iter()
            .filter(|(key, _)| key.0 == Fam::V6 && !has.contains(key.1.as_str()));
        all.extend(withheld.map(|(key, value)| (key.clone(), value.clone())));
    }
    Ok(all)
}

fn entry(seed: u64, six: bool) -> Entry {
    let mut rng = Rng(seed);
    let index = rng.byte(if six { FEW } else { PREFIXES });
    let (whole, one, half, length) = if six {
        let net = |third, length| {
            Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::new(0x2001, 0xdb8, third, 0, 0, 0, 0, 0),
                length,
            ))
        };
        (net(0, 32), v6(index), net(u16::from(index), 47), 48)
    } else {
        let net =
            |third, length| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 200, third, 0), length));
        let half = net(index, 18 + index % 4);
        (net(0, 16), Prefix::V4(v4(index)), half, 24)
    };
    let permit = rng.one_in(2);
    match rng.below(8) {
        0..=2 => (permit, one, 0, 0),
        3..=4 => (permit, half, 0, length),
        5 => (permit, half, length, 0),
        6 => (permit, whole, length, length),
        // Well formed, and never matches.
        _ => (permit, half, 0, 8),
    }
}

/// An ordinary list: some denials or permits, and mostly a rule for the rest.
fn list(seed: u64, six: bool) -> BTreeMap<u32, Entry> {
    let mut rng = Rng(seed);
    let mut list = BTreeMap::new();
    for _ in 0..=rng.below(5) {
        list.insert(u32::from(rng.byte(12)), entry(rng.below(u64::MAX), six));
    }
    if !rng.one_in(4) {
        let all = if six {
            Prefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0))
        } else {
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))
        };
        list.insert(20, (true, all, 0, if six { 128 } else { 32 }));
    }
    list
}

fn wire((&sequence, entry): (&u32, &Entry)) -> AddressPrefixOrf {
    AddressPrefixOrf {
        action: OrfAction::Add,
        match_: if entry.0 {
            OrfMatch::Permit
        } else {
            OrfMatch::Deny
        },
        sequence,
        min_len: entry.2,
        max_len: entry.3,
        prefix: Some(entry.1),
    }
}

/// The entry of a list that removes `sequence` and its content.
fn remove(sequence: u32, entry: &Entry) -> AddressPrefixOrf {
    AddressPrefixOrf {
        action: OrfAction::Remove,
        ..wire((&sequence, entry))
    }
}

/// A group that replaces the list.
fn whole(list: &BTreeMap<u32, Entry>) -> Vec<AddressPrefixOrf> {
    let all = AddressPrefixOrf {
        action: OrfAction::RemoveAll,
        match_: OrfMatch::Permit,
        sequence: 0,
        min_len: 0,
        max_len: 0,
        prefix: None,
    };
    std::iter::once(all).chain(list.iter().map(wire)).collect()
}

/// The groups of one message, and the list after it.
fn message(
    change: Change,
    six: bool,
    Filter(mut installed): Filter,
) -> (Vec<Vec<AddressPrefixOrf>>, Filter) {
    let groups = match change {
        Change::Add(sequence, seed) => {
            let new = (u32::from(sequence), entry(seed, six));
            installed.insert(new.0, new.1);
            vec![vec![wire((&new.0, &new.1))]]
        }
        Change::Remove(sequence) => {
            // One that is installed, if there is any.
            let at = usize::from(sequence) % installed.len().max(1);
            let sequence = installed.keys().nth(at).copied();
            let sequence = sequence.unwrap_or(u32::from(at == 0));
            let old = installed.remove(&sequence);
            vec![vec![remove(
                sequence,
                &old.unwrap_or_else(|| entry(1, six)),
            )]]
        }
        Change::RemoveAll => {
            installed.clear();
            vec![whole(&installed)]
        }
        Change::List(seed) => {
            installed = list(seed, six);
            vec![whole(&installed)]
        }
        Change::Two(seed) => {
            installed = list(seed, six);
            let second = list(!seed, six);
            let groups = vec![whole(&installed), second.iter().map(wire).collect()];
            installed.extend(second);
            groups
        }
        Change::Malformed(seed) => {
            installed.clear();
            let mut group: Vec<_> = list(seed, six).iter().map(wire).collect();
            let last = group.last_mut().expect("a list has entries");
            (last.min_len, last.max_len) = (30, 29);
            vec![group]
        }
        Change::TooMany(seed) => {
            let one = entry(1, six);
            let mut groups = vec![(100..=100 + 4096).map(|n| wire((&n, &one))).collect()];
            if let Some(seed) = seed {
                installed = list(seed, six);
                groups.push(whole(&installed));
            }
            groups
        }
        Change::Unknown => {
            installed.clear();
            vec![whole(&list(7, six))]
        }
    };
    (groups, Filter(installed))
}

impl Setup {
    /// Keep the first two clients otherwise groupable for the sole-session
    /// histories, and let them run to their normal end.
    pub(super) fn make_sole(&mut self) {
        self.stop = false;
        self.filters[0] = 0;
        self.filters[1] = 0;
        self.grouped &= !0b11;
    }

    pub(super) fn on(&self) -> bool {
        self.on
    }

    pub(super) fn registration(&self, client: usize, update: &mut RibUpdate) {
        if !self.on || client >= CLIENTS {
            return;
        }
        match update {
            RibUpdate::PeerUp {
                negotiated_orf_recv,
                ..
            } => {
                let families = UNICAST.iter().enumerate();
                *negotiated_orf_recv = families
                    .filter(|(bit, _)| self.filters[client] & (1 << bit) != 0)
                    .map(|(_, fam)| fam.afi_safi())
                    .collect();
            }
            RibUpdate::SetPeerPolicyContext { peer_group, .. }
                if self.grouped & (1 << client) != 0 =>
            {
                *peer_group = Some(format!("group{client}"));
            }
            _ => {}
        }
    }

    /// The installed limits of both families, by neighbor or peer group.
    pub(super) fn limits(
        &self,
        limits: [u8; CLIENTS],
        limits6: [u8; CLIENTS],
    ) -> Option<OutboundPrefixLimitConfig> {
        if !self.on {
            return None;
        }
        let mut config = OutboundPrefixLimitConfig::default();
        for client in 0..CLIENTS {
            let pair = OutboundPrefixLimitPair {
                ipv4: std::num::NonZeroU32::new(limits[client].into()),
                ipv6: std::num::NonZeroU32::new(limits6[client].into()),
            };
            if pair == OutboundPrefixLimitPair::default() {
                continue;
            }
            if self.grouped & (1 << client) != 0 {
                config.groups.insert(format!("group{client}"), pair);
            } else {
                let endpoint = id(client).endpoint().expect("a live peer");
                config.neighbors.insert(endpoint, pair);
            }
        }
        Some(config)
    }

    /// Turn the plain condition into another kind.
    pub(super) fn conditions(&self, set: &mut crate::ConditionalAdvertisementSet) {
        let first = &mut set.definitions[0];
        if self.condition & 1 != 0 {
            first.advertise_if = crate::ConditionalAdvertiseIf::Absent;
        }
        if self.condition & 2 != 0 {
            // Ordinary routes, which come and go all the time.
            first.condition_prefixes = vec![PrefixSetEntry {
                prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 200, 40, 0), 22)),
                ge: None,
                le: Some(24),
            }];
        }
        if self.condition & 4 != 0 {
            let mut second = first.clone();
            second.name = Arc::from("second");
            second.condition_prefixes = vec![PrefixSetEntry::exact(Prefix::V4(v4(3)))];
            let mut statements = [deny_statement(v4(0)), deny_statement(v4(20))];
            statements[0].prefix = Some(v6(1));
            for statement in &mut statements {
                statement.action = PolicyAction::Permit;
            }
            second.advertise_policy = PolicyChain::new(vec![Policy {
                entries: statements.to_vec(),
                default_action: PolicyAction::Deny,
            }]);
            for names in set.attachments.values_mut() {
                names.push(second.name.clone());
            }
            set.definitions.push(second);
        }
    }
}

impl Harness {
    /// The RIB took the client's registration.
    pub(super) async fn limited_registered(&mut self, client: usize) {
        let setup = self.config.limited;
        if !setup.on || client >= CLIENTS {
            return;
        }
        let limit6 = self.limits6[client];
        let bits = setup.filters[client];
        let watch = &mut self.sessions[client].as_mut().unwrap().watch;
        watch.set_limit6([0; 2], limit6, &Table::new());
        for (family, lists) in watch.lists.iter_mut().enumerate() {
            lists.push_back((0, Filter::default()));
            watch.closed[family] = bits & (1 << family) != 0;
        }
        for (family, six) in [false, true].into_iter().enumerate() {
            if bits & (1 << family) == 0 {
                continue;
            }
            // The session of the comparison always asks.
            if !self.unbounded && bits & LATE != 0 {
                self.filters[client][family] = Filter::default();
                continue;
            }
            let list = self.filters[client][family].clone();
            let unread = self.sessions[client].as_ref().unwrap().rx.len();
            self.push(
                client,
                six,
                WhenToRefresh::Immediate,
                vec![whole(&list.0)],
                list,
            )
            .await
            .expect("the list fits");
            let watch = &mut self.sessions[client].as_mut().unwrap().watch;
            watch.refreshed(UNICAST[family], unread);
        }
    }

    /// Send one ORF message that makes the list `list`.
    async fn push(
        &mut self,
        client: usize,
        six: bool,
        when: WhenToRefresh,
        groups: Vec<Vec<AddressPrefixOrf>>,
        list: Filter,
    ) -> Result<(), String> {
        let (afi, safi) = UNICAST[usize::from(six)].afi_safi();
        let session_id = self.sessions[client].as_ref().unwrap().session_id;
        let answer = self
            .ask(|reply| RibUpdate::PeerOrfUpdate {
                peer: id(client),
                session_id,
                afi,
                safi,
                when,
                groups,
                reply,
            })
            .await;
        self.filters[client][usize::from(six)] = list.clone();
        let session = self.sessions[client].as_mut().unwrap();
        let lists = &mut session.watch.lists[usize::from(six)];
        lists.push_back((session.rx.len(), list));
        start(lists);
        answer
    }

    pub(super) async fn apply_limited(&mut self, op: Op) -> Result<(), String> {
        match op {
            Op::Filter {
                client,
                six,
                defer,
                change,
            } => {
                let negotiated = self.config.limited.filters[client];
                if self.sessions[client].is_none() || negotiated & (V4_FILTER | V6_FILTER) == 0 {
                    return Ok(());
                }
                // The other family, if this one has no filter.
                let six = six == (negotiated & (1 << usize::from(six)) != 0);
                let family = usize::from(six);
                let installed = self.filters[client][family].clone();
                let (groups, list) = message(change, six, installed);
                let when = match (change, defer) {
                    (Change::Unknown, _) => WhenToRefresh::Unknown(9),
                    (_, true) => WhenToRefresh::Defer,
                    _ => WhenToRefresh::Immediate,
                };
                let unread = self.sessions[client].as_ref().unwrap().rx.len();
                let answer = self.push(client, six, when, groups, list).await;
                if answer.is_err() != matches!(change, Change::TooMany(_)) {
                    return Err(format!("answer: {change:?} got {answer:?}"));
                }
                let watch = &mut self.sessions[client].as_mut().unwrap().watch;
                let reset = matches!(change, Change::Malformed(_) | Change::Unknown);
                match change {
                    // Refused whole: nothing changes, and the gate stays.
                    Change::TooMany(None) => {}
                    _ if when == WhenToRefresh::Immediate => {
                        watch.refreshed(UNICAST[family], unread);
                    }
                    // A reset resends at once if the family is open.
                    _ => watch.deferred[family] = !reset || watch.closed[family],
                }
            }
            Op::Limit6(client, limit) => {
                self.finish_reload().await;
                if self.sessions[client].is_none() {
                    return Ok(());
                }
                let previous = std::mem::replace(&mut self.limits6[client], limit);
                let before = self.sessions[client].as_ref().unwrap().rx.len();
                if self.install_limits(None).await? {
                    let session = self.sessions[client].as_mut().unwrap();
                    let unread = [before, session.rx.len()];
                    session.watch.set_limit6(unread, limit, &session.held);
                } else {
                    self.limits6[client] = previous;
                }
            }
        }
        Ok(())
    }

    /// Ask for what a `DEFER` change or a missing first refresh holds back.
    pub(super) async fn ask_for_the_rest(&mut self) {
        for client in 0..CLIENTS {
            for (family, fam) in UNICAST.into_iter().enumerate() {
                let Some(session) = &mut self.sessions[client] else {
                    continue;
                };
                if !session.watch.closed[family] && !session.watch.deferred[family] {
                    continue;
                }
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
    }

    /// The RIB reports of each limit what the clients hold. Returns the limits
    /// that say they withhold nothing.
    pub(super) async fn check_usage(&self) -> Result<Vec<(usize, Fam)>, String> {
        let mut open = Vec::new();
        if !self.config.limited.on {
            return Ok(open);
        }
        for client in 0..CLIENTS {
            let Some(session) = &self.sessions[client] else {
                continue;
            };
            let state = self
                .ask(|reply| RibUpdate::QueryPeerOutboundState {
                    peer: id(client),
                    reply,
                })
                .await;
            assert_eq!(state.outbound_prefix_limits.len(), 2);
            let limits = [self.limits[client], self.limits6[client]];
            for ((fam, row), limit) in UNICAST
                .into_iter()
                .zip(&state.outbound_prefix_limits)
                .zip(limits)
            {
                let held = prefixes(&session.held, fam).len() as u64;
                let limit = (limit != 0).then_some(u32::from(limit));
                if row.usage != held || row.limit != limit {
                    return Err(format!(
                        "usage: client {client} holds {held} under {limit:?}, not {row:?}"
                    ));
                }
                if row.blocking && limit.is_none_or(|limit| held < u64::from(limit)) {
                    return Err(format!("blocking: client {client} has room: {row:?}"));
                }
                if limit.is_some() && !row.blocking {
                    open.push((client, fam));
                }
            }
        }
        Ok(open)
    }
}

fn change(rng: &mut Rng) -> Change {
    let seed = rng.below(u64::MAX);
    match rng.below(27) {
        0..=6 => Change::Add(rng.byte(12), seed),
        7..=10 => Change::Remove(rng.byte(12)),
        11..=13 => Change::RemoveAll,
        14..=18 => Change::List(seed),
        19..=20 => Change::Two(seed),
        21..=23 => Change::Malformed(seed),
        24 => Change::TooMany(rng.one_in(2).then_some(seed)),
        _ => Change::Unknown,
    }
}

fn limited_event(rng: &mut Rng) -> super::Op {
    let client = rng.index(CLIENTS);
    let source = rng.pick(&[CLIENTS, CLIENTS + 1]);
    match rng.below(20) {
        0..=7 => super::Op::Paged(Paged::Limited(Op::Filter {
            client,
            six: rng.one_in(4),
            defer: rng.one_in(3),
            change: change(rng),
        })),
        8..=10 => super::Op::Limit(client, rng.pick(&[0, 3, 10, 25, 45, 70])),
        11..=12 => super::Op::Paged(Paged::Limited(Op::Limit6(
            client,
            rng.pick(&[0, 1, 2, 3, 9]),
        ))),
        13 => super::Op::Condition(rng.one_in(2)),
        14 => super::Op::RouteRefresh(client, rng.pick(&UNICAST)),
        // Room under the limits.
        15..=16 => super::Op::Update {
            peer: source,
            fam: rng.pick(&[Fam::V4, Fam::V4, Fam::V6]),
            announce: (0, 0),
            body: (0, 0),
            withdraw: (rng.byte(FEW), rng.pick(&[1, 8, 40])),
        },
        17 => super::Op::Update {
            peer: source,
            fam: Fam::V6,
            announce: (rng.byte(FEW), 1 + rng.byte(FEW)),
            body: (rng.byte(3), 0),
            withdraw: (0, 0),
        },
        _ => super::Op::Paged(Paged::Turns(1 + rng.byte(10))),
    }
}

pub(super) fn limited_history(seed: u64) -> (Config, Vec<super::Op>) {
    let (mut config, ops) = if seed.is_multiple_of(2) {
        wide::wide_history(seed)
    } else {
        small_pages::paged_history(seed)
    };
    let mut rng = Rng(seed ^ 0x1234_5678_9abc_def0);
    config.limited = Setup {
        on: true,
        filters: std::array::from_fn(|_| {
            if rng.one_in(2) {
                rng.pick(&[V4_FILTER, V4_FILTER, V4_FILTER | V6_FILTER, V6_FILTER])
                    | rng.pick(&[0, 0, LATE])
            } else {
                0
            }
        }),
        limits6: std::array::from_fn(|_| rng.pick(&[0, 0, 1, 2, 3])),
        grouped: rng.byte(16),
        condition: rng.byte(8),
        stop: false,
    };
    for client in &mut config.clients {
        // This history has its own filters.
        client.families &= !wide::ORF;
        if !rng.one_in(3) {
            client.limit = rng.pick(&[3, 10, 20, 45]);
        }
        if rng.one_in(2) {
            client.families |= 0b10;
        }
        client.conditional |= rng.one_in(4);
    }
    let mut ops: Vec<_> = ops
        .into_iter()
        .flat_map(|op| {
            let count = rng.pick(&[0, 1, 1, 2]);
            let events: Vec<_> = (0..count).map(|_| limited_event(&mut rng)).collect();
            std::iter::once(op).chain(events)
        })
        .collect();
    // No later event can make up for what the last change leaves undone.
    for last in [false, true] {
        for client in 0..CLIENTS {
            let list = Change::List(rng.below(u64::MAX));
            ops.push(super::Op::Paged(Paged::Limited(Op::Filter {
                client,
                six: rng.one_in(4),
                defer: last && rng.one_in(2),
                change: if last { change(&mut rng) } else { list },
            })));
        }
        if !last {
            // Otherwise the list still waits, and the next change goes with it.
            for _ in 0..3 {
                ops.extend((0..CLIENTS).map(|client| super::Op::Read(client, None)));
                ops.push(super::Op::Tick);
            }
        }
    }
    (config, ops)
}

#[test]
fn clients_with_limits_and_filters_end_with_what_both_allow() {
    small_pages::check_histories_with(limited_history, LIMITED_HISTORIES);
}

thread_local! {
    /// What each client got on the new session that ended the last history.
    static WANTED: RefCell<Vec<Option<Table>>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn note_wanted(sessions: &[Option<Link>]) {
    let held = sessions.iter().take(CLIENTS);
    let held = held.map(|session| session.as_ref().map(|session| session.held.clone()));
    WANTED.set(held.collect());
}

impl Harness {
    /// The daemon stops here, as `main` does it: the RIB first gets word, then
    /// closes its output, and then the sessions end one after another. What
    /// each client reads is checked against the table that the same history
    /// gives it without a stop.
    pub(super) async fn stop(&mut self) -> Result<(), String> {
        for source in std::mem::take(&mut self.restarted) {
            self.up(source).await;
        }
        self.sync().await;
        self.sync().await;
        // Without the stop, a reload or the end of a restart time would still
        // change the tables.
        let now = tokio::time::Instant::now();
        let changing = self.reload.is_some() || self.fresh_until.is_some_and(|until| now < until);
        let mut rng = Rng(self.next_session ^ (self.txn << 8));
        let unread: Vec<usize> = (0..CLIENTS)
            .map(|client| self.sessions[client].as_ref().map_or(0, |s| s.rx.len()))
            .collect();
        self.ask(|reply| RibUpdate::BeginClose { reply }).await;
        small_pages::turns(rng.byte(20)).await;
        if rng.one_in(3) {
            self.tick().await?;
        }
        self.send(RibUpdate::CloseOutbound).await;
        self.sync().await;
        let queued = |sessions: &[Option<Link>]| -> Vec<usize> {
            let clients = sessions.iter().take(CLIENTS);
            clients
                .map(|s| s.as_ref().map_or(0, |s| s.rx.len()))
                .collect()
        };
        let closed = queued(&self.sessions);
        let mut order: Vec<usize> = (0..PEERS).collect();
        for at in (1..PEERS).rev() {
            order.swap(at, rng.index(at + 1));
        }
        for peer in order {
            if let Some(session) = &self.sessions[peer] {
                self.send(RibUpdate::PeerDown {
                    peer: id(peer),
                    session_id: session.session_id,
                })
                .await;
            }
            small_pages::turns(rng.byte(4)).await;
        }
        for _ in 0..3 {
            self.tick().await?;
        }
        if queued(&self.sessions) != closed {
            return Err(format!(
                "closed: {closed:?} envelopes at the close, then {:?}",
                queued(&self.sessions)
            ));
        }
        self.read_to_the_end(&unread, changing)
    }

    /// Every client reads what was queued for it. `unread` envelopes of each
    /// are older than the stop.
    fn read_to_the_end(&mut self, unread: &[usize], changing: bool) -> Result<(), String> {
        let wanted = WANTED.take();
        for client in 0..CLIENTS {
            let (Some(session), Some(wanted)) = (&mut self.sessions[client], &wanted[client])
            else {
                continue;
            };
            // Without the stop these would still have changed the table.
            let changing = changing || self.attached[client] && self.config.settle_ms > 0;
            let limits = [self.limits[client], self.limits6[client]];
            let asks: [bool; 2] =
                std::array::from_fn(|at| session.watch.closed[at] || session.watch.deferred[at]);
            let mut gone = BTreeSet::new();
            for at in 0.. {
                let Ok(update) = session.rx.try_recv() else {
                    break;
                };
                let counts = at >= unread[client] && !changing;
                if counts {
                    // What each withdrawn path was: its path ID says nothing.
                    for key in rows(&update).0 {
                        if let Some(value) = session.held.get(&key) {
                            gone.insert((key.0, key.1, value.clone()));
                        }
                    }
                }
                session.apply(&update)?;
                if !counts {
                    continue;
                }
                for &family in &update.end_of_rib {
                    let fam = Fam::of(family);
                    let at = UNICAST.iter().position(|unicast| *unicast == fam);
                    if at.is_some_and(|at| asks[at]) {
                        continue;
                    }
                    let most = at.map_or(usize::MAX, |at| most(limits[at]));
                    let (has, whole) = (prefixes(&session.held, fam), prefixes(wanted, fam));
                    if unfinished(&has, &whole, most) {
                        return Err(format!(
                            "untrue: client {client} got the End-of-RIB of {fam:?} without {:?}",
                            whole.difference(&has).collect::<Vec<_>>()
                        ));
                    }
                }
            }
            let (held, wanted) = (paths(&session.held), paths(wanted));
            for (fam, key, value) in gone {
                let at = UNICAST.iter().position(|unicast| *unicast == fam);
                if at.is_some_and(|at| asks[at]) {
                    continue;
                }
                // At its limit a route that came back can be refused, but
                // never one path of a prefix that the client has.
                let count = prefixes(&session.held, fam).len();
                let full = at.is_some_and(|at| count >= most(limits[at]));
                let [has, wants] = [&held, &wanted].map(|table| {
                    table
                        .get(&(fam, key.as_str()))
                        .map_or(&[][..], Vec::as_slice)
                });
                if lost(&value, has, wants) && !(full && has.is_empty()) {
                    return Err(format!("wrong: client {client} lost {fam:?} {key} {value}"));
                }
            }
        }
        Ok(())
    }
}

/// An End-of-RIB is untrue if prefixes of the `whole` table are missing and no
/// limit keeps them back. Prefixes of no such table make up for none.
fn unfinished(has: &BTreeSet<&str>, whole: &BTreeSet<&str>, most: usize) -> bool {
    has.intersection(whole).count() < whole.len().min(most)
}

/// The client has no path of a wanted prefix, or too few, and lacks the one
/// that was withdrawn.
fn lost(withdrawn: &str, has: &[&str], wants: &[&str]) -> bool {
    let count = |paths: &[&str]| paths.iter().filter(|path| **path == withdrawn).count();
    has.len() < wants.len() && (has.is_empty() || count(has) < count(wants))
}

#[test]
fn a_stop_that_loses_one_path_or_ends_an_odd_table_is_found() {
    assert!(lost("a", &["b"], &["a", "b"]));
    assert!(lost("a", &["a"], &["a", "a"]));
    assert!(lost("a", &[], &["b"]));
    // Replaced, moved to another path ID, or not wanted any more.
    assert!(!lost("a", &["b"], &["a"]));
    assert!(!lost("a", &["a"], &["a", "b"]));
    assert!(!lost("a", &["b"], &["b"]));
    let set = BTreeSet::from;
    assert!(unfinished(&set(["a", "x"]), &set(["a", "b"]), usize::MAX));
    assert!(!unfinished(&set(["a", "x"]), &set(["a", "b"]), 1));
}

/// An envelope with these IPv6 prefixes.
fn announce(keys: &[u8]) -> OutboundRouteUpdate {
    let rows = keys.iter().map(|&index| {
        let mut row = make_route_with_lp(v4(0), addr(CLIENTS), 100);
        row.prefix = v6(index);
        row
    });
    OutboundRouteUpdate {
        announce: rows.collect::<Vec<_>>().into(),
        ..Default::default()
    }
}

fn watched_session() -> Link {
    let mut watch = Watch::default();
    watch.set_limit6([0; 2], 0, &Table::new());
    for lists in &mut watch.lists {
        lists.push_back((0, Filter::default()));
    }
    Link {
        rx: mpsc::channel(1).1,
        session_id: 1,
        enhanced: false,
        held: Table::new(),
        joining: BTreeSet::new(),
        filler_due: false,
        allowance: usize::MAX,
        limit: usize::MAX,
        new_limits: VecDeque::new(),
        outgrown: false,
        unreplaced: BTreeMap::new(),
        watch,
    }
}

#[test]
fn a_route_older_than_the_first_request_is_found() {
    // Two envelopes are unread when the request goes out.
    for (older, allowed) in [(0, false), (1, false), (2, true)] {
        let mut client = watched_session();
        client.watch.closed[1] = true;
        client.watch.refreshed(Fam::V6, 2);
        // A later request does not make an open family wait again.
        client.watch.refreshed(Fam::V6, 9);
        for _ in 0..older {
            client.apply(&OutboundRouteUpdate::default()).unwrap();
        }
        let read = client.apply(&announce(&[1]));
        assert_eq!(read.is_ok(), allowed, "{older} {read:?}");
    }
}

#[test]
fn a_new_prefix_above_a_lowered_limit_is_found() {
    // Four prefixes under a limit of three: one that goes makes no room.
    for (gone, allowed) in [(1, false), (2, true)] {
        let mut client = watched_session();
        client.apply(&announce(&[0, 1, 2, 3])).unwrap();
        client.watch.set_limit6([0; 2], 3, &client.held);
        let mut update = announce(&[4]);
        update.withdraw = (0..gone).map(|index| (v6(index), 0)).collect();
        let read = client.apply(&update);
        assert_eq!(read.is_ok(), allowed, "{gone} {read:?}");
    }
}

#[test]
fn a_page_beside_a_new_limit_may_use_the_larger_one() {
    // Two envelopes of these sizes. The first was unread ahead of the
    // request, both were unread behind its answer.
    for (old, new, sizes, allowed) in [
        (1, 3, [1, 2], true),
        (1, 3, [2, 0], false),
        (1, 3, [1, 3], false),
        (3, 1, [1, 2], true),
        (3, 1, [1, 3], false),
    ] {
        for six in [false, true] {
            let mut client = watched_session();
            let set = |client: &mut Link, unread, limit| {
                if six {
                    client.watch.set_limit6(unread, limit, &client.held);
                } else {
                    client.set_limit(unread, limit);
                }
            };
            set(&mut client, [0; 2], old);
            set(&mut client, [1, 2], new);
            let mut next = 0..;
            let read = sizes.into_iter().try_for_each(|size| {
                let keys: Vec<u8> = next.by_ref().take(size).collect();
                let mut update = announce(&keys);
                if !six {
                    let rows = Arc::make_mut(&mut update.announce);
                    for (row, &index) in rows.iter_mut().zip(&keys) {
                        row.prefix = Prefix::V4(v4(index));
                    }
                }
                client.apply(&update)
            });
            assert_eq!(
                read.is_ok(),
                allowed,
                "{old} to {new}, {sizes:?}, IPv6 {six}: {read:?}"
            );
        }
    }
}

fn stopped_history(seed: u64) -> (Config, Vec<super::Op>) {
    let (mut config, mut ops) = limited_history(seed);
    config.limited.stop = true;
    // Most stops come amid the history, while clients are behind.
    let mut rng = Rng(!seed);
    ops.truncate(1 + rng.index(ops.len()));
    (config, ops)
}

#[test]
fn a_stop_tells_no_client_something_untrue() {
    small_pages::check_histories_with(stopped_history, STOP_HISTORIES);
}

impl Harness {
    /// The attached conditions suppress what they control, and nothing else,
    /// by the routes that the sources have now.
    pub(super) async fn check_conditions(&mut self) -> Result<(), String> {
        let setup = self.config.limited;
        // Injected routes are candidates too, and are not recorded here.
        if !setup.on || wide::on() {
            return Ok(());
        }
        let routed = |index: u8| {
            let live = self.routes.iter().zip(&self.sessions);
            live.filter(|(_, session)| session.is_some())
                .any(|(routes, _)| routes.contains_key(&(Fam::V4, index)))
        };
        let first = if setup.condition & 2 != 0 {
            (40..44).any(routed)
        } else {
            self.condition && self.sessions[PEERS - 1].is_some()
        };
        let absent = setup.condition & 1 != 0;
        let mut suppressed: BTreeSet<Key> = BTreeSet::new();
        if first == absent {
            suppressed.extend((0..PREFIXES / 2).map(|index| unicast_key(Prefix::V4(v4(index)), 0)));
        }
        if setup.condition & 4 != 0 && routed(3) == absent {
            suppressed.insert(unicast_key(Prefix::V4(v4(20)), 0));
            suppressed.insert(unicast_key(v6(1), 0));
        }
        let gated: Vec<Table> = (0..CLIENTS)
            .filter(|&client| self.attached[client])
            .filter_map(|client| self.sessions[client].as_ref())
            .map(|session| session.held.clone())
            .collect();
        let attached = std::mem::take(&mut self.attached);
        self.install_conditions().await;
        self.settle().await?;
        let clients = (0..CLIENTS).filter(|&client| attached[client]);
        let clients = clients.filter(|&client| self.sessions[client].is_some());
        for (client, gated) in clients.zip(gated) {
            let mut open = self.sessions[client].as_ref().unwrap().held.clone();
            open.retain(|key, _| !suppressed.contains(&(key.0, key.1.clone(), 0)));
            if paths(&open) != paths(&gated) {
                return Err(format!(
                    "condition: client {client} has {:?}, not {:?}",
                    paths(&gated).keys().collect::<Vec<_>>(),
                    paths(&open).keys().collect::<Vec<_>>()
                ));
            }
        }
        self.attached = attached;
        Ok(())
    }
}
