//! One receiver inventory for both unicast soaks. Base and churn paths are
//! deterministic: validate before setting a bit, and clear it on withdrawal.
use super::*;
use rustbgpd_wire::capability::{AddPathFamily, AddPathMode};
use rustbgpd_wire::{RouteRefreshSubtype, COMMUNITY_LLGR_STALE, COMMUNITY_NO_EXPORT};

mod recovery;
mod special;

pub(super) static ENABLED: AtomicBool = AtomicBool::new(false);
// Reloads and recoveries never overlap. Readers check the generation at
// the actual wire boundary, before any subsequent UPDATE can repair it.
static ROUND: AtomicU32 = AtomicU32::new(0);
// The only IPv6 source, so its graceful restarts also keep, replay and sweep
// an IPv6 route.
pub(super) const V6_SOURCE: u32 = 3;
// Permission to withdraw. Receivers check it on arrival, because a loss that
// the next announcement repairs leaves no trace in a settled table.
static GONE: AtomicU32 = AtomicU32::new(u32::MAX);
static V6_LIVE: AtomicBool = AtomicBool::new(true);
pub(super) static CLOSING: AtomicBool = AtomicBool::new(false);
/// The one source whose base routes may leave receivers now.
pub(super) fn gone(source: Option<u32>) {
    GONE.store(source.unwrap_or(u32::MAX), Ordering::Release);
}
fn want6(i: u32) -> Option<u32> {
    (i != V6_SOURCE && V6_LIVE.load(Ordering::Acquire)).then(|| tag(ROUND.load(Ordering::Acquire)))
}
// flagship_live.py holds the same floor for the recorded value.
const WRITER_BACKLOG_PREFIXES: u32 = 50_000;
// A single change must reach every receiver this soon. Full-table replays and
// timed promotion keep the wider limit.
const PROMPT: Duration = Duration::from_secs(5);
static SLOWEST_US: AtomicU64 = AtomicU64::new(0);
pub(super) fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}
fn rr() -> bool {
    ibgp_rr_asn() != 0
}
fn nonclient(i: u32) -> bool {
    rr() && matches!(i, 4 | 5)
}
pub(super) fn add_path(i: u32) -> bool {
    enabled() && rr() && i == 6
}
fn tag(round: u32) -> u32 {
    if rr() {
        0
    } else if round.is_multiple_of(2) {
        COMMUNITY_GEN_A
    } else {
        COMMUNITY_GEN_B
    }
}
fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("FAIL: live {msg}");
    std::process::exit(1)
}
fn plant(name: &str) -> bool {
    std::env::var("RELOADSTALL_PLANT").as_deref() == Ok(name)
}
async fn until(what: &str, ready: impl FnMut() -> bool) {
    within(what, Instant::now(), Duration::from_secs(60), ready).await;
}
async fn within(
    what: &str,
    since: Instant,
    limit: Duration,
    mut ready: impl FnMut() -> bool,
) -> Duration {
    loop {
        // Read the clock after the check: a late change must not pass
        // because the check itself started late.
        let done = ready();
        let took = since.elapsed();
        if took > limit {
            fail(format!("timeout: {what} after {took:?}"))
        }
        if done {
            return took;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
/// `since` is the time just before the change was sent.
async fn promptly(what: &str, since: Instant, ready: impl FnMut() -> bool) {
    note(within(what, since, PROMPT, ready).await);
}
fn note(took: Duration) {
    SLOWEST_US.fetch_max(took.as_micros() as u64, Ordering::Relaxed);
}
async fn send(stub: &Stub, msg: Message) {
    stub.tx
        .send(msg.into())
        .await
        .unwrap_or_else(|_| fail("writer closed"));
}
fn eor6() -> Message {
    withdraw6_msg(&[])
}

pub(super) fn open(open: &mut OpenMessage, i: u32, returning: bool) {
    recovery::capabilities(open, i, returning);
    if i == 8 {
        open.capabilities.push(Capability::EnhancedRouteRefresh);
    }
    if add_path(i) {
        open.capabilities
            .push(Capability::AddPath(vec![AddPathFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                send_receive: AddPathMode::Receive,
            }]));
    }
}

pub(super) fn negotiated(i: u32, open: &OpenMessage) -> bool {
    let caps = &open.capabilities;
    caps.contains(&Capability::RouteRefresh) && (i!=8 || caps.contains(&Capability::EnhancedRouteRefresh))
        && (i==2 || caps.iter().any(|c|matches!(c,Capability::GracefulRestart{families,..} if families.iter().any(|f|f.afi==Afi::Ipv4 && f.safi==Safi::Unicast))))
        && (matches!(i,2|3) || caps.iter().any(|c|matches!(c,Capability::LongLivedGracefulRestart(fs) if fs.iter().any(|f|f.afi==Afi::Ipv4 && f.safi==Safi::Unicast))))
        && (!add_path(i) || caps.iter().any(|c|matches!(c,Capability::AddPath(fs) if fs.iter().any(|f|f.afi==Afi::Ipv4 && f.safi==Safi::Unicast && f.send_receive!=AddPathMode::Receive))))
}

// Exact, order-independent attribute vocabulary. Validate once per source
// in an UPDATE, never once per NLRI in a packed 400-route announcement.
fn check_attrs(attrs: &[PathAttribute], source: u32, ipv6: bool) -> (u32, bool) {
    attributes(attrs, source, ipv6, false)
}
fn attributes(attrs: &[PathAttribute], source: u32, ipv6: bool, legacy: bool) -> (u32, bool) {
    let comm = observed_communities(attrs);
    let stale = comm.contains(&COMMUNITY_LLGR_STALE);
    let downgrade = stale && legacy;
    let marker = if rr() {
        0
    } else if comm.contains(&COMMUNITY_GEN_A) {
        COMMUNITY_GEN_A
    } else {
        COMMUNITY_GEN_B
    };
    let [_, _, hi, lo] = stub_addr(source).octets();
    let mut mask = 0;
    for a in attrs {
        let bit = match a {
            PathAttribute::Origin(Origin::Igp) => 1,
            PathAttribute::AsPath(p)
                if if rr() {
                    p.segments.is_empty()
                } else {
                    matches!(p.segments.as_slice(),[AsPathSegment::AsSequence(v)] if v.as_slice()==[stub_asn(source)])
                } =>
            {
                2
            }
            PathAttribute::NextHop(n) if !ipv6 && n.octets() == [10, 9, hi, lo] => 4,
            PathAttribute::MpReachNlri(m)
                if ipv6
                    && m.afi == Afi::Ipv6
                    && m.safi == Safi::Unicast
                    && m.next_hop == IpAddr::V6(stub_next_hop6(source))
                    && m.link_local_next_hop.is_none() =>
            {
                4
            }
            PathAttribute::LocalPref(v) if rr() && *v == if downgrade { 0 } else { 100 } => 8,
            PathAttribute::OriginatorId(n) if rr() && n.octets() == [240, 1, hi, lo] => 16,
            PathAttribute::ClusterList(ids)
                if rr() && ids.as_slice() == [Ipv4Addr::new(10, 0, 0, 1)] =>
            {
                32
            }
            PathAttribute::Communities(c)
                if c.len() == usize::from(!rr()) + usize::from(stale) + usize::from(downgrade)
                    && (rr() || c.contains(&marker))
                    && (!downgrade || c.contains(&COMMUNITY_NO_EXPORT)) =>
            {
                64
            }
            _ => fail(format!("source {source}: unexpected attribute {a:?}")),
        };
        if mask & bit != 0 {
            fail(format!("source {source}: duplicate {a:?}"))
        }
        mask |= bit;
    }
    if mask != (if rr() { 63 } else { 7 }) | (if !rr() || stale { 64 } else { 0 }) {
        fail(format!("source {source}: incomplete path {attrs:?}"))
    }
    (marker, stale)
}

#[derive(Default)]
struct Bits(Vec<u64>);
impl Bits {
    fn new(n: u32) -> Self {
        Self(vec![0; (n as usize).div_ceil(64)])
    }
    fn set(&mut self, k: usize, on: bool) -> bool {
        let word = &mut self.0[k / 64];
        let bit = 1 << (k % 64);
        let old = *word & bit != 0;
        if on {
            *word |= bit
        } else {
            *word &= !bit
        }
        old
    }
    fn count(&self) -> u32 {
        self.0.iter().map(|w| w.count_ones()).sum()
    }
}

#[derive(Default)]
pub(super) struct Table {
    present: Bits,
    version: Bits,
    stale: Bits,
    ids: Vec<u32>, // only the single negotiated receiver has these
    special: special::Paths,
    v6: Option<u32>,
    dynamic: bool,
    churn: [u16; 8],
    churn_b: [u16; 8],
    // When each churn block last appeared here or left.
    churn_at: [Option<Instant>; 8],
    // The end of this receiver's latest reload, restart or read pause.
    excused: Option<Instant>,
    eor: bool,
    eor6: bool,
    returning: bool,
    // A separate replay bitmap proves re-delivery, never repairs the live table.
    replay: Option<Bits>,
    inside: bool,
    lose: bool,
}

impl Table {
    pub(super) fn new(ctx: &Ctx, i: u32, returning: bool) -> Self {
        let n = ctx.totals[0];
        Self {
            present: Bits::new(n),
            version: Bits::new(n),
            stale: Bits::new(ctx.per_peer),
            returning,
            excused: Some(Instant::now()),
            ids: if add_path(i) {
                vec![0; (n + CHURNERS * CHURN_BLOCK) as usize]
            } else {
                vec![]
            },
            ..Self::default()
        }
    }
    pub(super) fn count(&self) -> u64 {
        u64::from(self.present.count())
    }
    fn complete(&self, ctx: &Ctx, i: u32) -> bool {
        let n = expected(ctx, i);
        let generation = tag(ROUND.load(Ordering::Acquire));
        self.present.count() == n
            && self.version.count() == if generation == COMMUNITY_GEN_B { n } else { 0 }
            && self.stale.count() == 0
    }
    fn end(&mut self, ctx: &Ctx, i: u32) {
        if !self.inside
            || !self.complete(ctx, i)
            || self
                .replay
                .take()
                .is_none_or(|b| b.count() != expected(ctx, i))
        {
            fail(format!("peer {i}: incomplete or unexpected refresh end"))
        }
        self.inside = false;
    }
    pub(super) fn marker(&mut self, ctx: &Ctx, i: u32, r: &RouteRefreshMessage) {
        if i != 8
            || r.afi() != Some(Afi::Ipv4)
            || r.safi() != Some(Safi::Unicast)
            || r.orf.is_some()
        {
            fail(format!("peer {i}: wrong marker {r:?}"))
        }
        match r.subtype() {
            RouteRefreshSubtype::BoRR if self.replay.is_some() && !self.inside => {
                self.inside = true
            }
            RouteRefreshSubtype::EoRR => self.end(ctx, i),
            _ => fail(format!("peer {i}: out-of-order marker {r:?}")),
        }
    }
    pub(super) fn apply(&mut self, ctx: &Ctx, i: u32, u: &ParsedUpdate, eor: bool) {
        if CLOSING.load(Ordering::Acquire) {
            return;
        }
        if eor {
            if self.inside && i != 8 {
                self.end(ctx, i);
            } else if self.eor {
                fail(format!("peer {i}: unsolicited EOR"))
            } else if self.returning && !self.complete(ctx, i) {
                fail(format!("peer {i}: incomplete returning table at EOR"))
            }
            if !self.eor {
                self.excused = Some(Instant::now());
            }
            self.eor = true;
            return;
        }
        let n = ctx.totals[0];
        let legacy = matches!(i, 2 | 3);
        let mut last = None;
        for (e, add) in u
            .withdrawn
            .iter()
            .map(|e| (e, false))
            .chain(u.announced.iter().map(|e| (e, true)))
        {
            let key = base_prefix_index(e.prefix, n);
            let (k, source) = if let Some(k) = key {
                (k, k as u32 / ctx.per_peer)
            } else {
                let [a, b, j, d] = e.prefix.addr.octets();
                if a == 172 && (16..24).contains(&b) && j < 16 && d == 0 && e.prefix.len == 24 {
                    let c = u32::from(b - 16);
                    (
                        (n + c * CHURN_BLOCK + u32::from(j)) as usize,
                        ctx.n_peers - CHURNERS + c,
                    )
                } else if self.special.apply(i, e, add.then_some(&u.attributes)) {
                    continue;
                } else if e.prefix == Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 7), 32)
                    && std::env::var("RELOADSTALL_NEIGHBOR_CHURN").as_deref() == Ok("1")
                {
                    if add {
                        check_attrs(&u.attributes, ctx.n_peers, false);
                    }
                    self.dynamic = add;
                    continue;
                } else {
                    fail(format!("peer {i}: unexpected {e:?}"))
                }
            };
            if source == i || nonclient(i) && nonclient(source) {
                fail(format!("peer {i}: forbidden source {source} {e:?}"))
            }
            let (gen, stale) = if add {
                if last.is_none_or(|(s, _)| s != source) {
                    last = Some((source, attributes(&u.attributes, source, false, legacy)));
                }
                last.unwrap().1
            } else {
                (0, false)
            };
            if stale && (source != 7 || legacy && !rr()) {
                fail(format!("peer {i}: invalid LLGR {e:?}"))
            }
            let old = if key.is_some() {
                if add && k == 0 && i == 3 && self.returning && !self.eor && plant("early") {
                    continue;
                }
                // Without LLGR on the RS a receiver loses a promoted source.
                if !add
                    && (GONE.load(Ordering::Acquire) != source || source == 7 && !(legacy && !rr()))
                {
                    fail(format!("peer {i}: unexpected withdrawal {e:?}"))
                }
                self.version.set(k, gen == COMMUNITY_GEN_B);
                if source == 7 {
                    self.stale.set(k % ctx.per_peer as usize, stale);
                }
                if add && self.inside && !(i == 8 && k == 0 && plant("refresh")) {
                    self.replay.as_mut().unwrap().set(k, true);
                }
                self.present.set(k, add)
            } else {
                let offset = k - n as usize;
                if self.lose && !add && offset == CHURN_BLOCK as usize {
                    self.lose = false;
                    continue;
                }
                let c = offset / 16;
                let bit = 1 << (offset % 16);
                let old = self.churn[c] & bit != 0;
                if old != add {
                    self.churn_at[c] = Some(Instant::now());
                }
                self.churn[c] &= !bit;
                self.churn_b[c] &= !bit;
                if add {
                    self.churn[c] |= bit;
                    if gen == COMMUNITY_GEN_B {
                        self.churn_b[c] |= bit;
                    }
                }
                old
            };
            if !self.ids.is_empty() {
                if old && self.ids[k] != e.path_id {
                    fail(format!("peer {i}: wrong path ID {e:?}"))
                }
                self.ids[k] = e.path_id;
            }
        }
        for attr in &u.attributes {
            match attr {
                PathAttribute::MpReachNlri(m)
                    if i != V6_SOURCE
                        && m.announced.len() == 1
                        && m.announced[0].prefix == Prefix::V6(base_prefix6(0)) =>
                {
                    let (gen, stale) = check_attrs(&u.attributes, V6_SOURCE, true);
                    if stale {
                        fail("stale IPv6 path")
                    }
                    self.v6 = Some(gen);
                }
                PathAttribute::MpUnreachNlri(m)
                    if m.afi == Afi::Ipv6 && m.safi == Safi::Unicast && u.attributes.len() == 1 =>
                {
                    if m.withdrawn.is_empty() {
                        if self.returning && self.v6 != want6(i) {
                            fail(format!("peer {i}: incomplete IPv6 table at EOR"))
                        }
                        self.eor6 = true;
                    } else {
                        if i == V6_SOURCE
                            || V6_LIVE.load(Ordering::Acquire)
                            || m.withdrawn.len() != 1
                            || m.withdrawn[0].prefix != Prefix::V6(base_prefix6(0))
                        {
                            fail(format!("peer {i}: unexpected IPv6 withdrawal"))
                        }
                        if i == 5 && plant("late") {
                            std::thread::sleep(PROMPT + Duration::from_secs(1));
                        }
                        self.v6 = None;
                    }
                }
                PathAttribute::MpReachNlri(_) | PathAttribute::MpUnreachNlri(_) => {
                    fail(format!("unexpected MP path {attr:?}"))
                }
                _ if u.announced.is_empty()
                    && !u
                        .attributes
                        .iter()
                        .any(|a| matches!(a, PathAttribute::MpReachNlri(_))) =>
                {
                    fail("attributes without announcements")
                }
                _ => (),
            }
        }
    }
}

pub(super) fn expected(ctx: &Ctx, i: u32) -> u32 {
    ctx.totals[0] - ctx.per_peer * (1 + u32::from(nonclient(i)))
}

// Only legal bits can be set. Prove every permitted bit by cardinality after
// excluding the exact omitted suffix, then require a uniform current version.
// `since` is the time just before the change was sent.
async fn bases(
    ctx: &Ctx,
    round: u32,
    since: Instant,
    skip: Option<u32>,
    source: u32,
    keep: u32,
    stale: bool,
) {
    // Convergence and promotion wait for a whole table or a restart timer.
    let limit = if round == 0 || stale {
        Duration::from_secs(60)
    } else {
        PROMPT
    };
    loop {
        let mut done = true;
        for (i, ob) in ctx.obs.iter().enumerate() {
            let i = i as u32;
            if Some(i) == skip {
                continue;
            }
            if !ob.established.load(Ordering::Relaxed) {
                fail(format!("unexpected loss of peer {i}"))
            }
            let v = ob.live.lock().unwrap();
            let retained = if i == source {
                ctx.per_peer
            } else if stale && !rr() && matches!(i, 2 | 3) {
                0
            } else {
                keep
            };
            let want = expected(ctx, i) - (ctx.per_peer - retained);
            let first = source * ctx.per_peer + retained;
            let count = v.present.count();
            if count != want
                || (first..(source + 1) * ctx.per_peer)
                    .any(|k| v.present.0[k as usize / 64] & (1 << (k % 64)) != 0)
                || v.version.count()
                    != if tag(round) == COMMUNITY_GEN_B {
                        want
                    } else {
                        0
                    }
                || v.stale.count() != if stale && i != source { retained } else { 0 }
                || v.v6 != want6(i)
                || !v.special.empty()
                || v.dynamic
            {
                if since.elapsed() > limit {
                    fail(format!("round {round} peer {i} source {source} live={count}/{want} B={} stale={} v6={:?}",v.version.count(),v.stale.count(),v.v6))
                }
                done = false;
                break;
            }
        }
        if done {
            let took = since.elapsed();
            if took > limit {
                fail(format!(
                    "round {round} source {source} settled after {took:?}"
                ))
            }
            if limit == PROMPT {
                note(took);
            }
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub(super) async fn full(ctx: &Ctx, round: u32) {
    bases(ctx, round, Instant::now(), None, 0, ctx.per_peer, false).await;
}

// Fence half of the actual churn writers at a time. Their siblings keep
// changing. Require the whole block live before withdrawing it, then prove
// absence before a refresh or later reannouncement can hide a lost update.
static HOLD: AtomicU32 = AtomicU32::new(0);
static HELD: AtomicU32 = AtomicU32::new(0);
// The state each held churner stopped in, one bit each: announced or not.
static LAST: AtomicU32 = AtomicU32::new(0);
// Churners stopped in the middle of a disturbance. `PARK_UP` picks the state
// they stop in, so the check covers lost announcements and lost withdrawals.
static PARK: AtomicU32 = AtomicU32::new(0);
static PARK_UP: AtomicBool = AtomicBool::new(false);
// Parked churners seen in the other state, so their next change is a new one.
static TURNED: AtomicU32 = AtomicU32::new(0);
// When each churner sent its last change. Only a change goes out while the
// churner is not held, so `held` itself notes the time.
static SENT: Mutex<[Option<Instant>; 8]> = Mutex::new([None; 8]);
pub(super) fn held(c: u32, announced: bool) -> bool {
    let held = stops(c, announced);
    if !held {
        SENT.lock().unwrap()[c as usize] = Some(Instant::now());
    }
    held
}
fn stops(c: u32, announced: bool) -> bool {
    let bit = 1 << c;
    if HOLD.load(Ordering::Acquire) & bit == 0 {
        HELD.fetch_and(!bit, Ordering::Release);
        return false;
    }
    if HELD.load(Ordering::Acquire) & bit == 0 {
        if PARK.load(Ordering::Acquire) & bit != 0 {
            if announced != PARK_UP.load(Ordering::Acquire) {
                TURNED.fetch_or(bit, Ordering::Release);
                return false;
            }
            if TURNED.load(Ordering::Acquire) & bit == 0 {
                return false;
            }
        }
        if announced {
            LAST.fetch_or(bit, Ordering::Release);
        } else {
            LAST.fetch_and(!bit, Ordering::Release);
        }
        HELD.fetch_or(bit, Ordering::Release);
    }
    true
}
/// Stop one churner, after one more change, until the next [`settle`]. That
/// change is never repeated, so a receiver that lost it stays wrong.
fn park(round: u32, step: u32) {
    let bit = 1 << ((round * 3 + step) % CHURNERS);
    PARK_UP.store(round.is_multiple_of(2), Ordering::Release);
    TURNED.fetch_and(!bit, Ordering::Release);
    PARK.fetch_or(bit, Ordering::Release);
    HOLD.fetch_or(bit, Ordering::Release);
}
pub(super) async fn park_in_reload(round: u32) {
    tokio::time::sleep(Duration::from_millis(u64::from(round) * 997 % 4000)).await;
    park(round, 0);
}
/// Forgive a receiver for changes that waited behind its own disturbance.
fn excuse<'a>(obs: impl IntoIterator<Item = &'a Obs>) {
    let now = Instant::now();
    for ob in obs {
        ob.live.lock().unwrap().excused = Some(now);
    }
}
// How long a receiver waited for a change, less its own disturbance.
fn lateness(sent: Option<Instant>, excused: Option<Instant>, at: Option<Instant>) -> Duration {
    match (at, sent.max(excused)) {
        (Some(at), Some(from)) => at.saturating_duration_since(from),
        _ => Duration::ZERO,
    }
}
// Every receiver must agree with the last change of each held churner, and
// must have received it in time. A parked change was sent long before this
// check, so only the time of its arrival can show that it was late.
async fn last_changes(ctx: &Ctx, round: u32) {
    let mask = HOLD.load(Ordering::Acquire);
    until("churn fence", || HELD.load(Ordering::Acquire) == mask).await;
    let live = LAST.load(Ordering::Acquire);
    let what = format!("last churn change {mask:#x}/{live:#x}");
    promptly(&what, Instant::now(), || churn_is(ctx, round, mask, live)).await;
    let sent = *SENT.lock().unwrap();
    for (i, ob) in ctx.obs.iter().enumerate() {
        let v = ob.live.lock().unwrap();
        for c in (0..CHURNERS as usize).filter(|c| mask & (1 << c) != 0) {
            let late = lateness(sent[c], v.excused, v.churn_at[c]);
            if late > PROMPT {
                fail(format!("peer {i}: {what} of churner {c} after {late:?}"))
            }
            note(late);
        }
    }
}
fn churn_is(ctx: &Ctx, round: u32, mask: u32, live: u32) -> bool {
    ctx.obs.iter().enumerate().all(|(i, ob)| {
        let v = ob.live.lock().unwrap();
        (0..CHURNERS).filter(|c| mask & (1 << c) != 0).all(|c| {
            let want = if live & (1 << c) != 0 && i as u32 != ctx.n_peers - CHURNERS + c {
                u16::MAX
            } else {
                0
            };
            v.churn[c as usize] == want
                && v.churn_b[c as usize]
                    == if tag(round) == COMMUNITY_GEN_B {
                        want
                    } else {
                        0
                    }
        })
    })
}
async fn settle(ctx: &Ctx, stubs: &[Stub], round: u32) {
    last_changes(ctx, round).await;
    PARK.store(0, Ordering::Release);
    for first in [0, 4] {
        let mask = 15 << first;
        HOLD.store(mask, Ordering::Release);
        last_changes(ctx, round).await;
        for add in [true, false] {
            if !add && first == 0 && plant("withdrawal") {
                // Peer 8 would discard this stale block on enhanced refresh.
                // Block 1 is non-self even in the smallest fleet.
                ctx.obs[8].live.lock().unwrap().lose = true;
            }
            let since = Instant::now();
            for c in first..first + 4 {
                let i = ctx.n_peers - CHURNERS + c;
                let block: Vec<_> = (0..CHURN_BLOCK).map(|k| churn_prefix(c, k)).collect();
                send(
                    &stubs[i as usize],
                    if add {
                        announce_msgs(i, &block).pop().unwrap()
                    } else {
                        withdraw_msg(&block)
                    },
                )
                .await;
            }
            promptly(
                if add {
                    "churn announcement"
                } else {
                    "churn withdrawal"
                },
                since,
                || churn_is(ctx, round, mask, if add { mask } else { 0 }),
            )
            .await;
        }
    }
    HOLD.store(0, Ordering::Release);
    until("churn restart", || HELD.load(Ordering::Acquire) == 0).await;
}

async fn refresh(ctx: &Ctx, stubs: &[Stub], peers: impl Iterator<Item = usize> + Clone) {
    for i in peers.clone() {
        let mut v = ctx.obs[i].live.lock().unwrap();
        v.inside = i != 8;
        v.replay = Some(Bits::new(ctx.totals[0]));
    }
    for i in peers {
        send(
            &stubs[i],
            Message::RouteRefresh(RouteRefreshMessage::new(Afi::Ipv4, Safi::Unicast)),
        )
        .await;
    }
}
async fn replayed(ctx: &Ctx) {
    until("refresh EOR/EoRR", || {
        ctx.obs.iter().enumerate().all(|(i, o)| {
            let v = o.live.lock().unwrap();
            // Peer 2 negotiates no GR and owes no EOR.
            v.replay
                .as_ref()
                .is_none_or(|b| i == 2 && b.count() == expected(ctx, 2))
        })
    })
    .await;
}

/// Let paused readers read again. Their own 5 s start here, not at the end of
/// their replay: that may take up to 60 s, which would hide a late change.
async fn resume(ctx: &Ctx, readers: [usize; 2]) {
    let readers = readers.map(|i| &ctx.obs[i]);
    excuse(readers);
    let since = Instant::now();
    for ob in readers {
        ob.reader_pacing.send_replace(ReaderPacing::default());
    }
    promptly("IPv6 withdrawal after a pause", since, || {
        readers
            .iter()
            .all(|ob| ob.live.lock().unwrap().v6.is_none())
    })
    .await;
    replayed(ctx).await;
}

pub(super) async fn round(ctx: &Arc<Ctx>, stubs: &mut [Stub], round: u32) {
    ROUND.store(round, Ordering::Release);
    SLOWEST_US.store(0, Ordering::Relaxed);
    excuse(&ctx.obs); // the reload has just completed
    full(ctx, round).await;
    special::run(ctx, stubs, round).await;
    settle(ctx, stubs, round).await;
    let readers = [1, 8];
    for i in readers {
        let o = &ctx.obs[i];
        o.backlog.store(0, Ordering::Release);
        o.reader_pacing.send_replace(ReaderPacing {
            round,
            bytes: if i == 1 { 128 } else { 0 },
            delay: Duration::from_millis(25),
            ..Default::default()
        });
    }
    until("read pacing", || {
        readers
            .iter()
            .all(|&i| ctx.obs[i].reader_pacing_applied.load(Ordering::Acquire) == round)
    })
    .await;
    park(round, 1);
    refresh(ctx, stubs, readers.into_iter()).await;
    let backlog = |i: usize| ctx.obs[i].backlog.load(Ordering::Acquire);
    until("socket backlog", || backlog(1) > 128 && backlog(8) > 128).await;
    // Sustain throttling for two more read intervals before the probe.
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Unread bytes alone may all sit in the kernel. A table too large for
    // its buffers must also leave the daemon's writer waiting on the socket.
    let start = Instant::now();
    let mut queued = recovery::writer_bytes(8).await;
    while queued == 0 && ctx.totals[0] >= WRITER_BACKLOG_PREFIXES {
        if start.elapsed() > Duration::from_secs(60) {
            fail("stopped reader left nothing in the daemon's writer")
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        queued = recovery::writer_bytes(8).await;
    }
    let source = &stubs[V6_SOURCE as usize];
    V6_LIVE.store(false, Ordering::Release);
    let start = Instant::now();
    send(source, withdraw6_msg(&[base_prefix6(0)])).await;
    until("unaffected IPv6 withdrawal", || {
        ctx.obs[9].live.lock().unwrap().v6.is_none()
    })
    .await;
    let wait = start.elapsed().as_micros();
    if wait > 1_000_000 {
        fail(format!("unaffected wait {wait}us"))
    }
    // The replay below can take a minute, so time everyone else before it.
    let gone6 = |i: usize| ctx.obs[i].live.lock().unwrap().v6.is_none();
    promptly("IPv6 withdrawal", start, || {
        (0..ctx.obs.len()).all(|i| readers.contains(&i) || gone6(i))
    })
    .await;
    resume(ctx, readers).await;
    let prefix = base_prefix6(u32::from(plant("ipv6")));
    V6_LIVE.store(true, Ordering::Release);
    let source = &stubs[V6_SOURCE as usize];
    let start = Instant::now();
    send(source, announce6_msgs(V6_SOURCE, &[prefix]).pop().unwrap()).await;
    promptly("IPv6 announcement", start, || {
        ctx.obs
            .iter()
            .enumerate()
            .all(|(i, o)| o.live.lock().unwrap().v6 == want6(i as u32))
    })
    .await;
    full(ctx, round).await;
    recovery::run(ctx, stubs, round).await;
    settle(ctx, stubs, round).await;
    full(ctx, round).await;
    let replay = ["full", "partial", "empty"][(round as usize - 1) % 3];
    println!("live_round round={round} peers={} replay={replay} slow_bytes={} stopped_bytes={} queued_bytes={queued} wait_us={wait} settle_us={}",ctx.n_peers,backlog(1),backlog(8),SLOWEST_US.load(Ordering::Relaxed));
}

pub(super) async fn terminal(ctx: &Ctx, stubs: &[Stub], round: u32) -> (u64, u64) {
    full(ctx, round).await;
    settle(ctx, stubs, round).await;
    println!("rr_terminal refresh wall_us={}", wall_us());
    refresh(ctx, stubs, 0..stubs.len()).await;
    replayed(ctx).await;
    settle(ctx, stubs, round).await;
    full(ctx, round).await;
    let counts = ctx.obs.iter().map(|o| o.live.lock().unwrap().count());
    (counts.clone().min().unwrap(), counts.max().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_is_late_by_its_arrival_not_by_the_check() {
        let start = Instant::now();
        let at = |s| Some(start + Duration::from_secs(s));
        assert!(lateness(at(0), at(0), at(6)) > PROMPT);
        assert_eq!(lateness(at(1), at(0), at(3)), Duration::from_secs(2));
        // A reader that resumed at 4 had two seconds for it.
        assert_eq!(lateness(at(0), at(4), at(6)), Duration::from_secs(2));
        // It came in the returning receiver's own first table.
        assert_eq!(lateness(at(0), at(9), at(6)), Duration::ZERO);
        // A churner never receives its own block.
        assert_eq!(lateness(at(0), at(0), None), Duration::ZERO);
    }

    #[test]
    fn a_refresh_end_of_rib_forgives_no_late_change() {
        let ctx = crate::tests::finish_test_ctx();
        let Message::Update(eor) = withdraw_msg(&[]) else {
            unreachable!("an End-of-RIB is an UPDATE")
        };
        let eor = eor.parse(true, false, &[]).unwrap();
        let mut table = Table::new(&ctx, 1, false);
        table.excused = None;
        table.apply(&ctx, 1, &eor, true);
        let first = table.excused;
        assert!(first.is_some(), "the first table is the receiver's own");
        let mut replay = Bits::new(ctx.totals[0]);
        for k in (0..ctx.totals[0]).filter(|&k| k != 1) {
            table.present.set(k as usize, true);
            replay.set(k as usize, true);
        }
        table.replay = Some(replay);
        table.inside = true;
        table.apply(&ctx, 1, &eor, true);
        assert!(!table.inside);
        assert_eq!(table.excused, first);
    }

    #[tokio::test]
    async fn a_paused_reader_is_timed_from_its_resume() {
        let ctx = crate::tests::finish_test_ctx();
        let reader = Arc::clone(&ctx);
        {
            let mut table = ctx.obs[1].live.lock().unwrap();
            table.v6 = Some(0);
            table.replay = Some(Bits::new(ctx.totals[0]));
        }
        // The withdrawal comes 200 ms after the resume, then the replay ends.
        let task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            reader.obs[1].live.lock().unwrap().v6 = None;
            tokio::time::sleep(Duration::from_millis(200)).await;
            reader.obs[1].live.lock().unwrap().replay = None;
        });
        let start = Instant::now();
        resume(&ctx, [1, 7]).await;
        task.await.unwrap();
        let late = ctx.obs[1].live.lock().unwrap().excused.unwrap() - start;
        assert!(late < Duration::from_millis(200), "excused {late:?}");
        assert!(SLOWEST_US.load(Ordering::Relaxed) >= 200_000);
    }

    #[test]
    fn a_parked_churner_stops_only_after_the_chosen_change() {
        for (round, up) in [(1, false), (2, true)] {
            let c = (round * 3 + 1) % CHURNERS;
            assert!(!held(c, !up));
            park(round, 1);
            assert!(!held(c, up), "stopped on a change made before the park");
            assert!(!held(c, !up));
            assert!(held(c, up));
            assert_eq!(LAST.load(Ordering::Relaxed) >> c & 1 == 1, up);
            // The churn task then reports itself withdrawn; the record stays.
            assert!(held(c, false));
            assert_eq!(LAST.load(Ordering::Relaxed) >> c & 1 == 1, up);
            // An ordinary fence takes either state.
            PARK.store(0, Ordering::Relaxed);
            HOLD.store(0, Ordering::Relaxed);
            assert!(!held(c, up));
            HOLD.store(1 << c, Ordering::Relaxed);
            assert!(held(c, !up));
            HOLD.store(0, Ordering::Relaxed);
            assert!(!held(c, false));
        }
    }
}
