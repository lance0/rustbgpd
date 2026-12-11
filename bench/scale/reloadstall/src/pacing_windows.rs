//! Exact receive-side inventory for the five isolated-probe windows.
mod changed_row;
mod reload_settlement;

use super::*;
use std::collections::BTreeMap;

const INTEROP_ROWS: u32 = 1200;

pub(super) struct Fleet {
    extended: bool,
    interop_live: AtomicBool,
    interop_frame: AtomicU64,
    total: u32,
    first_source: u32,
    deny_first: bool,
    producers: u32,
    bulk_sources: u32,
    bulk_per_source: u32,
    generation: AtomicU32,
    withdrawn_base: AtomicU32,
    bulk_live: AtomicBool,
    changed_row: Option<changed_row::Arm>,
    /// Reloads triggered so far in the changed-row mode.
    round: AtomicU32,
    peers: Vec<Mutex<Inventory>>,
}

// 0 = absent, 1/2 = observed generation A/B. The phase checks counts in O(peers).
struct Inventory {
    routes: Vec<u8>,
    counts: [u32; 3],
    eor_target: u32,
    eor: bool,
    changed_at: u64,
    /// Changed-row mode: the newest MED seen on each producer's first row.
    meds: Vec<u32>,
    /// Newest fleet UPDATE, even one that repeats known rows.
    last_at: u64,
    /// Every announced row decoded, including repeats. Probes never reach the fleet.
    announced: u64,
}

impl Inventory {
    fn new(rows: usize, eor_target: u32) -> Self {
        Self {
            routes: vec![0; rows],
            counts: [0; 3],
            eor_target,
            eor: false,
            changed_at: 0,
            meds: Vec::new(),
            last_at: 0,
            announced: 0,
        }
    }

    fn change(&mut self, index: usize, value: u8, at: u64) -> Result<(), String> {
        let previous = self.routes[index];
        if value == 0 && previous == 0 {
            return Err(format!("withdrawal of absent row {index}"));
        }
        if value != previous {
            self.routes[index] = value;
            if previous != 0 {
                self.counts[usize::from(previous)] -= 1;
            }
            if value != 0 {
                self.counts[usize::from(value)] += 1;
            }
            self.changed_at = at;
        }
        Ok(())
    }
}

pub(super) fn configured(peers: u32, total: u32) -> Option<Fleet> {
    if let Some(arm) = changed_row::configured() {
        let mut fleet = Fleet::new(peers, total);
        fleet.read_first_source();
        fleet.use_changed_row(arm);
        return Some(fleet);
    }
    match std::env::var("RELOADSTALL_PACING_WINDOWS").as_deref() {
        Ok("1") => {
            let mut fleet = Fleet::new(peers, total);
            fleet.deny_first = match std::env::var("RELOADSTALL_PACING_DENY").as_deref() {
                Ok("1") => true,
                Err(std::env::VarError::NotPresent) | Ok("0") => false,
                _ => panic!("RELOADSTALL_PACING_DENY must be 0 or 1"),
            };
            fleet.read_first_source();
            fleet.extended = match std::env::var("RELOADSTALL_PACING_EXTENDED").as_deref() {
                Ok("1") => true,
                Err(std::env::VarError::NotPresent) | Ok("0") => false,
                _ => panic!("RELOADSTALL_PACING_EXTENDED must be 0 or 1"),
            };
            assert!(
                !fleet.extended || (peers <= 16 && fleet.bulk_per_source >= INTEROP_ROWS),
                "extended interoperability requires a reduced fleet and room for 1200 prefixes on source zero"
            );
            Some(fleet)
        }
        Err(std::env::VarError::NotPresent) | Ok("0") => None,
        _ => panic!("RELOADSTALL_PACING_WINDOWS must be 0 or 1"),
    }
}

pub(super) fn rs_fixture_attrs(source: u32, marker: PathAttribute) -> [PathAttribute; 4] {
    [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![64512 + source])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(
            10,
            9,
            (source / 200) as u8,
            (source % 200 + 1) as u8,
        )),
        marker,
    ]
}

impl Fleet {
    fn new(peers: u32, total: u32) -> Self {
        assert!(
            peers >= 4 && total >= peers && total <= 1_000_000,
            "unsupported pacing shape"
        );
        let producers = peers - 1;
        let bulk_sources = producers.min(16);
        let bulk_per_source = (total / bulk_sources).min(16_373);
        let rows = (total + bulk_sources * bulk_per_source) as usize;
        Self {
            total,
            first_source: 0,
            extended: false,
            interop_live: AtomicBool::new(false),
            interop_frame: AtomicU64::new(0),
            deny_first: false,
            producers,
            bulk_sources,
            bulk_per_source,
            generation: AtomicU32::new(1),
            withdrawn_base: AtomicU32::new(0),
            bulk_live: AtomicBool::new(false),
            changed_row: None,
            round: AtomicU32::new(0),
            peers: (0..peers)
                .map(|_| Mutex::new(Inventory::new(rows, 0)))
                .collect(),
        }
    }

    fn read_first_source(&mut self) {
        self.first_source = std::env::var("RELOADSTALL_PACING_FIRST_SOURCE_ROWS")
            .unwrap_or_else(|_| "0".into())
            .parse()
            .expect("invalid first source population");
        assert!(
            self.first_source == 0
                || (self.first_source > member_slice(self.total, self.producers, 0).1
                    && self.first_source <= self.total - (self.producers - 1)),
            "each producer needs at least one row and the skewed source must exceed the uniform slice"
        );
    }

    /// Prefix of every record this run prints, so the modes never share a label.
    pub(super) fn label(&self) -> &'static str {
        if self.changed_row.is_some() {
            "changed_row"
        } else {
            "pacing"
        }
    }

    pub(super) fn family_totals(
        &self,
        dual: bool,
        ipv4_override: Option<u32>,
    ) -> Result<[u32; 2], &'static str> {
        if dual || ipv4_override.is_some() {
            return Err("pacing windows require IPv4 only with the full base table");
        }
        Ok([self.total, 0])
    }

    pub(super) fn slice(&self, peer: u32) -> (u32, u32) {
        if peer == self.producers {
            (self.total, 0)
        } else if self.first_source == 0 {
            member_slice(self.total, self.producers, peer)
        } else if peer == 0 {
            (0, self.first_source)
        } else {
            let (start, count) =
                member_slice(self.total - self.first_source, self.producers - 1, peer - 1);
            (self.first_source + start, count)
        }
    }

    pub(super) fn extended_source(&self, peer: u32) -> bool {
        self.extended && peer == 0
    }

    pub(super) fn record_interop_frame(&self, nlri: &UnicastNlri, bytes: usize) {
        if self.interop_live.load(Ordering::Relaxed)
            && nlri
                .v4_ann
                .first()
                .and_then(|p| base_prefix_index(*p, self.rows()))
                .is_some_and(|index| index >= self.total as usize)
        {
            self.interop_frame
                .fetch_max(bytes as u64, Ordering::Relaxed);
        }
    }

    fn rows(&self) -> u32 {
        self.total + self.bulk_sources * self.bulk_per_source
    }

    fn owner(&self, index: u32) -> u32 {
        if index >= self.total {
            return (index - self.total) / self.bulk_per_source;
        }
        if index < self.first_source {
            return 0;
        }
        let skip = u32::from(self.first_source > 0);
        let index = index - self.first_source;
        let rows = self.total - self.first_source;
        let small = rows / (self.producers - skip);
        let extra = rows % (self.producers - skip);
        let first = (small + 1) * extra;
        if index < first {
            skip + index / (small + 1)
        } else {
            skip + extra + (index - first) / small
        }
    }

    fn expected(&self, peer: u32) -> u32 {
        let missing = self.withdrawn_base.load(Ordering::Relaxed);
        let (start, own) = self.slice(peer);
        let eligible = self.total
            - missing
            - if start >= missing { own } else { 0 }
            - u32::from(self.deny_first && missing == 0 && peer != 0);
        if self.bulk_live.load(Ordering::Relaxed) {
            eligible
                + (self.bulk_sources - u32::from(peer < self.bulk_sources)) * self.bulk_per_source
        } else if self.interop_live.load(Ordering::Relaxed) && peer != 0 {
            eligible + INTEROP_ROWS
        } else {
            eligible
        }
    }

    pub(super) fn observe(
        &self,
        peer: u32,
        nlri: &UnicastNlri,
        attrs: &[PathAttribute],
        eor: bool,
        at: u64,
    ) -> Result<(), String> {
        let mut inventory = self.peers[peer as usize].lock().unwrap();
        inventory.last_at = at;
        inventory.announced += nlri.v4_ann.len() as u64;
        if eor {
            let seen = inventory.counts[1] + inventory.counts[2];
            if inventory.eor || seen != inventory.eor_target {
                return Err(format!(
                    "duplicate or early EoR at {seen}/{}",
                    inventory.eor_target
                ));
            }
            inventory.eor = true;
            inventory.changed_at = at;
            return Ok(());
        }
        if !nlri.v6_ann.is_empty() || !nlri.v6_wd.is_empty() {
            return Err("unexpected IPv6 NLRI".into());
        }
        let generation = self.generation.load(Ordering::Relaxed);
        let removed = self.withdrawn_base.load(Ordering::Relaxed);
        let bulk = self.bulk_live.load(Ordering::Relaxed);
        let interop = self.interop_live.load(Ordering::Relaxed);
        let extra_live =
            |index: usize| bulk || (interop && index < (self.total + INTEROP_ROWS) as usize);
        for prefix in &nlri.v4_wd {
            let i = base_prefix_index(*prefix, self.rows())
                .ok_or_else(|| format!("unexpected withdrawal {prefix:?}"))?;
            if (i < self.total as usize && i >= removed as usize)
                || (i >= self.total as usize && extra_live(i))
            {
                return Err(format!("withdrawal outside expected inventory: {prefix:?}"));
            }
            inventory.change(i, 0, at)?;
        }
        if let Some(first) = nlri.v4_ann.first() {
            let index = base_prefix_index(*first, self.rows())
                .ok_or_else(|| format!("unexpected NLRI {first:?}"))?;
            let source = self.owner(index as u32);
            let marker = if generation == 1 {
                COMMUNITY_GEN_A
            } else {
                COMMUNITY_GEN_B
            };
            // Independent of the source encoder: these are the generator's neighbor
            // AS and the unchanged route-server export for this source's fixture.
            let wanted = rs_fixture_attrs(source, PathAttribute::Communities(vec![marker]));
            // Changed-row mode: each first row travels alone, and only it has a MED.
            let first_row = self.changed_row.map(|_| self.slice(source).0);
            let alone = first_row == Some(index as u32);
            if attrs.len() != wanted.len() + usize::from(alone)
                || !wanted.iter().all(|a| attrs.contains(a))
            {
                return Err(format!(
                    "wrong attributes from {source} for {first:?}: {attrs:?}"
                ));
            }
            for prefix in &nlri.v4_ann {
                let i = base_prefix_index(*prefix, self.rows())
                    .ok_or_else(|| format!("unexpected NLRI {prefix:?}"))?;
                if (self.deny_first && i == 0)
                    || peer == source
                    || self.owner(i as u32) != source
                    || i < removed as usize
                    || (i >= self.total as usize && !extra_live(i))
                    || first_row.is_some_and(|row| (row == i as u32) != alone)
                {
                    return Err(format!(
                        "unexpected source or export for {prefix:?} at peer {peer}"
                    ));
                }
                inventory.change(i, generation as u8, at)?;
            }
            if alone {
                self.observe_med(&mut inventory, source, attrs, at)?;
            }
        }
        Ok(())
    }

    fn reset(&self, peer: u32, target: u32) {
        *self.peers[peer as usize].lock().unwrap() = Inventory::new(self.rows() as usize, target);
    }
}

// Boundaries are sampled synchronously. A delayed scrape never shortens the measured wire window.
pub(super) type Counters = BTreeMap<String, u64>;

pub(super) fn read_counters(body: &str, family: &str) -> Result<Counters, String> {
    let mut values = Counters::new();
    for line in body.lines().filter_map(|line| line.strip_prefix(family)) {
        let Some((labels, value)) = line.strip_prefix('{').and_then(|s| s.split_once("} ")) else {
            continue;
        };
        let mut parts = BTreeMap::new();
        for label in labels.split(',') {
            let (name, value) = label.split_once('=').ok_or("invalid metric labels")?;
            parts.insert(name, value.trim_matches('"'));
        }
        let key = match (parts.get("job"), parts.get("cause"), parts.get("outcome")) {
            (Some(job), Some(cause), None) => format!("{job}/{cause}"),
            (None, None, Some(outcome)) => outcome.to_string(),
            _ => return Err(format!("unexpected labels for {family}")),
        };
        if values
            .insert(key, value.parse().map_err(|_| "invalid counter")?)
            .is_some()
        {
            return Err(format!("duplicate series in {family}"));
        }
    }
    if values.is_empty() {
        return Err(format!("missing {family}"));
    }
    Ok(values)
}

// Stub order: fleet, train source, witness, then the optional quiet source.
fn group_roster(body: &str, sessions: u32) -> Result<Vec<i64>, String> {
    let mut groups = BTreeMap::new();
    for line in body
        .lines()
        .filter_map(|line| line.strip_prefix(r#"bgp_peer_update_group{peer=""#))
    {
        let (peer, value) = line.split_once(r#""} "#).ok_or("invalid group gauge")?;
        let peer: Ipv4Addr = peer.parse().map_err(|_| "invalid group gauge peer")?;
        let gid: i64 = value.parse().map_err(|_| "invalid group id")?;
        if gid < -1 || groups.insert(peer, gid).is_some() {
            return Err(format!("unexpected or duplicate group gauge for {peer}"));
        }
    }
    if groups.len() != sessions as usize {
        return Err("group gauges do not cover exactly the fleet and probe sessions".into());
    }
    (0..sessions)
        .map(|i| {
            groups
                .get(&stub_addr(i))
                .copied()
                .ok_or_else(|| format!("missing group gauge for peer {i}"))
        })
        .collect()
}

const EOR_TURNS: &str = r#"bgp_rib_actor_turn_duration_seconds_count{kind="end_of_rib"}"#;

struct Snapshot {
    eor_turns: u64,
    sighup: [u64; 5],
    fallbacks: Counters,
    transitions: Counters,
    /// Source input pages, then detached private-table pages.
    departure_pages: [Option<u64>; 2],
    groups: Option<Vec<i64>>,
}

async fn counters(addr: SocketAddr, group_peers: Option<u32>) -> Result<Snapshot, String> {
    let body = fetch_metrics(addr, Instant::now() + METRICS_DEADLINE).await?;
    parse_counters(&body, group_peers)
}

fn parse_counters(body: &str, group_peers: Option<u32>) -> Result<Snapshot, String> {
    Ok(Snapshot {
        groups: group_peers.map(|n| group_roster(body, n)).transpose()?,
        eor_turns: metric_value(body, EOR_TURNS)?,
        sighup: reload_outcomes(body)?,
        fallbacks: read_counters(body, "bgp_rib_paced_fallback_total")?,
        transitions: read_counters(body, "bgp_rib_policy_transition_total")?,
        departure_pages: [
            optional_metric_value(
                body,
                r#"bgp_rib_actor_work_duration_seconds_count{work_unit="source_departure_input"}"#,
            )?,
            optional_metric_value(
                body,
                r#"bgp_rib_actor_work_duration_seconds_count{work_unit="source_departure_private"}"#,
            )?,
        ],
    })
}

pub(super) fn delta(before: &Counters, after: &Counters) -> Result<String, String> {
    if before.keys().ne(after.keys()) {
        return Err("metric series changed within window".into());
    }
    let mut values = Vec::new();
    for (label, a) in after {
        let change = a.checked_sub(before[label]).ok_or("counter reset")?;
        values.push(format!("{label:?}:{change}"));
    }
    Ok(format!("{{{}}}", values.join(",")))
}

/// Pages counted within a window, or `null` for a daemon without the series.
fn page_delta(before: Option<u64>, after: Option<u64>) -> Result<String, String> {
    match (before, after) {
        (None, None) => Ok("null".to_owned()),
        (Some(a), Some(b)) => Ok(b
            .checked_sub(a)
            .ok_or("departure page counter decreased")?
            .to_string()),
        _ => Err("departure page series changed within window".into()),
    }
}

struct Window {
    name: &'static str,
    before: Snapshot,
    start: u64,
    metrics: SocketAddr,
    pid: i32,
}

fn roster_size(ctx: &Ctx) -> u32 {
    ctx.n_peers
        + 2
        + u32::from(
            ctx.wait_probe
                .as_ref()
                .is_some_and(|p| p.quiet_gap().is_some()),
        )
}

impl Window {
    async fn open(
        ctx: &Ctx,
        pid: i32,
        metrics: SocketAddr,
        name: &'static str,
    ) -> Result<Self, String> {
        let reload =
            name.starts_with("reload_") && std::env::var_os("RELOADSTALL_DAEMON_LOG").is_some();
        let before = counters(metrics, reload.then(|| roster_size(ctx))).await?;
        update_wait::set_phase(ctx, name);
        Ok(Self {
            name,
            before,
            start: now_us(ctx),
            metrics,
            pid,
        })
    }

    async fn close(
        self,
        ctx: &Ctx,
        end: u64,
        sources: (u32, u32, u32),
        receivers: u32,
        expected: u64,
        observed: u64,
    ) -> Result<(), String> {
        let after = counters(self.metrics, None).await?;
        let fallbacks = delta(&self.before.fallbacks, &after.fallbacks)?;
        let transitions = delta(&self.before.transitions, &after.transitions)?;
        let [input, private] = self.before.departure_pages;
        let input_pages = page_delta(input, after.departure_pages[0])?;
        let private_pages = page_delta(private, after.departure_pages[1])?;
        if observed != expected || end < self.start {
            return Err(format!(
                "{} inventory {observed}/{expected}, boundary {}",
                self.name, end
            ));
        }
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.pid))
            .map_err(|e| e.to_string())?;
        let kib = |name: &str| -> Result<u64, String> {
            status
                .lines()
                .find_map(|s| s.strip_prefix(name))
                .and_then(|s| s.split_whitespace().next())
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| format!("missing daemon {name}"))
        };
        let rss = kib("VmRSS:")?;
        let hwm = kib("VmHWM:")?;
        let (first, count, rows) = sources;
        println!(
            "pacing_window {{\"phase\":\"{}\",\"start_us\":{},\"end_us\":{end},\"source_first\":{first},\"source_count\":{count},\"source_rows\":{rows},\"receivers\":{receivers},\"expected_rows\":{expected},\"wire_rows\":{observed},\"rss_kib\":{rss},\"hwm_kib\":{hwm},\"exact\":true,\"departure_input_pages\":{input_pages},\"departure_private_pages\":{private_pages},\"fallbacks\":{fallbacks},\"transitions\":{transitions}}}",
            self.name, self.start
        );
        update_wait::set_phase(ctx, "between");
        Ok(())
    }
}

async fn ready(ctx: &Ctx, members: std::ops::Range<u32>) -> Result<(u64, u64), String> {
    let fleet = ctx.pacing.as_ref().unwrap();
    let deadline = Instant::now() + FIRST_OUTPUT_WINDOW;
    loop {
        let mut ready = true;
        let mut rows = 0;
        let mut end = 0;
        for i in members.clone() {
            if !ctx.obs[i as usize].established.load(Ordering::Relaxed) {
                return Err(format!("member {i} disconnected"));
            }
            let seen = fleet.peers[i as usize].lock().unwrap();
            let generation = fleet.generation.load(Ordering::Relaxed) as usize;
            let count = seen.counts[generation];
            ready &= seen.eor
                && count == fleet.expected(i)
                && seen.counts[3 - generation] == 0
                && fleet.meds_current(i, &seen);
            rows += u64::from(count);
            end = end.max(seen.changed_at);
        }
        if ctx.parse_errors.load(Ordering::Relaxed) != 0 {
            return Err("fleet wire decode failure".into());
        }
        if ready {
            return Ok((rows, end));
        }
        if Instant::now() >= deadline {
            return Err(format!("exact coverage timeout; observed {rows} rows"));
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn connect(
    ctx: &Arc<Ctx>,
    slots: &mut [Option<Stub>],
    peers: std::ops::Range<u32>,
) -> Result<(), String> {
    for batch in peers.collect::<Vec<_>>().chunks(64) {
        let mut pending = tokio::task::JoinSet::new();
        for &i in batch {
            let ctx = Arc::clone(ctx);
            pending.spawn(async move { establish_stub(ctx, i, false).await.map(|(s, _)| (i, s)) });
        }
        while let Some(result) = pending.join_next().await {
            let (i, s) = result.map_err(|e| e.to_string())??;
            slots[i as usize] = Some(s);
        }
    }
    Ok(())
}

async fn close_sources(slots: &mut [Option<Stub>], count: u32) {
    let closing: Vec<_> = slots[..count as usize]
        .iter_mut()
        .map(|s| s.take().unwrap())
        .collect();
    for s in &closing {
        s.reader.abort();
        s.writer.abort();
    }
    for s in closing {
        let _ = s.reader.await;
        let _ = s.writer.await;
        let mut refreshes = std::mem::take(&mut *s.refreshes.lock().unwrap());
        refreshes.shutdown().await;
    }
}

async fn send_rows(
    ctx: &Ctx,
    slots: &[Option<Stub>],
    count: u32,
    bulk: bool,
    withdraw: bool,
) -> Result<(), String> {
    let fleet = ctx.pacing.as_ref().unwrap();
    let mut sends = tokio::task::JoinSet::new();
    for i in 0..count {
        let (start, len) = if bulk {
            (
                fleet.total + i * fleet.bulk_per_source,
                fleet.bulk_per_source,
            )
        } else {
            fleet.slice(i)
        };
        let tx = slots[i as usize].as_ref().unwrap().tx.clone();
        sends.spawn(async move {
            let attrs = base_attrs(i);
            for offset in (0..len).step_by(NLRI_PER_MSG) {
                let keys: Vec<_> = (start + offset
                    ..start + (offset + NLRI_PER_MSG as u32).min(len))
                    .map(base_prefix)
                    .collect();
                let message = if withdraw {
                    withdraw_msg(&keys)
                } else {
                    announce_msgs_packed(&attrs, &keys, NLRI_PER_MSG, false)
                        .pop()
                        .unwrap()
                };
                tx.send(message.into())
                    .await
                    .map_err(|_| format!("source {i} writer closed"))?;
            }
            Ok::<_, String>(())
        });
    }
    while let Some(result) = sends.join_next().await {
        result.map_err(|e| e.to_string())??;
    }
    Ok(())
}

// Relate the witness monotonic clock to the daemon's Unix timestamps. Keep
// both sides of each wall-clock read and use the latest admissible finish.
#[derive(Clone, Copy)]
struct ClockAnchor {
    lo: u64,
    epoch: u64,
    hi: u64,
}

impl ClockAnchor {
    fn read(ctx: &Ctx) -> Self {
        let lo = now_us(ctx);
        let epoch = u64::try_from(wall_us()).expect("epoch fits u64");
        let hi = now_us(ctx);
        Self { lo, epoch, hi }
    }
    fn offsets(self) -> Result<(u64, u64), String> {
        if self.hi < self.lo || self.hi - self.lo > 100 || self.epoch <= self.hi {
            return Err("imprecise clock calibration".into());
        }
        Ok((self.epoch - self.hi - 1, self.epoch - self.lo + 1))
    }
    fn json(self) -> String {
        format!("[{},{},{}]", self.lo, self.epoch, self.hi)
    }
}

fn clock_offsets(before: ClockAnchor, after: ClockAnchor) -> Result<(u64, u64), String> {
    let (lo0, hi0) = before.offsets()?;
    let (lo1, hi1) = after.offsets()?;
    let lo = lo0.max(lo1);
    let hi = hi0.min(hi1);
    if lo > hi {
        return Err("wall clock changed during operation".into());
    }
    Ok((lo, hi))
}

fn finish_epoch(line: &str) -> Result<Option<(Ipv4Addr, u64)>, String> {
    if json_raw_field(line, "message") != Some("\"physical source departure setup poll\"")
        || json_raw_field(line, "phase") != Some("\"finish\"")
    {
        return Ok(None);
    }
    let peer = json_raw_field(line, "peer")
        .and_then(|v| v.strip_prefix('"')?.strip_suffix('"')?.parse().ok())
        .ok_or("terminal source poll lacks its peer")?;
    let stamp = json_raw_field(line, "end_epoch_us")
        .and_then(|v| v.parse().ok())
        .ok_or("terminal source poll lacks its epoch timestamp")?;
    Ok(Some((peer, stamp)))
}

struct TerminalLog {
    file: std::io::BufReader<std::fs::File>,
    before: ClockAnchor,
}

impl TerminalLog {
    fn open(ctx: &Ctx, fleet: &Fleet) -> Result<Option<Self>, String> {
        use std::io::{Seek, SeekFrom};
        let Some(path) = std::env::var_os("RELOADSTALL_DAEMON_LOG") else {
            return if ctx.n_peers == 700 && fleet.total == 400_400 {
                Err("full pacing measurement requires its daemon log".into())
            } else {
                Ok(None)
            };
        };
        let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
        file.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
        Ok(Some(Self {
            file: std::io::BufReader::new(file),
            before: ClockAnchor::read(ctx),
        }))
    }

    async fn line<'a>(
        &mut self,
        bytes: &'a mut Vec<u8>,
        phase: &str,
        deadline: Instant,
    ) -> Result<&'a str, String> {
        use std::io::BufRead;
        bytes.clear();
        loop {
            if Instant::now() >= deadline {
                return Err(format!("{phase}: timed out waiting for daemon settlement"));
            }
            self.file
                .read_until(b'\n', bytes)
                .map_err(|e| e.to_string())?;
            if bytes.last() == Some(&b'\n') {
                return std::str::from_utf8(bytes).map_err(|e| e.to_string());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn finish(
        mut self,
        ctx: &Ctx,
        phase: &str,
        count: u32,
        start: u64,
        wire_end: u64,
    ) -> Result<u64, String> {
        let mut stamps: BTreeMap<_, _> = (0..count).map(|i| (stub_addr(i), None)).collect();
        let deadline = Instant::now() + FIRST_OUTPUT_WINDOW;
        let mut bytes = Vec::new();
        let mut remaining = count;
        while remaining > 0 {
            let line = self.line(&mut bytes, phase, deadline).await?;
            if let Some((peer, epoch)) = finish_epoch(line)? {
                let slot = stamps
                    .get_mut(&peer)
                    .ok_or_else(|| format!("{phase}: unexpected departing peer {peer}"))?;
                if slot.replace(epoch).is_some() {
                    return Err(format!("{phase}: duplicate terminal poll for {peer}"));
                }
                remaining -= 1;
            }
        }
        let after = ClockAnchor::read(ctx);
        let (lo, hi) = clock_offsets(self.before, after)?;
        let start_epoch = start + lo;
        let mut epoch = 0;
        let mut members = Vec::new();
        for (peer, stamp) in stamps {
            let stamp = stamp.expect("every source finished");
            if stamp < start_epoch || stamp > after.epoch {
                return Err(format!(
                    "{phase}: terminal poll outside departure for {peer}"
                ));
            }
            members.push(format!("\"{peer}\":{stamp}"));
            epoch = epoch.max(stamp);
        }
        let finish = epoch - lo;
        let end = wire_end.max(finish);
        let end_epoch = end + hi;
        let peer = if count == 1 { "\"127.1.0.1\"" } else { "null" };
        println!(
            "pacing_departure {{\"phase\":\"{phase}\",\"peer\":{peer},\"finishes\":{{{}}},\"before\":{},\"after\":{},\"wire_end_us\":{wire_end},\"finish_epoch_us\":{epoch},\"finish_us\":{finish},\"end_us\":{end},\"start_epoch_us\":{start_epoch},\"end_epoch_us\":{end_epoch}}}",
            members.join(","),
            self.before.json(),
            after.json()
        );
        Ok(end)
    }
}

// Initial empty-table markers precede source input.
async fn initial_markers(fleet: &Fleet, count: u32) -> Result<(), String> {
    for i in 0..count {
        tokio::time::timeout(CONNECT_WINDOW, async {
            while !fleet.peers[i as usize].lock().unwrap().eor {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| format!("member {i} missing initial EoR"))?;
    }
    Ok(())
}

// Close the remaining readers before teardown withdrawals, outside the final observation.
async fn close_fleet(slots: Vec<Option<Stub>>) {
    for s in slots.iter().flatten() {
        s.reader.abort();
    }
    for s in slots.into_iter().flatten() {
        let _ = s.reader.await;
        s.writer.abort();
        let _ = s.writer.await;
    }
}

pub(super) async fn run(
    ctx: &Arc<Ctx>,
    pid: i32,
    policies: [&str; 3],
    metrics: SocketAddr,
) -> Result<(), String> {
    let start_unix_us = wall_us();
    let fleet = ctx.pacing.as_ref().unwrap();
    if let Some(arm) = fleet.changed_row {
        return changed_row::run(ctx, fleet, arm, pid, policies, metrics).await;
    }
    let n = ctx.n_peers;
    let sources = fleet.producers;
    let total = fleet.total;
    let count = 50.min(sources - 1);
    let removed = fleet.slice(count).0;
    let mut slots: Vec<Option<Stub>> = (0..n).map(|_| None).collect();
    println!(
        "pacing_shape {{\"peers\":{n},\"prefixes\":{total},\"first_source_rows\":{}}}",
        fleet.slice(0).1
    );
    connect(ctx, &mut slots, 0..sources).await?;
    initial_markers(fleet, sources).await?;
    send_rows(ctx, &slots, sources, false, false).await?;
    ready(ctx, 0..sources).await?;
    let probe = update_wait::start(ctx).await;
    update_wait::bracket(ctx).await?;
    // One receive-only member connects for the first time to an already populated table.
    let w = Window::open(ctx, pid, metrics, "join").await?;
    let permitted = total - u32::from(fleet.deny_first);
    fleet.reset(sources, permitted);
    connect(ctx, &mut slots, sources..n).await?;
    let (seen, end) = ready(ctx, sources..n).await?;
    w.close(ctx, end, (0, sources, total), 1, u64::from(permitted), seen)
        .await?;

    let all_rows = u64::from(permitted) * u64::from(n - 1);
    for (round, (name, generation, path)) in
        [("reload_b", 2, policies[1]), ("reload_a", 1, policies[2])]
            .into_iter()
            .enumerate()
    {
        let round = round as u64 + 1;
        std::fs::copy(path, policies[0]).map_err(|e| e.to_string())?;
        let terminal = TerminalLog::open(ctx, fleet)?;
        let w = Window::open(ctx, pid, metrics, name).await?;
        fleet.generation.store(generation, Ordering::Relaxed);
        // SAFETY: main requires the supplied positive, native daemon PID.
        if unsafe { libc::kill(pid, libc::SIGHUP) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let (seen, wire_end) = ready(ctx, 0..n).await?;
        // Export can converge before the peer manager dispatches its deferred refreshes.
        let post_groups = tokio::time::timeout(FIRST_OUTPUT_WINDOW, async {
            loop {
                let mut complete = true;
                for (i, ob) in ctx.obs.iter().enumerate() {
                    let x = &ob.refresh4;
                    let requests = x.received.load(Ordering::Relaxed);
                    let replies = x.completed.load(Ordering::Relaxed);
                    let rows = x.sent_nlri.load(Ordering::Relaxed);
                    let target = round * u64::from(fleet.slice(i as u32).1);
                    if requests > round || replies > round || rows > target || x.suppressed.load(Ordering::Relaxed) > 0 {
                        return Err(format!("unexpected reload refresh for peer {i}: {requests} requests, {replies} replies, {rows}/{target} rows"));
                    }
                    complete &= requests == round && replies == round && rows == target;
                }
                if complete {
                    let body = fetch_metrics(metrics, Instant::now()+METRICS_DEADLINE).await?;
                    let turns = metric_value(&body,EOR_TURNS)?.checked_sub(w.before.eor_turns).ok_or("EoR counter decreased")?;
                    if turns > u64::from(n) {return Err(format!("{name}: unexpected EoR count {turns}"));}
                    if turns == u64::from(n) && reload_applied(w.before.sighup, reload_outcomes(&body)?)? {
                        return w.before.groups.as_ref().map(|_|group_roster(&body,roster_size(ctx))).transpose();
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }).await.map_err(|_|format!("{name}: settlement or refresh reply timeout"))??;
        let refresh_settled = now_us(ctx);
        let retirement = if let Some(log) = terminal {
            log.reload(ctx, name).await?
        } else {
            0
        };
        let end = refresh_settled.max(wire_end).max(retirement);
        if let (Some(before), Some(after)) = (&w.before.groups, post_groups) {
            println!(
                "pacing_groups {{\"phase\":\"{name}\",\"before\":{before:?},\"after\":{after:?}}}"
            );
        }
        println!(
            "pacing_reload {{\"phase\":\"{name}\",\"wire_end_us\":{wire_end},\"refresh_settled_us\":{refresh_settled},\"settled_us\":{end},\"completed\":1,\"refresh_replies\":{n},\"rib_eor_turns\":{n},\"refresh_nlri\":{total}}}"
        );
        w.close(ctx, end, (0, sources, total), n, all_rows, seen)
            .await?;
    }

    let survivors = n - count;
    let surviving_rows = u64::from(total - removed) * u64::from(survivors - 1);
    let terminal = TerminalLog::open(ctx, fleet)?;
    let w = Window::open(ctx, pid, metrics, "flap").await?;
    fleet.withdrawn_base.store(removed, Ordering::Relaxed);
    close_sources(&mut slots, count).await;
    let (down, wire_down) = ready(ctx, count..n).await?;
    if down != surviving_rows {
        return Err("flap departure inventory mismatch".into());
    }
    let down_end = if let Some(log) = terminal {
        log.finish(ctx, "flap", count, w.start, wire_down).await?
    } else {
        wire_down
    };
    for i in 0..count {
        fleet.reset(i, total - removed);
    }
    println!(
        "pacing_flap {{\"down_end_us\":{down_end},\"rejoin_start_us\":{}}}",
        now_us(ctx)
    );
    connect(ctx, &mut slots, 0..count).await?;
    let (snapshot, _) = ready(ctx, 0..count).await?;
    if snapshot != u64::from(total - removed) * u64::from(count) {
        return Err("flap join inventory mismatch".into());
    }
    fleet.withdrawn_base.store(0, Ordering::Relaxed);
    send_rows(ctx, &slots, count, false, false).await?;
    let (seen, end) = ready(ctx, 0..n).await?;
    w.close(ctx, end, (0, count, removed), n, all_rows, seen)
        .await?;

    let bulk_window = Window::open(ctx, pid, metrics, "bulk").await?;
    for (name, live) in [("bulk_announce", true), ("bulk_withdraw", false)] {
        let rows = fleet.bulk_per_source * fleet.bulk_sources;
        let w = Window::open(ctx, pid, metrics, name).await?;
        fleet.bulk_live.store(live, Ordering::Relaxed);
        send_rows(ctx, &slots, fleet.bulk_sources, true, !live).await?;
        let (seen, end) = ready(ctx, 0..n).await?;
        let target = if live {
            all_rows + u64::from(rows) * u64::from(n - 1)
        } else {
            all_rows
        };
        w.close(ctx, end, (0, fleet.bulk_sources, rows), n, target, seen)
            .await?;
    }

    let (seen, end) = ready(ctx, 0..n).await?;
    bulk_window
        .close(
            ctx,
            end,
            (
                0,
                fleet.bulk_sources,
                fleet.bulk_sources * fleet.bulk_per_source,
            ),
            n,
            all_rows,
            seen,
        )
        .await?;

    if fleet.extended {
        // One ordinary positive exchange, after the standard bulk cell has drained.
        let keys: Vec<_> = (total..total + INTEROP_ROWS).map(base_prefix).collect();
        let msg = announce_msgs_packed(&base_attrs(0), &keys, keys.len(), false)
            .pop()
            .unwrap();
        let encoded =
            rustbgpd_wire::encode_message_with_limit(&msg, rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN)
                .map_err(|e| e.to_string())?
                .len();
        if encoded <= usize::from(MAX_MESSAGE_LEN) {
            return Err("interop UPDATE fits a standard frame".into());
        }
        let tx = &slots[0].as_ref().unwrap().tx;
        fleet.interop_live.store(true, Ordering::Relaxed);
        tx.send(msg.into())
            .await
            .map_err(|_| "interop source closed")?;
        let (ann, _) = ready(ctx, 0..n).await?;
        let received = fleet.interop_frame.load(Ordering::Relaxed);
        if received == 0 || received > u64::from(MAX_MESSAGE_LEN) {
            return Err("standard receivers lack a valid interop frame".into());
        }
        fleet.interop_live.store(false, Ordering::Relaxed);
        for batch in keys.chunks(NLRI_PER_MSG) {
            tx.send(withdraw_msg(batch).into())
                .await
                .map_err(|_| "interop source closed")?;
        }
        let (wd, _) = ready(ctx, 0..n).await?;
        println!(
            "pacing_interop {{\"source\":0,\"negotiated\":true,\"frames_sent\":1,\"encoded_bytes\":{encoded},\"max_received_frame_bytes\":{received},\"nlri\":{INTEROP_ROWS},\"standard_receivers\":{},\"announced_inventory_rows\":{ann},\"withdrawn_inventory_rows\":{wd}}}",
            n - 1
        );
    }

    // A single large source isolates the paged departure; the uniform control
    // retains its original group of simultaneous departures.
    let count = if fleet.first_source > 0 { 1 } else { count };
    let removed = fleet.slice(count).0;
    let survivors = n - count;
    let surviving_rows = u64::from(total - removed) * u64::from(survivors - 1);
    let terminal = TerminalLog::open(ctx, fleet)?;
    let w = Window::open(ctx, pid, metrics, "departure").await?;
    fleet.withdrawn_base.store(removed, Ordering::Relaxed);
    close_sources(&mut slots, count).await;
    let (seen, wire_end) = ready(ctx, count..n).await?;
    let end = if let Some(log) = terminal {
        log.finish(ctx, "departure", count, w.start, wire_end)
            .await?
    } else {
        wire_end
    };
    w.close(
        ctx,
        end,
        (0, count, removed),
        survivors,
        surviving_rows,
        seen,
    )
    .await?;
    update_wait::bracket(ctx).await?;
    update_wait::finish(ctx, probe).await;
    println!(
        "pacing_lifetime {{\"start_unix_us\":{start_unix_us},\"end_unix_us\":{}}}",
        wall_us()
    );
    close_fleet(slots).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Start stub `i` on a local socket pair. With `refresh`, wait for its
    /// ROUTE-REFRESH reply; otherwise send its base rows. Return all it wrote.
    pub(super) async fn frames(ctx: &Arc<Ctx>, i: u32, refresh: bool) -> Vec<u8> {
        let (client, mut server) = crate::tests::finish_test_connection().await;
        let stub = start_stub(Arc::clone(ctx), i, client, false);
        let work = async {
            let cease = Message::Notification(NotificationMessage::new(
                NotificationCode::Cease,
                cease_subcode::ADMINISTRATIVE_SHUTDOWN,
                bytes::Bytes::new(),
            ));
            let tx = stub.tx.clone();
            if refresh {
                let request =
                    Message::RouteRefresh(RouteRefreshMessage::new(Afi::Ipv4, Safi::Unicast));
                server
                    .write_all(&encode_message(&request).unwrap())
                    .await
                    .unwrap();
                let replies = &ctx.obs[i as usize].refresh4.completed;
                while replies.load(Ordering::Relaxed) == 0 {
                    tokio::task::yield_now().await;
                }
            } else {
                let slots = [Some(stub)];
                send_rows(ctx, &slots, 1, false, false).await.unwrap();
            }
            tx.send(cease.into()).await.unwrap();
            let mut bytes = Vec::new();
            server.read_to_end(&mut bytes).await.unwrap();
            bytes
        };
        tokio::time::timeout(Duration::from_secs(10), work)
            .await
            .unwrap()
    }

    /// Exact bytes recorded on the revision before the changed-row mode existed.
    #[tokio::test]
    async fn existing_modes_keep_their_exact_frames() {
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|byte| format!("{byte:02x}")).collect()
        }
        let mut ctx = crate::tests::finish_test_ctx();
        Arc::get_mut(&mut ctx).unwrap().totals[0] = 2 * CHURNERS;
        let plain = hex(&frames(&ctx, 1, true).await);
        let mut ctx = crate::tests::finish_test_ctx();
        Arc::get_mut(&mut ctx).unwrap().pacing = Some(Fleet::new(4, 8));
        let base = hex(&frames(&ctx, 0, false).await);
        let reply = hex(&frames(&ctx, 0, true).await);
        let receive_only = hex(&frames(&ctx, 3, true).await);
        assert_eq!(
            [plain, base, reply, receive_only],
            ["ffffffffffffffffffffffffffffffff003302000000144001010040020602010000fc014003040a0900021814000218140003ffffffffffffffffffffffffffffffff0015030602", "ffffffffffffffffffffffffffffffff003702000000144001010040020602010000fc004003040a090001181400001814000118140002ffffffffffffffffffffffffffffffff0015030602", "ffffffffffffffffffffffffffffffff003702000000144001010040020602010000fc004003040a090001181400001814000118140002ffffffffffffffffffffffffffffffff00170200000000ffffffffffffffffffffffffffffffff0015030602", "ffffffffffffffffffffffffffffffff00170200000000ffffffffffffffffffffffffffffffff0015030602"]
        );
    }

    #[test]
    fn group_roster_requires_every_fleet_and_probe_peer() {
        let row = |peer, gid| {
            format!(
                "bgp_peer_update_group{{peer=\"{}\"}} {gid}\n",
                stub_addr(peer)
            )
        };
        let complete = [row(1, 3), row(0, 3), row(2, -1), row(3, 0)].concat();
        assert_eq!(group_roster(&complete, 4).unwrap(), [3, 3, -1, 0]);
        assert!(group_roster(&complete, 5).is_err(), "missing quiet source");
        let quiet = complete.clone() + &row(4, -1);
        assert_eq!(group_roster(&quiet, 5).unwrap(), [3, 3, -1, 0, -1]);
        assert!(group_roster(&quiet, 4).is_err(), "unexpected quiet source");
        assert!(group_roster(&complete.replace(&row(3, 0), ""), 4).is_err());
        assert!(group_roster(&complete.replace(&row(3, 0), &row(4, 0)), 4).is_err());
        assert!(group_roster(&complete.replace(&row(3, 0), &row(1, 0)), 4).is_err());
        assert!(group_roster(&complete.replace("-1", "-2"), 4).is_err());
    }

    #[test]
    fn page_delta_requires_the_same_monotonic_series() {
        assert_eq!(page_delta(None, None).unwrap(), "null");
        assert_eq!(page_delta(Some(3), Some(3)).unwrap(), "0");
        assert_eq!(page_delta(Some(3), Some(7)).unwrap(), "4");
        for (before, after) in [(Some(3), Some(2)), (None, Some(1)), (Some(1), None)] {
            assert!(page_delta(before, after).is_err());
        }
    }

    #[test]
    fn clock_and_terminal_source_proof() {
        let a = ClockAnchor {
            lo: 111,
            epoch: 1000112,
            hi: 114,
        };
        let b = ClockAnchor {
            lo: 1900,
            epoch: 1001901,
            hi: 1902,
        };
        assert_eq!(clock_offsets(a, b).unwrap(), (999998, 1000002));
        assert!(clock_offsets(
            a,
            ClockAnchor {
                epoch: 1001920,
                ..b
            }
        )
        .is_err());
        assert!(clock_offsets(a, ClockAnchor { hi: 2500, ..b }).is_err());
        let line = r#"{"fields":{"message":"physical source departure setup poll","phase":"finish","peer":"127.1.0.1","end_epoch_us":1001100}}"#;
        assert_eq!(finish_epoch(line).unwrap(), Some((stub_addr(0), 1001100)));
        assert_eq!(
            finish_epoch(&line.replace("127.1.0.1", "127.1.0.2")).unwrap(),
            Some((stub_addr(1), 1001100))
        );
        assert_eq!(
            finish_epoch(&line.replace("finish", "input")).unwrap(),
            None
        );
        assert!(finish_epoch(&line.replace("1001100", "null")).is_err());
    }

    #[test]
    fn pacing_fleet_admits_ipv4_remainders_without_churn_peers() {
        for (peers, rows) in [(10, 99), (4, 17)] {
            let fleet = Fleet::new(peers, rows);
            assert_eq!(fleet.family_totals(false, None), Ok([rows, 0]));
            assert_eq!((0..peers).map(|p| fleet.slice(p).1).sum::<u32>(), rows);
            assert!(fleet.family_totals(true, None).is_err());
            assert!(fleet.family_totals(false, Some(rows)).is_err());
        }
    }

    #[test]
    fn stable_denial_excludes_and_rejects_first_source_key_only_at_other_receivers() {
        let mut f = Fleet::new(5, 17);
        f.deny_first = true;
        assert_eq!(
            (0..5).map(|peer| f.expected(peer)).collect::<Vec<_>>(),
            [12, 12, 12, 12, 16]
        );
        for marker in [COMMUNITY_GEN_A, COMMUNITY_GEN_B] {
            if marker == COMMUNITY_GEN_B {
                f.generation.store(2, Ordering::Relaxed);
            }
            let attrs = rs_fixture_attrs(0, PathAttribute::Communities(vec![marker]));
            let row = |i| UnicastNlri {
                v4_ann: vec![base_prefix(i)],
                ..Default::default()
            };
            assert!(f.observe(4, &row(0), &attrs, false, 1).is_err());
            assert!(f.observe(0, &row(1), &attrs, false, 2).is_err());
            f.observe(4, &row(1), &attrs, false, 3).unwrap();
        }
        f.withdrawn_base.store(f.slice(1).0, Ordering::Relaxed);
        assert_eq!(f.expected(4), 12);
        assert_eq!(f.expected(1), 8);
    }

    #[test]
    fn first_contributor_skew_keeps_receiver_and_split_horizon_exact() {
        let mut f = Fleet::new(6, 100);
        f.first_source = 67;
        assert_eq!(
            (0..6).map(|i| f.slice(i)).collect::<Vec<_>>(),
            [(0, 67), (67, 9), (76, 8), (84, 8), (92, 8), (100, 0)]
        );
        for peer in 0..5 {
            let (base, len) = f.slice(peer);
            for index in base..base + len {
                assert_eq!(f.owner(index), peer);
            }
        }
        assert_eq!(f.expected(0), 33);
        assert_eq!(f.expected(1), 91);
        f.withdrawn_base.store(67, Ordering::Relaxed);
        assert_eq!(f.expected(1), 24);
        assert_eq!(f.expected(5), 33);
    }

    #[test]
    fn receiver_checks_origin_export_withdrawal_and_marker_order() {
        let f = Fleet::new(10, 101);
        let p = base_prefix(0);
        let mut attrs = base_attrs_for(0, 0);
        attrs.push(PathAttribute::Communities(vec![COMMUNITY_GEN_A]));
        let row = UnicastNlri {
            v4_ann: vec![p],
            ..Default::default()
        };
        let wd = UnicastNlri {
            v4_wd: vec![p],
            ..Default::default()
        };
        f.reset(9, 1);
        assert!(f.observe(9, &UnicastNlri::default(), &[], true, 1).is_err());
        assert!(f.observe(0, &row, &attrs, false, 2).is_err());
        let mut extra = attrs.clone();
        extra.push(PathAttribute::Med(1));
        assert!(f.observe(9, &row, &extra, false, 2).is_err());
        for (i, wrong) in [
            PathAttribute::Origin(Origin::Incomplete),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 10)),
        ]
        .into_iter()
        .enumerate()
        {
            let mut changed = attrs.clone();
            changed[i] = wrong;
            assert!(f.observe(9, &row, &changed, false, 2).is_err());
            changed.remove(i);
            assert!(f.observe(9, &row, &changed, false, 2).is_err());
        }
        f.observe(9, &row, &attrs, false, 2).unwrap();
        f.observe(9, &UnicastNlri::default(), &[], true, 3).unwrap();
        assert!(f.observe(9, &wd, &[], false, 4).is_err());
        f.withdrawn_base.store(f.slice(1).0, Ordering::Relaxed);
        f.observe(9, &wd, &[], false, 4).unwrap();
        assert!(f.observe(9, &wd, &[], false, 4).is_err());
        for member in 0..f.producers {
            let (start, len) = f.slice(member);
            for index in start..start + len {
                assert_eq!(f.owner(index), member);
            }
        }
    }
}
