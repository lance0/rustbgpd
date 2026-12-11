//! Report-only `one-changed-row-per-reply` reloads (`RELOADSTALL_CHANGED_ROW=S|X`).
//!
//! Both arms send each producer's first row in its own UPDATE with a MED, and
//! the rest of its rows without one. `S` always sends the same MED. `X` sends a
//! new one in each reload's refresh replies, so each reply changes one row. The
//! MED is always four bytes, so both arms send the same rows, messages and bytes.
//!
//! Each reload is graded over the first [`WINDOW_PROBES`] probes sent from its
//! SIGHUP. Inside that window the harness does the same work on both arms: a
//! fixed schedule of `/metrics` reads. It reads everything else after the window.
use super::*;

const WINDOW_PROBES: usize = 500;
/// One `/metrics` read each time this many more window probes have been sent.
const READ_EVERY: usize = 25;
const FIRST_MED: u32 = 1_000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Arm {
    Same,
    Changed,
}

impl Arm {
    fn name(self) -> &'static str {
        match self {
            Self::Same => "S",
            Self::Changed => "X",
        }
    }

    /// The MED sent after `round` reloads; 0 is the initial table.
    fn med(self, round: u32) -> u32 {
        match self {
            Self::Same => FIRST_MED,
            Self::Changed => FIRST_MED + round,
        }
    }
}

pub(super) fn configured() -> Option<Arm> {
    std::env::var_os("RELOADSTALL_CHANGED_ROW")?;
    let vars: Vec<_> = std::env::vars_os()
        .map(|(name, value)| {
            let text = |s: std::ffi::OsString| s.to_string_lossy().into_owned();
            (text(name), text(value))
        })
        .collect();
    let args: Vec<_> = std::env::args().skip(1).collect();
    Some(select(&vars, &args).unwrap_or_else(|error| panic!("changed-row mode: {error}")))
}

/// Allow only what this workload needs. Any other setting or argument could add
/// flap, join, bulk, denial or other load, or change the framing.
fn select(vars: &[(String, String)], args: &[String]) -> Result<Arm, String> {
    let mut arm = None;
    let mut probe = false;
    let mut log = false;
    for (name, value) in vars {
        match (name.as_str(), value.as_str()) {
            ("RELOADSTALL_CHANGED_ROW", "S") => arm = Some(Arm::Same),
            ("RELOADSTALL_CHANGED_ROW", "X") => arm = Some(Arm::Changed),
            ("RELOADSTALL_CHANGED_ROW", _) => return Err(format!("{name} must be S or X")),
            ("RELOADSTALL_UPDATE_WAIT", "1") => probe = true,
            ("RELOADSTALL_DAEMON_LOG", _) => log = true,
            ("GEN_UPDATE_WAIT", "1")
            | ("RELOADSTALL_PACING_FIRST_SOURCE_ROWS" | "RELOADSTALL_RELOAD_METRICS_ADDR", _) => {}
            _ if name.starts_with("RELOADSTALL_") || name.starts_with("GEN_") => {
                return Err(format!("{name}={value} can't be combined with it"));
            }
            _ => {}
        }
    }
    if !probe || !log {
        return Err("it needs RELOADSTALL_UPDATE_WAIT=1 and RELOADSTALL_DAEMON_LOG".into());
    }
    if args.len() != 9 || args.iter().any(|arg| arg.starts_with("--")) || args[7] != "2" {
        return Err("it needs exactly the nine positional arguments, with reloads=2".into());
    }
    arm.ok_or_else(|| "missing RELOADSTALL_CHANGED_ROW".into())
}

impl Fleet {
    pub(super) fn use_changed_row(&mut self, arm: Arm) {
        self.changed_row = Some(arm);
        for peer in &mut self.peers {
            peer.get_mut().unwrap().meds = vec![0; self.producers as usize];
        }
    }

    /// In this mode, `peer`'s whole table and each message's row count: the
    /// first row alone with its current MED, then ordinary UPDATEs. `None` in
    /// every other mode.
    pub(in super::super) fn changed_row_messages(&self, peer: u32) -> Option<Vec<(Message, u32)>> {
        let med = self.changed_row?.med(self.round.load(Ordering::Relaxed));
        let (start, len) = self.slice(peer);
        let keys: Vec<_> = (start..start + len).map(base_prefix).collect();
        let (first, rest) = keys.split_at(keys.len().min(1));
        let attrs = base_attrs(peer);
        let mut first_attrs = attrs.clone();
        first_attrs.push(PathAttribute::Med(med));
        let mut messages = announce_msgs_packed(&first_attrs, first, 1, false);
        messages.extend(announce_msgs_packed(&attrs, rest, NLRI_PER_MSG, false));
        let sizes = first
            .chunks(1)
            .chain(rest.chunks(NLRI_PER_MSG))
            .map(|chunk| chunk.len() as u32);
        Some(messages.into_iter().zip(sizes).collect())
    }

    /// After a reload commits, a receiver may still get the row with its
    /// previous MED before the changed one. It must never go back.
    pub(super) fn observe_med(
        &self,
        inventory: &mut Inventory,
        source: u32,
        attrs: &[PathAttribute],
        at: u64,
    ) -> Result<(), String> {
        let arm = self.changed_row.ok_or("MED outside changed-row mode")?;
        let round = self.round.load(Ordering::Relaxed);
        let seen = &mut inventory.meds[source as usize];
        let med = attrs
            .iter()
            .find_map(|a| match a {
                PathAttribute::Med(med) => Some(*med),
                _ => None,
            })
            .ok_or_else(|| format!("missing MED from {source}"))?;
        if (med != arm.med(round) && med != arm.med(round.saturating_sub(1))) || med < *seen {
            return Err(format!("wrong MED {med} from {source} after {seen}"));
        }
        if med != *seen {
            *seen = med;
            inventory.changed_at = at;
        }
        Ok(())
    }

    /// `true` in every other mode, which keeps no MEDs.
    pub(super) fn meds_current(&self, peer: u32, inventory: &Inventory) -> bool {
        self.changed_row.is_none_or(|arm| {
            let target = arm.med(self.round.load(Ordering::Relaxed));
            (0u32..)
                .zip(&inventory.meds)
                .all(|(source, &med)| source == peer || med == target)
        })
    }

    /// How many (receiver, other producer) pairs hold each first-row MED; 0 is none.
    fn first_row_meds(&self) -> BTreeMap<u32, u64> {
        let mut counts = BTreeMap::new();
        for (peer, inventory) in self.peers.iter().enumerate() {
            for (source, &med) in inventory.lock().unwrap().meds.iter().enumerate() {
                if source != peer {
                    *counts.entry(med).or_default() += 1;
                }
            }
        }
        counts
    }

    /// Newest UPDATE any fleet receiver decoded, changed or not (probes excluded).
    fn last_update(&self) -> u64 {
        let newest = |peer: &Mutex<Inventory>| peer.lock().unwrap().last_at;
        self.peers.iter().map(newest).max().unwrap_or_default()
    }

    /// Every row announced to any receiver so far, including repeats.
    fn announced_rows(&self) -> u64 {
        let rows = |peer: &Mutex<Inventory>| peer.lock().unwrap().announced;
        self.peers.iter().map(rows).sum()
    }

    fn quiet_since(&self, settled: u64, place: &str) -> Result<(), String> {
        if self.last_update() == settled {
            Ok(())
        } else {
            Err(format!("fleet UPDATE outside a window {place}"))
        }
    }
}

/// Everything that must happen before SIGHUP, in order. Returns the window's
/// start and how many announced rows the receivers had decoded by then.
fn start_reload(
    ctx: &Ctx,
    fleet: &Fleet,
    name: &str,
    (round, generation): (u32, u32),
    settled: u64,
    sighup: impl FnOnce() -> std::io::Result<()>,
) -> Result<(u64, u64), String> {
    fleet.quiet_since(settled, &format!("before {name}"))?;
    fleet.round.store(round, Ordering::Relaxed);
    fleet.generation.store(generation, Ordering::Relaxed);
    let announced = fleet.announced_rows();
    let start = now_us(ctx);
    sighup().map_err(|e| e.to_string())?;
    Ok((start, announced))
}

/// Make every scheduled read, even a late one. Return each with when its probe
/// was sent and when the read finished, so the checker can refuse late ones.
async fn scheduled_reads<T>(
    ctx: &Ctx,
    start: u64,
    read: impl AsyncFn() -> Result<T, String>,
) -> Result<Vec<([u64; 2], T)>, String> {
    let mut reads = Vec::new();
    for mark in (READ_EVERY..WINDOW_PROBES).step_by(READ_EVERY) {
        let (_, _, sent) = update_wait::window(ctx, start, mark).await?;
        let value = read().await?;
        reads.push(([sent, now_us(ctx)], value));
    }
    Ok(reads)
}

/// Every session state change the daemon has counted, over all peers.
fn session_transitions(body: &str) -> Result<u64, String> {
    const FAMILY: &str = "bgp_session_state_transitions_total{";
    let mut values = body
        .lines()
        .filter(|line| line.starts_with(FAMILY))
        .map(|line| {
            line.rsplit_once(' ')
                .and_then(|(_, v)| v.parse::<u64>().ok())
        })
        .peekable();
    if values.peek().is_none() {
        return Err("missing session state transitions".into());
    }
    values
        .sum::<Option<u64>>()
        .ok_or_else(|| "invalid session state transitions".into())
}

/// What the stubs wrote, in total: ROUTE-REFRESH requests received, requests
/// not answered, replies, rows, messages, markers and encoded bytes.
fn replies(ctx: &Ctx, round: u32) -> Result<[u64; 7], String> {
    let fleet = ctx.pacing.as_ref().unwrap();
    let mut total = [0; 7];
    for (i, observer) in ctx.obs.iter().enumerate() {
        let x = &observer.refresh4;
        let counts = [
            &x.received,
            &x.suppressed,
            &x.completed,
            &x.sent_nlri,
            &x.sent_messages,
            &x.sent_markers,
            &x.sent_bytes,
        ]
        .map(|count| count.load(Ordering::Relaxed));
        // Totals alone could hide one peer's missing reply behind another's extra one.
        let round = u64::from(round);
        let rows = round * u64::from(fleet.slice(i as u32).1);
        if counts[..4] != [round, 0, round, rows] || counts[5] != round {
            return Err(format!("wrong refresh replies from peer {i}: {counts:?}"));
        }
        for (sum, count) in total.iter_mut().zip(counts) {
            *sum += count;
        }
    }
    Ok(total)
}

async fn reading(metrics: SocketAddr, peers: u32) -> Result<(Snapshot, u64), String> {
    let body = fetch_metrics(metrics, Instant::now() + METRICS_DEADLINE).await?;
    Ok((
        parse_counters(&body, Some(peers + 2))?,
        session_transitions(&body)?,
    ))
}

pub(super) async fn run(
    ctx: &Arc<Ctx>,
    fleet: &Fleet,
    arm: Arm,
    pid: i32,
    policies: [&str; 3],
    metrics: SocketAddr,
) -> Result<(), String> {
    let start_unix_us = wall_us();
    let n = ctx.n_peers;
    let total = fleet.total;
    let mut slots: Vec<Option<Stub>> = (0..n).map(|_| None).collect();
    connect(ctx, &mut slots, 0..n).await?;
    initial_markers(fleet, n).await?;
    let (mut rows, mut messages, mut bytes) = (0, 0, 0);
    for (slot, i) in slots.iter().flatten().zip(0..) {
        for (message, count) in fleet.changed_row_messages(i).unwrap() {
            rows += count;
            messages += 1;
            bytes += encode_message(&message).map_err(|e| e.to_string())?.len();
            slot.tx
                .send(message.into())
                .await
                .map_err(|_| format!("source {i} writer closed"))?;
        }
    }
    ready(ctx, 0..n).await?;
    println!(
        "changed_row_shape {{\"schema\":\"reloadstall-changed-row-v1\",\"mode\":\"one-changed-row-per-reply\",\"arm\":\"{}\",\"peers\":{n},\"prefixes\":{total},\"first_source_rows\":{},\"initial_rows\":{rows},\"initial_messages\":{messages},\"initial_bytes\":{bytes}}}",
        arm.name(),
        fleet.slice(0).1
    );
    let probe = update_wait::start(ctx).await;
    update_wait::bracket(ctx).await?;

    let expected = u64::from(total) * u64::from(n - 1);
    // Each reload is compared with the previous reading, so work between the
    // two windows counts too.
    let (mut before, mut sessions) = reading(metrics, n).await?;
    let mut sent = replies(ctx, 0)?;
    let mut settled = fleet.last_update();
    for (round, name, generation, path) in [
        (1, "reload_b", 2, policies[1]),
        (2, "reload_a", 1, policies[2]),
    ] {
        std::fs::copy(path, policies[0]).map_err(|e| e.to_string())?;
        let log = TerminalLog::open(ctx, fleet)?.ok_or("missing daemon log")?;
        let next = (round, generation);
        let (start, announced_before) = start_reload(ctx, fleet, name, next, settled, || {
            // SAFETY: main requires the supplied positive, native daemon PID.
            match unsafe { libc::kill(pid, libc::SIGHUP) } {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        })?;
        let reads = scheduled_reads(ctx, start, async || counters(metrics, None).await).await?;
        let (first, last, window_end) = update_wait::window(ctx, start, WINDOW_PROBES).await?;
        // Rows decoded from here to the next SIGHUP are outside both windows.
        let announced_after = fleet.announced_rows();
        update_wait::bracket(ctx).await?;
        let mut applied = None;
        for ([_, finished], now) in &reads {
            let turns = now.eor_turns.checked_sub(before.eor_turns);
            if applied.is_none()
                && turns == Some(u64::from(n))
                && reload_applied(before.sighup, now.sighup)?
            {
                applied = Some(*finished);
            }
        }
        let read_times: Vec<_> = reads.iter().map(|(times, _)| times).collect();

        // Everything below is outside the window. Waiting here never extends it:
        // late work is recorded with its own time, and the run stops.
        let (wire_rows, _) = ready(ctx, 0..n).await?;
        let (after, now_sessions) = reading(metrics, n).await?;
        let total_sent = replies(ctx, round)?;
        let [requests, _, replied, rows, messages, markers, bytes] =
            std::array::from_fn(|i| total_sent[i] - sent[i]);
        let up = |observer: &&Obs| observer.established.load(Ordering::Relaxed);
        let established = ctx.obs.iter().filter(up).count();
        let meds: Vec<_> = fleet
            .first_row_meds()
            .into_iter()
            .map(|(med, count)| format!("\"{med}\":{count}"))
            .collect();
        settled = fleet.last_update();
        println!(
            "changed_row_reload {{\"phase\":\"{name}\",\"start_us\":{start},\"window_end_us\":{window_end},\"probes\":{WINDOW_PROBES},\"first_seq\":{first},\"last_seq\":{last},\"metrics_reads\":{read_times:?},\"announced_before\":{announced_before},\"announced_after\":{announced_after},\"applied_us\":{},\"wire_end_us\":{settled},\"receivers\":{n},\"expected_rows\":{expected},\"wire_rows\":{wire_rows},\"first_row_meds\":{{{}}},\"refresh_requests\":{requests},\"refresh_replies\":{replied},\"reply_rows\":{rows},\"reply_messages\":{messages},\"reply_markers\":{markers},\"reply_bytes\":{bytes},\"rib_eor_turns\":{},\"sighup_applied\":{},\"established\":{established},\"session_transitions\":{},\"fallbacks\":{},\"transitions\":{},\"groups_before\":{:?},\"groups_after\":{:?}}}",
            applied.map_or_else(|| "null".to_owned(), |at| at.to_string()),
            meds.join(","),
            after.eor_turns.checked_sub(before.eor_turns).ok_or("EoR counter decreased")?,
            u8::from(reload_applied(before.sighup, after.sighup)?),
            now_sessions.checked_sub(sessions).ok_or("session counter decreased")?,
            delta(&before.fallbacks, &after.fallbacks)?,
            delta(&before.transitions, &after.transitions)?,
            before.groups.as_ref().ok_or("missing groups")?,
            after.groups.as_ref().ok_or("missing groups")?,
        );
        if applied.is_none_or(|at| at > window_end) || settled > window_end {
            return Err(format!("{name}: work finished outside its window"));
        }
        log.reload(ctx, name).await?;
        (before, sessions, sent) = (after, now_sessions, total_sent);
    }

    update_wait::bracket(ctx).await?;
    update_wait::finish(ctx, probe).await;
    // With every fleet reader stopped, no row can be decoded after this reading.
    let writers = stop_readers(slots).await;
    fleet.quiet_since(settled, "after reload_a")?;
    let announced_end = fleet.announced_rows();
    println!(
        "changed_row_lifetime {{\"start_unix_us\":{start_unix_us},\"end_unix_us\":{},\"announced_end\":{announced_end}}}",
        wall_us()
    );
    for writer in writers {
        writer.abort();
        let _ = writer.await;
    }
    Ok(())
}

/// Stop and join every fleet reader. Returns the writers, still running.
async fn stop_readers(
    slots: Vec<Option<Stub>>,
) -> Vec<tokio::task::JoinHandle<Result<(), String>>> {
    for s in slots.iter().flatten() {
        s.reader.abort();
    }
    let mut writers = Vec::new();
    for s in slots.into_iter().flatten() {
        let _ = s.reader.await;
        writers.push(s.writer);
    }
    writers
}

#[cfg(test)]
mod tests {
    use super::super::tests::frames;
    use super::*;

    fn fleet(arm: Arm, peers: u32, total: u32, first_source: u32) -> Fleet {
        let mut fleet = Fleet::new(peers, total);
        fleet.first_source = first_source;
        fleet.use_changed_row(arm);
        fleet
    }

    /// Each message's encoded bytes, rows and MED.
    fn encoded(fleet: &Fleet, peer: u32) -> Vec<(Vec<u8>, Vec<Ipv4Prefix>, Option<u32>)> {
        let messages = fleet.changed_row_messages(peer).unwrap();
        let decode = |(message, count): (Message, u32)| {
            let bytes = encode_message(&message).unwrap().to_vec();
            let Message::Update(update) = message else {
                panic!("expected an UPDATE")
            };
            let parsed = update.parse(true, false, &[]).unwrap();
            let nlri = split_unicast_families(&parsed).v4_ann;
            assert_eq!(count as usize, nlri.len());
            let med = parsed.attributes.iter().find_map(|a| match a {
                PathAttribute::Med(med) => Some(*med),
                _ => None,
            });
            (bytes, nlri, med)
        };
        messages.into_iter().map(decode).collect()
    }

    #[test]
    fn arms_differ_only_in_the_first_rows_med_and_only_after_a_reload() {
        let [same, changed] = [Arm::Same, Arm::Changed].map(|arm| fleet(arm, 5, 2_000, 1_901));
        for round in 0..=2 {
            for f in [&same, &changed] {
                f.round.store(round, Ordering::Relaxed);
            }
            for peer in 0..5 {
                let (s, x) = (encoded(&same, peer), encoded(&changed, peer));
                let (start, len) = same.slice(peer);
                let rows: Vec<_> = s.iter().flat_map(|m| m.1.clone()).collect();
                let wanted: Vec<_> = (start..start + len).map(base_prefix).collect();
                assert_eq!(rows, wanted);
                let sizes: Vec<_> = s.iter().map(|m| m.1.len()).collect();
                let sizes_wanted: &[usize] = match peer {
                    0 => &[1, 900, 900, 100],
                    4 => &[],
                    _ => &[1, 32],
                };
                assert_eq!(sizes, sizes_wanted);
                assert_eq!(s.len(), x.len());
                for (index, (s, x)) in s.iter().zip(&x).enumerate() {
                    assert_eq!((&s.1, s.0.len()), (&x.1, x.0.len()));
                    if index > 0 || round == 0 {
                        assert_eq!(s.0, x.0, "peer {peer} message {index} round {round}");
                    } else {
                        // The last attribute is the MED, so its value is the
                        // four bytes before the single 4-byte /24 row.
                        let value = s.0.len() - 8..s.0.len() - 4;
                        assert_eq!(s.0[..value.start], x.0[..value.start]);
                        assert_eq!(s.0[value.end..], x.0[value.end..]);
                        assert_eq!(s.0[value.clone()], 1_000u32.to_be_bytes());
                        assert_eq!(x.0[value], (1_000 + round).to_be_bytes());
                    }
                    assert_eq!(s.2, (index == 0).then_some(1_000));
                    assert_eq!(x.2, (index == 0).then_some(1_000 + round));
                }
            }
        }
    }

    #[test]
    fn full_shape_totals_match_the_checker() {
        for arm in [Arm::Same, Arm::Changed] {
            let f = fleet(arm, 700, 400_400, 200_000);
            for round in 0..=2 {
                f.round.store(round, Ordering::Relaxed);
                let (mut rows, mut messages, mut bytes) = (0, 0, 0);
                for (message, count) in (0..700).flat_map(|p| f.changed_row_messages(p).unwrap()) {
                    rows += count;
                    messages += 1;
                    bytes += encode_message(&message).unwrap().len();
                }
                // `INITIAL` in check_changed_row.py. A reply round adds 700 markers of 23 bytes.
                assert_eq!((rows, messages, bytes), (400_400, 1_620, 1_676_153));
            }
        }
        assert_eq!(encode_message(&withdraw_msg(&[])).unwrap().len(), 23);
    }

    #[tokio::test]
    async fn each_reply_ends_with_one_marker_and_counts_what_it_wrote() {
        let mut wire = Vec::new();
        for arm in [Arm::Same, Arm::Changed] {
            let mut ctx = crate::tests::finish_test_ctx();
            let inner = Arc::get_mut(&mut ctx).unwrap();
            inner.n_peers = 4;
            inner.pacing = Some(fleet(arm, 4, 8, 0));
            let f = ctx.pacing.as_ref().unwrap();
            f.round.store(1, Ordering::Relaxed);
            for peer in [0, 3] {
                let mut expected = Vec::new();
                for (message, _) in f.changed_row_messages(peer).unwrap() {
                    expected.extend(encode_message(&message).unwrap());
                }
                let marker = encode_message(&withdraw_msg(&[])).unwrap();
                expected.extend(&marker);
                let bytes = frames(&ctx, peer, true).await;
                // The test helper ends the session with one 21-byte Cease.
                assert_eq!(bytes[..bytes.len() - 21], expected);
                let x = &ctx.obs[peer as usize].refresh4;
                let counts = [
                    &x.received,
                    &x.suppressed,
                    &x.completed,
                    &x.sent_nlri,
                    &x.sent_messages,
                    &x.sent_markers,
                    &x.sent_bytes,
                ]
                .map(|count| count.load(Ordering::Relaxed));
                let (rows, messages) = if peer == 0 { (3, 3) } else { (0, 1) };
                let size = expected.len() as u64;
                assert_eq!(counts, [1, 0, 1, rows, messages, 1, size]);
                wire.push(bytes);
            }
            assert!(replies(&ctx, 1).is_err(), "two members never replied");
        }
        assert_eq!(wire[0].len(), wire[2].len());
        assert_ne!(wire[0], wire[2]);
        assert_eq!(wire[1], wire[3]);
    }

    #[test]
    fn replies_need_every_member_not_just_the_right_total() {
        let mut ctx = crate::tests::finish_test_ctx();
        let inner = Arc::get_mut(&mut ctx).unwrap();
        inner.pacing = Some(fleet(Arm::Same, CHURNERS, 14, 0));
        assert_eq!(replies(&ctx, 0).unwrap(), [0; 7]);
        for (i, observer) in ctx.obs.iter().enumerate() {
            let x = &observer.refresh4;
            let rows = ctx.pacing.as_ref().unwrap().slice(i as u32).1;
            for (count, value) in [
                (&x.received, 1),
                (&x.completed, 1),
                (&x.sent_nlri, u64::from(rows)),
                (&x.sent_messages, 3),
                (&x.sent_markers, 1),
                (&x.sent_bytes, 100),
            ] {
                count.store(value, Ordering::Relaxed);
            }
        }
        assert_eq!(replies(&ctx, 1).unwrap(), [8, 0, 8, 14, 24, 8, 800]);
        let picks: [fn(&RefreshAccounting) -> &AtomicU64; 4] = [
            |x| &x.received,
            |x| &x.completed,
            |x| &x.sent_nlri,
            |x| &x.sent_markers,
        ];
        for pick in picks {
            // Move one unit between members, so the totals stay right.
            pick(&ctx.obs[0].refresh4).fetch_add(1, Ordering::Relaxed);
            pick(&ctx.obs[1].refresh4).fetch_sub(1, Ordering::Relaxed);
            assert!(replies(&ctx, 1).is_err());
            pick(&ctx.obs[0].refresh4).fetch_sub(1, Ordering::Relaxed);
            pick(&ctx.obs[1].refresh4).fetch_add(1, Ordering::Relaxed);
        }
        ctx.obs[0].refresh4.suppressed.store(1, Ordering::Relaxed);
        assert!(replies(&ctx, 1).is_err());
    }

    #[test]
    fn receivers_require_the_right_med_alone_on_each_first_row() {
        let row = |keys: &[u32]| UnicastNlri {
            v4_ann: keys.iter().copied().map(base_prefix).collect(),
            ..Default::default()
        };
        let attrs = |generation, med: Option<u32>| {
            let mut attrs =
                rs_fixture_attrs(0, PathAttribute::Communities(vec![generation])).to_vec();
            attrs.extend(med.map(PathAttribute::Med));
            attrs
        };
        for (arm, target) in [(Arm::Same, 1_000), (Arm::Changed, 1_001)] {
            let f = fleet(arm, 4, 9, 0);
            let see = |keys: &[u32], generation, med, at| {
                f.observe(3, &row(keys), &attrs(generation, med), false, at)
            };
            // Source 0 owns rows 0 to 2. Only row 0 carries a MED, and it travels alone.
            assert!(see(&[0], COMMUNITY_GEN_A, None, 1).is_err());
            assert!(see(&[0, 1], COMMUNITY_GEN_A, Some(1_000), 1).is_err());
            assert!(see(&[1, 0], COMMUNITY_GEN_A, None, 1).is_err());
            assert!(see(&[1], COMMUNITY_GEN_A, Some(1_000), 1).is_err());
            assert!(see(&[0], COMMUNITY_GEN_A, Some(1_001), 1).is_err());
            let f = fleet(arm, 4, 9, 0);
            let see = |keys: &[u32], generation, med, at| {
                f.observe(3, &row(keys), &attrs(generation, med), false, at)
            };
            see(&[0], COMMUNITY_GEN_A, Some(1_000), 2).unwrap();
            see(&[1, 2], COMMUNITY_GEN_A, None, 3).unwrap();
            assert_eq!(f.first_row_meds(), BTreeMap::from([(0, 8), (1_000, 1)]));
            // The reload sends the new community, first with the old MED.
            f.round.store(1, Ordering::Relaxed);
            f.generation.store(2, Ordering::Relaxed);
            see(&[0], COMMUNITY_GEN_B, Some(1_000), 4).unwrap();
            assert!(see(&[0], COMMUNITY_GEN_B, Some(1_002), 5).is_err());
            see(&[0], COMMUNITY_GEN_B, Some(target), 6).unwrap();
            assert_eq!(f.last_update(), 6);
            let inventory = f.peers[3].lock().unwrap();
            assert_eq!(
                inventory.changed_at,
                if arm == Arm::Changed { 6 } else { 4 }
            );
            assert_eq!(inventory.meds, [target, 0, 0]);
            drop(inventory);
            // It never goes back to the old MED.
            assert_eq!(
                see(&[0], COMMUNITY_GEN_B, Some(1_000), 7).is_err(),
                arm == Arm::Changed
            );
        }
    }

    #[test]
    fn a_reload_is_complete_only_with_every_current_med() {
        for (arm, after) in [(Arm::Same, true), (Arm::Changed, false)] {
            let f = fleet(arm, 4, 8, 0);
            // A producer never receives its own row.
            for (peer, own) in [(0, 0), (3, 3)] {
                let mut inventory = f.peers[peer as usize].lock().unwrap();
                assert!(!f.meds_current(peer, &inventory));
                for (source, med) in inventory.meds.iter_mut().enumerate() {
                    *med = if source == own { 0 } else { 1_000 };
                }
                f.round.store(0, Ordering::Relaxed);
                assert!(f.meds_current(peer, &inventory));
                f.round.store(1, Ordering::Relaxed);
                assert_eq!(f.meds_current(peer, &inventory), after);
                inventory.meds[1] = 999;
                f.round.store(0, Ordering::Relaxed);
                assert!(!f.meds_current(peer, &inventory));
            }
        }
    }

    /// Four established clients. Two rows per producer, except three for the first.
    fn small_fleet(arm: Arm) -> Arc<Ctx> {
        let mut ctx = crate::tests::finish_test_ctx();
        let inner = Arc::get_mut(&mut ctx).unwrap();
        inner.n_peers = 4;
        inner.wait_probe = Some(update_wait::WaitProbe::new(4));
        inner.pacing = Some(fleet(arm, 4, 8, 0));
        for observer in &ctx.obs {
            observer.established.store(true, Ordering::Relaxed);
        }
        ctx
    }

    fn announce(f: &Fleet, peer: u32, source: u32, first: bool, community: u32, med: u32, at: u64) {
        let (start, len) = f.slice(source);
        let (keys, extra) = if first {
            (start..start + 1, Some(PathAttribute::Med(med)))
        } else {
            (start + 1..start + len, None)
        };
        let mut attrs =
            rs_fixture_attrs(source, PathAttribute::Communities(vec![community])).to_vec();
        attrs.extend(extra);
        let nlri = UnicastNlri {
            v4_ann: keys.map(base_prefix).collect(),
            ..Default::default()
        };
        f.observe(peer, &nlri, &attrs, false, at).unwrap();
    }

    /// Send every receiver every other producer's rows.
    fn announce_table(f: &Fleet, community: u32, med: u32, at: u64) {
        for peer in 0..4 {
            for source in (0..3).filter(|&source| source != peer) {
                announce(f, peer, source, true, community, med, at);
                announce(f, peer, source, false, community, med, at);
            }
        }
    }

    async fn ready_now(ctx: &Ctx) -> Option<(u64, u64)> {
        // The first check runs on the first poll, so a ready fleet never waits.
        tokio::time::timeout(Duration::from_millis(20), ready(ctx, 0..4))
            .await
            .ok()
            .map(Result::unwrap)
    }

    #[tokio::test]
    async fn ready_waits_for_the_new_meds_after_the_new_table() {
        for (arm, med) in [(Arm::Same, 1_000), (Arm::Changed, 1_001)] {
            let ctx = small_fleet(arm);
            let f = ctx.pacing.as_ref().unwrap();
            for peer in 0..4 {
                f.observe(peer, &UnicastNlri::default(), &[], true, 1)
                    .unwrap();
            }
            assert_eq!(ready_now(&ctx).await, None, "no rows yet");
            announce_table(f, COMMUNITY_GEN_A, 1_000, 2);
            assert_eq!(ready_now(&ctx).await, Some((24, 2)));

            f.round.store(1, Ordering::Relaxed);
            f.generation.store(2, Ordering::Relaxed);
            announce_table(f, COMMUNITY_GEN_B, 1_000, 3);
            let early = (arm == Arm::Same).then_some((24, 3));
            assert_eq!(ready_now(&ctx).await, early, "{arm:?}: new table, old MEDs");
            announce_table(f, COMMUNITY_GEN_B, med, 4);
            let end = if arm == Arm::Same { 3 } else { 4 };
            assert_eq!(ready_now(&ctx).await, Some((24, end)));
        }
    }

    #[test]
    fn a_reload_is_set_up_counted_and_stamped_before_sighup() {
        let ctx = small_fleet(Arm::Changed);
        let f = ctx.pacing.as_ref().unwrap();
        announce(f, 3, 0, true, COMMUNITY_GEN_A, 1_000, 5);
        let mut signaled = None;
        let next = (1, 2);
        let (start, announced) = start_reload(&ctx, f, "reload_b", next, 5, || {
            let at = now_us(&ctx);
            let round = f.round.load(Ordering::Relaxed);
            let generation = f.generation.load(Ordering::Relaxed);
            signaled = Some((at, round, generation));
            // A row that arrives as soon as SIGHUP is sent belongs to the window.
            announce(f, 3, 0, true, COMMUNITY_GEN_B, 1_000, 9);
            std::thread::sleep(Duration::from_millis(2));
            Ok(())
        })
        .unwrap();
        let (at, round, generation) = signaled.unwrap();
        assert_eq!(
            (round, generation),
            next,
            "set the round and generation first"
        );
        assert!(start <= at, "stamp the start before SIGHUP");
        assert_eq!(announced, 1, "count the rows before SIGHUP");
        assert_eq!(f.announced_rows(), 2);

        // A failed signal isn't a reload.
        let failed = || Err(std::io::Error::other("no such process"));
        assert!(start_reload(&ctx, f, "reload_a", (2, 1), 9, failed).is_err());
    }

    #[test]
    fn a_fleet_update_before_sighup_stops_the_reload() {
        let ctx = small_fleet(Arm::Same);
        let f = ctx.pacing.as_ref().unwrap();
        announce(f, 3, 0, true, COMMUNITY_GEN_A, 1_000, 5);
        // This repeat changes nothing except when the last UPDATE arrived.
        announce(f, 3, 0, true, COMMUNITY_GEN_A, 1_000, 6);
        let signal = || panic!("sent SIGHUP after a late UPDATE");
        assert_eq!(
            start_reload(&ctx, f, "reload_a", (2, 1), 5, signal),
            Err("fleet UPDATE outside a window before reload_a".into())
        );
        assert_eq!(f.round.load(Ordering::Relaxed), 0);
        assert!(f.quiet_since(5, "").is_err());
        assert_eq!(f.quiet_since(6, ""), Ok(()));
    }

    #[tokio::test]
    async fn no_fleet_reader_decodes_a_row_after_the_final_reading() {
        let ctx = small_fleet(Arm::Same);
        let f = ctx.pacing.as_ref().unwrap();
        // Each reader keeps decoding a repeated row until it's stopped.
        let slots = (0..2)
            .map(|peer| {
                let ctx = Arc::clone(&ctx);
                Some(Stub {
                    tx: mpsc::channel(1).0,
                    reader: tokio::spawn(async move {
                        let f = ctx.pacing.as_ref().unwrap();
                        let mut at = 0;
                        loop {
                            at += 1;
                            announce(f, peer, 2, false, COMMUNITY_GEN_A, 1_000, at);
                            tokio::task::yield_now().await;
                        }
                    }),
                    writer: tokio::spawn(std::future::pending()),
                    refreshes: Arc::default(),
                })
            })
            .collect();
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(
            f.announced_rows() >= 2,
            "both readers decode before they're stopped"
        );
        let writers = stop_readers(slots).await;
        let reading = (f.announced_rows(), f.last_update());
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!((f.announced_rows(), f.last_update()), reading);
        assert_eq!(writers.len(), 2);
        assert!(writers.iter().all(|writer| !writer.is_finished()));
        writers.iter().for_each(tokio::task::JoinHandle::abort);
    }

    #[test]
    fn the_final_reading_follows_the_probes_and_stopped_readers() {
        let source = include_str!("changed_row.rs");
        let run = &source[source.find("pub(super) async fn run(").unwrap()..];
        let run = &run[..run.find("\n}\n").unwrap()];
        let at = |needle: &str| run.find(needle).unwrap_or_else(|| panic!("{needle}"));
        let stop = at("stop_readers(slots).await");
        assert!(at("update_wait::finish(ctx, probe)") < stop);
        assert!(stop < at("quiet_since(settled, \"after reload_a\")"));
        assert!(stop < at("let announced_end"));
        assert!(stop < at("writer.abort()"));
    }

    #[test]
    fn repeated_rows_are_counted_though_the_inventory_stays_the_same() {
        for arm in [Arm::Same, Arm::Changed] {
            let f = fleet(arm, 4, 8, 0);
            announce_table(&f, COMMUNITY_GEN_A, 1_000, 2);
            assert_eq!(f.announced_rows(), 24);
            let state = |f: &Fleet| {
                let inventory = f.peers[3].lock().unwrap();
                (
                    inventory.counts,
                    inventory.meds.clone(),
                    inventory.changed_at,
                )
            };
            let before = state(&f);
            announce(&f, 3, 0, true, COMMUNITY_GEN_A, 1_000, 3);
            assert_eq!(f.announced_rows(), 25, "a repeated first row");
            announce(&f, 3, 0, false, COMMUNITY_GEN_A, 1_000, 4);
            assert_eq!(f.announced_rows(), 27, "two repeated ordinary rows");
            assert_eq!(state(&f), before);
        }
    }

    #[tokio::test]
    async fn the_reader_counts_repeats_but_not_probes_or_markers() {
        let ctx = small_fleet(Arm::Same);
        let f = ctx.pacing.as_ref().unwrap();
        let (client, mut server) = crate::tests::finish_test_connection().await;
        let stub = start_stub(Arc::clone(&ctx), 3, client, false);
        let generation = PathAttribute::Communities(vec![COMMUNITY_GEN_A]);
        let rows = rs_fixture_attrs(0, generation);
        let mut first = rows.to_vec();
        first.push(PathAttribute::Med(1_000));
        let mut probe = base_attrs(4);
        probe.push(PathAttribute::Med(1));
        let update =
            |attrs: &[_], keys: &[_]| announce_msgs_packed(attrs, keys, 900, false).remove(0);
        for message in [
            withdraw_msg(&[]),
            update(&first, &[base_prefix(0)]),
            update(&first, &[base_prefix(0)]),
            update(&probe, &[update_wait::prefix()]),
            update(&rows, &[base_prefix(1), base_prefix(2)]),
        ] {
            let bytes = encode_message(&message).unwrap();
            server.write_all(&bytes).await.unwrap();
        }
        // The last UPDATE proves that the reader is past the probe and the marker.
        tokio::time::timeout(Duration::from_secs(10), async {
            while f.peers[3].lock().unwrap().counts[1] != 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(f.announced_rows(), 4);
        stub.reader.abort();
        stub.writer.abort();
    }

    #[tokio::test]
    async fn every_read_runs_and_records_its_probe_and_when_it_finished() {
        let ctx = small_fleet(Arm::Same);
        let probe = ctx.wait_probe.as_ref().unwrap();
        // All 500 probes have been sent, so every read is late.
        for i in 0..500 {
            probe.sent(i * 20_000);
        }
        let finished = Mutex::new(Vec::new());
        let reads = scheduled_reads(&ctx, 0, async || {
            tokio::time::sleep(Duration::from_millis(2)).await;
            let mut finished = finished.lock().unwrap();
            finished.push(now_us(&ctx));
            Ok(finished.len())
        })
        .await
        .unwrap();
        let finished = finished.into_inner().unwrap();
        assert_eq!(reads.len(), 19);
        for (i, ([sent, at], count)) in reads.into_iter().enumerate() {
            assert_eq!(sent, (25 * (i as u64 + 1) - 1) * 20_000, "wrong probe");
            assert_eq!(count, i + 1, "a read was skipped");
            assert!(at >= finished[i], "stamped before the read finished");
        }
        let failed = scheduled_reads(&ctx, 0, async || Err::<(), _>("refused".into())).await;
        assert_eq!(failed.err(), Some("refused".to_owned()));
    }

    #[test]
    fn existing_fleets_never_use_changed_rows() {
        let f = Fleet::new(4, 8);
        assert_eq!(f.label(), "pacing");
        assert!(f.changed_row_messages(0).is_none());
        assert!(f.meds_current(3, &f.peers[3].lock().unwrap()));
        assert_eq!(fleet(Arm::Same, 4, 8, 0).label(), "changed_row");
    }

    #[test]
    fn mode_selection_allows_only_its_own_workload() {
        let required = [
            ("RELOADSTALL_CHANGED_ROW", "X"),
            ("RELOADSTALL_UPDATE_WAIT", "1"),
            ("RELOADSTALL_DAEMON_LOG", "daemon.log"),
            ("RELOADSTALL_RELOAD_METRICS_ADDR", "127.0.0.1:9179"),
            ("RELOADSTALL_PACING_FIRST_SOURCE_ROWS", "200000"),
            ("GEN_UPDATE_WAIT", "1"),
            ("PATH", "/bin"),
        ];
        let args = ["700", "400400", "1790", "9", "live", "a", "b", "2", "30"];
        let run = |vars: &[(&str, &str)], args: &[&str]| {
            let vars: Vec<_> = vars
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect();
            let args: Vec<_> = args.iter().map(|arg| (*arg).to_owned()).collect();
            select(&vars, &args)
        };
        assert_eq!(run(&required, &args), Ok(Arm::Changed));
        let mut same = required;
        same[0].1 = "S";
        assert_eq!(run(&same, &args), Ok(Arm::Same));

        for (name, value) in [
            ("RELOADSTALL_PACING_DENY", "1"),
            // This mode has the join, flap and bulk windows.
            ("RELOADSTALL_PACING_WINDOWS", "1"),
            ("RELOADSTALL_PACING_EXTENDED", "1"),
            ("RELOADSTALL_MEMBERSHIP_CHURN", "1"),
            ("RELOADSTALL_NLRI_PER_MSG", "1"),
            ("RELOADSTALL_READER_COUNT", "1"),
            ("RELOADSTALL_OVERLAP_FILE", "x"),
            // Route-server control tags change the framing and each
            // observer's targets, so this mode refuses them, even a zero share.
            ("RELOADSTALL_RS_CONTROL_TAG_SHARE", "0.5"),
            ("RELOADSTALL_RS_CONTROL_TAG_SHARE", "0"),
            ("RELOADSTALL_RS_CONTROL_TAG_SEED", "1"),
            ("GEN_FILTER_COUNT", "1"),
            ("GEN_RPKI_CACHE", "127.0.0.1:1"),
            ("RELOADSTALL_A_LATER_KNOB", "0"),
        ] {
            let vars: Vec<_> = required.into_iter().chain([(name, value)]).collect();
            let error = run(&vars, &args).unwrap_err();
            assert!(error.starts_with(name), "{error}");
        }
        for missing in 0..3 {
            let mut vars = required.to_vec();
            vars.remove(missing);
            assert!(run(&vars, &args).is_err());
        }
        for (index, value) in [(0, ""), (0, "x"), (1, "0"), (5, "0")] {
            let mut vars = required;
            vars[index].1 = value;
            assert!(run(&vars, &args).is_err());
        }
        for extra in [
            &["--flapstorm", "50"][..],
            &["--converged-rejoin"],
            &["--no-churn"],
            &["700"],
            &["700", "reload-command"],
        ] {
            assert!(run(&required, &[&args[..], extra].concat()).is_err());
        }
        // Replacing positional arguments must not hide a flag.
        let hidden = [
            "--flapstorm",
            "50",
            "1790",
            "9",
            "live",
            "a",
            "b",
            "2",
            "30",
        ];
        assert!(run(&required, &hidden).is_err());
        let mut one_reload = args;
        one_reload[7] = "1";
        assert!(run(&required, &one_reload).is_err());
    }

    #[test]
    fn session_changes_are_summed_and_never_assumed() {
        let body = "# HELP bgp_session_state_transitions_total x\n\
            bgp_session_state_transitions_total{from=\"idle\",peer=\"a\",to=\"connect\"} 2\n\
            bgp_session_state_transitions_total{from=\"idle\",peer=\"b\",to=\"connect\"} 3\n\
            bgp_session_state_transitions_totals 9\n";
        assert_eq!(session_transitions(body), Ok(5));
        assert!(session_transitions(&body.replace(" 3\n", " x\n")).is_err());
        assert!(session_transitions("other 1\n").is_err());
    }
}
