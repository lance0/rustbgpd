//! Whole-run unrelated-UPDATE wait probe (`RELOADSTALL_UPDATE_WAIT=1`).
//!
//! Two extra sessions, outside the measured fleet: a source (stub index
//! `n_peers`) announces a prefix nobody else touches every 20 ms, each UPDATE
//! carrying its sequence number as MED, and a witness (`n_peers + 1`) records
//! when each one arrives. The wait is the quantity rrharness's cold-join
//! marker train reports: the time from handing the UPDATE to the daemon's
//! ordinary input path until an already converged witness receives it. A
//! sample is stamped when the 20 ms ticker fires, immediately before the
//! source writes it (rrharness stamps at its FIFO admission), so a stalled
//! socket lengthens the wait rather than delaying the stamp.
//! The pair runs on its own thread and runtime, apart from the fleet's
//! readers, so the harness's own scheduling does not enter the wait.
//!
//! The scenario generator (`GEN_UPDATE_WAIT=1`) isolates the pair by its own
//! route-server policy. The witness's export chain admits only the probe
//! prefix and the source's admits nothing, so neither session ever queues
//! fleet rows: no table, flap fan-out or reload re-export. Fleet chains get no
//! probe term: an extra denial could change which reload path runs.
//! Members therefore receive the probe prefix, one small
//! UPDATE per tick each; their readers strip it before any other accounting
//! and count it as `member_probe_updates` (report-only). Both pair chains are
//! identical in every policy generation, so a reload that changes every member
//! leaves the pair alone. The witness counts every other UPDATE it receives
//! (`witness_other_updates`), and a nonzero count fails the run.
//!
//! Each UPDATE replaces the previous one, so the daemon may send only the
//! newest pending path. A receipt of sequence `s` completes every earlier
//! sample still waiting, at that receipt time; those count as `coalesced`.
//! Samples are charged to the phase in which they were sent.
//!
//! The opt-in quiet probe (`RELOADSTALL_QUIET_PROBE=1`) keeps one UPDATE in
//! flight from its own source (`n_peers + 2`) to the same witness. Each next
//! send waits the configured 50–100 ms from the previous receipt, so the probe
//! never accumulates fleet-credit debt and a receipt completes exactly its own
//! sample. Its session is established but silent when the train is off.

use std::sync::Mutex;

use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use super::*;

pub(crate) const INTERVAL: Duration = Duration::from_millis(20);
/// A recorded sample with no receipt this long after the probe stops fails the run.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn prefix() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24)
}

/// The quiet probe's prefix, separate from the train's so the witness can
/// tell the streams apart and charge each receipt to its own sample.
pub(crate) fn quiet_prefix() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(198, 18, 1, 0), 24)
}

struct Sample {
    sent_us: u64,
    phase: usize,
    arrived_us: Option<u64>,
    direct: bool,
}

impl Sample {
    fn line(&self, label: &str, seq: usize) -> String {
        let arrived = self
            .arrived_us
            .map_or_else(|| "null".into(), |t| t.to_string());
        format!(
            "{label}_sample {{\"seq\":{seq},\"sent_us\":{},\"arrived_us\":{arrived},\"direct\":{}}}",
            self.sent_us, self.direct
        )
    }
}

/// The changed-row mode labels its summary too, so nothing can read it as an older mode's.
fn summary_label(label: Option<&str>) -> &'static str {
    if label == Some("changed_row") {
        "changed_row_summary"
    } else {
        "update_wait_summary"
    }
}

#[derive(Default)]
struct State {
    phases: Vec<String>,
    samples: Vec<Sample>,
    /// Index of the first sample with no receipt.
    pending: usize,
    /// Witness receipts that named a sequence never sent, or carried no MED.
    invalid: u64,
    /// Witness UPDATEs carrying anything but the probe prefix (End-of-RIB excepted).
    witness_other: u64,
    /// Fleet UPDATEs carrying the probe prefix (report-only).
    member_receipts: u64,
    session_error: Option<String>,
}

/// The quiet probe's samples. One UPDATE is in flight, so a receipt completes
/// exactly the next sample; nothing here coalesces.
#[derive(Default)]
struct Quiet {
    samples: Vec<Sample>,
    /// Number of samples the witness has completed.
    pending: usize,
    /// Receipts that skipped, repeated or omitted a sequence.
    invalid: u64,
    /// Fleet UPDATEs carrying the quiet prefix (report-only).
    member_receipts: u64,
}

pub(crate) struct WaitProbe {
    pub(crate) source: u32,
    pub(crate) witness: u32,
    /// The quiet source's stub index (`n_peers + 2`); opens only when a gap is set.
    pub(crate) quiet_source: u32,
    train_enabled: bool,
    quiet_gap: Option<Duration>,
    state: Mutex<State>,
    quiet: Mutex<Quiet>,
    /// Set by [`finish`]: both probes stop between samples.
    stop: watch::Sender<bool>,
    /// Witness receipt `(sequence, arrived_us)` for the quiet writer.
    quiet_receipts: watch::Sender<(u32, u64)>,
}

/// The probe prefix in one daemon UPDATE.
#[derive(Debug, PartialEq)]
pub(crate) enum Seen {
    Announced(Option<u32>),
    Withdrawn,
}

impl WaitProbe {
    /// The pair takes the two stub indexes after the fleet.
    pub(crate) fn new(n_peers: u32) -> Self {
        let probe = Self {
            source: n_peers,
            witness: n_peers + 1,
            quiet_source: n_peers + 2,
            train_enabled: true,
            quiet_gap: None,
            state: Mutex::default(),
            quiet: Mutex::default(),
            stop: watch::channel(false).0,
            quiet_receipts: watch::channel((0u32, 0u64)).0,
        };
        probe.set_phase("warmup".to_owned());
        probe
    }

    pub(crate) fn silent(n_peers: u32) -> Self {
        Self {
            train_enabled: false,
            ..Self::new(n_peers)
        }
    }

    /// Enable the quiet probe with this inter-send gap; `None` leaves it off.
    pub(crate) fn with_quiet_gap(mut self, gap: Option<Duration>) -> Self {
        self.quiet_gap = gap;
        self
    }

    pub(crate) fn quiet_gap(&self) -> Option<Duration> {
        self.quiet_gap
    }

    /// The quiet source sends only beside a running train, so a probe-off leg
    /// establishes its third session and stays silent.
    fn sends_quiet(&self) -> bool {
        self.train_enabled && self.quiet_gap.is_some()
    }

    pub(crate) fn set_phase(&self, label: String) {
        self.state.lock().unwrap().phases.push(label);
    }

    fn pair_line(&self, label: &str) -> String {
        let sessions = if self.quiet_gap.is_some() { 3 } else { 2 };
        let mut line = format!(
            "{label}_pair {{\"source\":{},\"witness\":{},\"established\":{sessions},\"eor\":{sessions},\"train_enabled\":{}",
            self.source, self.witness, self.train_enabled
        );
        if let Some(gap) = self.quiet_gap {
            line.push_str(&format!(
                ",\"quiet_source\":{},\"quiet_gap_ms\":{}",
                self.quiet_source,
                gap.as_millis()
            ));
        }
        line.push('}');
        line
    }

    /// The first `count` samples sent at or after `start`, once they all exist:
    /// their first and last sequences, and when the last one was sent.
    fn window(&self, start: u64, count: usize) -> Option<(usize, usize, u64)> {
        let state = self.state.lock().unwrap();
        let first = state.samples.partition_point(|s| s.sent_us < start) + 1;
        let last = first + count - 1;
        let sample = state.samples.get(last - 1)?;
        Some((first, last, sample.sent_us))
    }

    /// Record a sample before its UPDATE is written; returns its sequence (from 1).
    pub(crate) fn sent(&self, at_us: u64) -> u32 {
        let mut state = self.state.lock().unwrap();
        let phase = state.phases.len() - 1;
        state.samples.push(Sample {
            sent_us: at_us,
            phase,
            arrived_us: None,
            direct: false,
        });
        u32::try_from(state.samples.len()).unwrap()
    }

    /// Witness side. A receipt older than one already recorded changes nothing.
    fn arrived(&self, med: Option<u32>, at_us: u64) {
        let mut state = self.state.lock().unwrap();
        let Some(seq) = med.map(|seq| seq as usize) else {
            state.invalid += 1;
            return;
        };
        if seq == 0 || seq > state.samples.len() {
            state.invalid += 1;
            return;
        }
        let pending = state.pending;
        for (index, sample) in state.samples[..seq].iter_mut().enumerate().skip(pending) {
            sample.arrived_us = Some(at_us);
            sample.direct = index + 1 == seq;
        }
        state.pending = state.pending.max(seq);
    }

    /// Record a quiet sample before its UPDATE is written; returns its
    /// sequence (from 1). The writer sends the next only after this one's
    /// receipt, so at most one is outstanding.
    fn quiet_sent(&self, at_us: u64) -> u32 {
        let phase = {
            let state = self.state.lock().unwrap();
            state.phases.len() - 1
        };
        let mut quiet = self.quiet.lock().unwrap();
        quiet.samples.push(Sample {
            sent_us: at_us,
            phase,
            arrived_us: None,
            direct: false,
        });
        u32::try_from(quiet.samples.len()).unwrap()
    }

    /// Witness side for the quiet probe. One UPDATE is in flight, so a receipt
    /// must complete exactly the next sample; a skipped or repeated sequence
    /// is invalid and is never charged to another sample.
    fn quiet_arrived(&self, med: Option<u32>, at_us: u64) {
        let mut quiet = self.quiet.lock().unwrap();
        let Some(seq) = med.map(|seq| seq as usize) else {
            quiet.invalid += 1;
            return;
        };
        if seq == 0 || seq > quiet.samples.len() || seq != quiet.pending + 1 {
            quiet.invalid += 1;
            return;
        }
        let sample = &mut quiet.samples[seq - 1];
        sample.arrived_us = Some(at_us);
        sample.direct = true;
        quiet.pending = seq;
        self.quiet_receipts.send_replace((
            u32::try_from(seq).expect("a sample count fits a MED"),
            at_us,
        ));
    }

    fn witness_other(&self) {
        self.state.lock().unwrap().witness_other += 1;
    }

    fn session_error(&self, error: String) {
        self.state
            .lock()
            .unwrap()
            .session_error
            .get_or_insert(error);
    }

    fn outstanding(&self) -> usize {
        let state = self.state.lock().unwrap();
        state.samples.len() - state.pending
    }

    fn quiet_outstanding(&self) -> usize {
        let quiet = self.quiet.lock().unwrap();
        quiet.samples.len() - quiet.pending
    }

    /// Remove the probe prefix from a decoded UPDATE so no other accounting sees it.
    pub(crate) fn take(nlri: &mut UnicastNlri, attributes: &[PathAttribute]) -> Option<Seen> {
        Self::take_prefix(nlri, attributes, prefix())
    }

    /// Remove the quiet prefix from a witness UPDATE and read its sequence.
    fn take_quiet(nlri: &mut UnicastNlri, attributes: &[PathAttribute]) -> Option<Seen> {
        Self::take_prefix(nlri, attributes, quiet_prefix())
    }

    fn take_prefix(
        nlri: &mut UnicastNlri,
        attributes: &[PathAttribute],
        probe: Ipv4Prefix,
    ) -> Option<Seen> {
        let (announced, withdrawn) = (nlri.v4_ann.len(), nlri.v4_wd.len());
        nlri.v4_ann.retain(|p| *p != probe);
        nlri.v4_wd.retain(|p| *p != probe);
        if nlri.v4_ann.len() != announced {
            let med = attributes.iter().find_map(|attribute| match attribute {
                PathAttribute::Med(med) => Some(*med),
                _ => None,
            });
            Some(Seen::Announced(med))
        } else {
            (nlri.v4_wd.len() != withdrawn).then_some(Seen::Withdrawn)
        }
    }

    /// Strip both probe prefixes from a fleet member's UPDATE, retaining its
    /// real NLRI, and count each stream's marker receipt (report-only). One
    /// pass per NLRI vector, even with the quiet probe on: the observer sees
    /// every fleet report, so a second scan would be real cost.
    pub(crate) fn strip_member_markers(&self, nlri: &mut UnicastNlri) -> bool {
        let train = prefix();
        let quiet = self.quiet_gap.is_some().then(quiet_prefix);
        let (mut train_seen, mut quiet_seen) = (false, false);
        nlri.v4_ann.retain(|p| {
            if *p == train {
                train_seen = true;
            } else if quiet == Some(*p) {
                quiet_seen = true;
            } else {
                return true;
            }
            false
        });
        nlri.v4_wd.retain(|p| {
            if *p == train {
                train_seen = true;
            } else if quiet == Some(*p) {
                quiet_seen = true;
            } else {
                return true;
            }
            false
        });
        if train_seen {
            self.state.lock().unwrap().member_receipts += 1;
        }
        if quiet_seen {
            self.quiet.lock().unwrap().member_receipts += 1;
        }
        train_seen || quiet_seen
    }

    /// One JSON object, and the reason the run fails, if any.
    fn summary(&self) -> (String, Option<String>) {
        let state = self.state.lock().unwrap();
        let waits = waits(&state.samples);
        let coalesced = state
            .samples
            .iter()
            .filter(|s| s.arrived_us.is_some() && !s.direct)
            .count();
        let unarrived = state.samples.len() - waits.len();
        let error = if let Some(error) = &state.session_error {
            Some(format!("probe session failed: {error}"))
        } else if self.train_enabled && waits.is_empty() {
            Some("no sample reached the witness".to_owned())
        } else if unarrived > 0 {
            Some(format!("{unarrived} sample(s) never reached the witness"))
        } else if state.invalid > 0 {
            Some(format!("{} invalid probe receipt(s)", state.invalid))
        } else if !self.train_enabled && state.member_receipts != 0 {
            Some("probe prefix reached member on silent arm".into())
        } else if !self.train_enabled
            && self.quiet_gap.is_some()
            && self.quiet.lock().unwrap().member_receipts != 0
        {
            Some("quiet prefix reached member on silent arm".into())
        } else if state.witness_other > 0 {
            Some(format!(
                "pair not isolated: witness received {} other UPDATE(s)",
                state.witness_other
            ))
        } else {
            None
        };
        let report = Report {
            source: self.source,
            witness: self.witness,
            interval_ms: INTERVAL.as_millis(),
            sent: state.samples.len(),
            unarrived,
            coalesced,
            invalid: state.invalid,
            witness_other: state.witness_other,
            member_probe_updates: state.member_receipts,
            phases: &state.phases,
            waits,
        };
        (report.json(), error)
    }

    /// The quiet probe's summary, or `None` when it is off or silent.
    fn quiet_summary(&self) -> Option<(String, Option<String>)> {
        if !self.sends_quiet() {
            return None;
        }
        let gap = self.quiet_gap?;
        let (phases, witness_other, session_error) = {
            let state = self.state.lock().unwrap();
            (
                state.phases.clone(),
                state.witness_other,
                state.session_error.clone(),
            )
        };
        let quiet = self.quiet.lock().unwrap();
        let waits = waits(&quiet.samples);
        let unarrived = quiet.samples.len() - waits.len();
        let error = if let Some(error) = &session_error {
            Some(format!("probe session failed: {error}"))
        } else if waits.is_empty() {
            Some("no quiet sample reached the witness".to_owned())
        } else if unarrived > 0 {
            Some(format!(
                "{unarrived} quiet sample(s) never reached the witness"
            ))
        } else if quiet.invalid > 0 {
            Some(format!("{} invalid quiet receipt(s)", quiet.invalid))
        } else if witness_other > 0 {
            Some(format!(
                "pair not isolated: witness received {witness_other} other UPDATE(s)"
            ))
        } else {
            None
        };
        let report = Report {
            source: self.quiet_source,
            witness: self.witness,
            interval_ms: gap.as_millis(),
            sent: quiet.samples.len(),
            unarrived,
            coalesced: 0,
            invalid: quiet.invalid,
            witness_other,
            member_probe_updates: quiet.member_receipts,
            phases: &phases,
            waits,
        };
        Some((report.json(), error))
    }
}

/// Classify and validate one pacing witness UPDATE. The witness must see
/// exactly one probe prefix, announced, with its source's expected attributes;
/// a withdrawal, duplicate NLRI or mixed message is an error.
fn pacing_witness(
    probe: &WaitProbe,
    nlri: &UnicastNlri,
    attributes: &[PathAttribute],
) -> Result<(bool, u32), String> {
    let train_present = nlri.v4_ann.contains(&prefix()) || nlri.v4_wd.contains(&prefix());
    let quiet_present = probe.quiet_gap.is_some()
        && (nlri.v4_ann.contains(&quiet_prefix()) || nlri.v4_wd.contains(&quiet_prefix()));
    let (expected, source, label, is_quiet) = match (train_present, quiet_present) {
        (true, false) => (prefix(), probe.source, "probe", false),
        (false, true) => (quiet_prefix(), probe.quiet_source, "quiet probe", true),
        (true, true) => return Err("mixed probe witness inventory".into()),
        (false, false) => return Err("unexpected witness inventory".into()),
    };
    if !nlri.v4_wd.is_empty() || nlri.v4_ann != [expected] {
        return Err(format!("unexpected {label} witness inventory"));
    }
    let med = attributes.iter().find_map(|attribute| match attribute {
        PathAttribute::Med(med) => Some(*med),
        _ => None,
    });
    let seq = med.ok_or_else(|| format!("missing {label} witness MED"))?;
    let wanted = pacing_windows::rs_fixture_attrs(source, PathAttribute::Med(seq));
    if attributes.len() != wanted.len() || !wanted.iter().all(|a| attributes.contains(a)) {
        return Err(format!("wrong {label} witness attributes"));
    }
    Ok((is_quiet, seq))
}

/// Wait of every received sample: `(wait_us, sequence, phase)`.
fn waits(samples: &[Sample]) -> Vec<(u64, usize, usize)> {
    samples
        .iter()
        .enumerate()
        .filter_map(|(index, sample)| {
            sample
                .arrived_us
                .map(|at| (at - sample.sent_us, index + 1, sample.phase))
        })
        .collect()
}

/// The stats object both probes share.
struct Report<'a> {
    source: u32,
    witness: u32,
    interval_ms: u128,
    sent: usize,
    unarrived: usize,
    coalesced: usize,
    invalid: u64,
    witness_other: u64,
    member_probe_updates: u64,
    phases: &'a [String],
    waits: Vec<(u64, usize, usize)>,
}

impl Report<'_> {
    fn json(&self) -> String {
        let mut phases = Vec::new();
        for (index, label) in self.phases.iter().enumerate() {
            let mut sorted: Vec<u64> = self
                .waits
                .iter()
                .filter(|(_, _, phase)| *phase == index)
                .map(|(wait, _, _)| *wait)
                .collect();
            if sorted.is_empty() {
                continue;
            }
            sorted.sort_unstable();
            phases.push(format!(
                "{{\"phase\":\"{label}\",\"n\":{},\"max_us\":{},\"p99_us\":{}}}",
                sorted.len(),
                sorted[sorted.len() - 1],
                percentile(&sorted, 0.99)
            ));
        }
        let worst = self
            .waits
            .iter()
            .max_by_key(|(wait, seq, _)| (*wait, std::cmp::Reverse(*seq)));
        let mut sorted: Vec<u64> = self.waits.iter().map(|(wait, _, _)| *wait).collect();
        sorted.sort_unstable();
        format!(
            "{{\"source\":{},\"witness\":{},\"interval_ms\":{},\"sent\":{},\"arrived\":{},\
             \"unarrived\":{},\"coalesced\":{},\"invalid\":{},\
             \"witness_other_updates\":{},\"member_probe_updates\":{},\
             \"max_us\":{},\"max_seq\":{},\"max_phase\":\"{}\",\"p99_us\":{},\"p50_us\":{},\
             \"phases\":[{}]}}",
            self.source,
            self.witness,
            self.interval_ms,
            self.sent,
            self.waits.len(),
            self.unarrived,
            self.coalesced,
            self.invalid,
            self.witness_other,
            self.member_probe_updates,
            worst.map_or(0, |w| w.0),
            worst.map_or(0, |w| w.1),
            worst.map_or("none", |w| self.phases[w.2].as_str()),
            percentile(&sorted, 0.99),
            percentile(&sorted, 0.50),
            phases.join(",")
        )
    }
}

/// Nearest-rank over ascending values, matching [`pct`]'s index rule.
fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    sorted[((sorted.len() - 1) as f64 * p).round() as usize]
}

pub(crate) fn set_phase(ctx: &Ctx, label: impl Into<String>) {
    if let Some(probe) = ctx.wait_probe.as_ref() {
        probe.set_phase(label.into());
    }
}

/// Both probes' end-of-run reports, taken before the sessions close so a
/// clean self-close cannot look like a probe session failure.
pub(crate) struct Reports {
    train: (String, Option<String>),
    quiet: Option<(String, Option<String>)>,
}

/// The pair's own OS thread, which returns the reports once both sessions
/// have drained.
pub(crate) struct Sessions(std::thread::JoinHandle<Reports>);

struct Tasks {
    writers: Vec<tokio::task::JoinHandle<Result<OwnedWriteHalf, String>>>,
    readers: Vec<tokio::task::JoinHandle<()>>,
}

async fn open_session(ctx: &Ctx, i: u32) -> Result<TcpStream, String> {
    let open = stub_open(i, stub_asn(i), dualstack());
    let bytes = encode_message(&Message::Open(open)).map_err(|e| format!("open encode: {e}"))?;
    let keepalive = encode_message(&Message::Keepalive).unwrap();
    let local = stub_addr(i);
    establish_stream_with_retry(
        ctx.daemon,
        local,
        &bytes,
        &keepalive,
        CONNECT_WINDOW,
        required_families(dualstack()),
    )
    .await
    .map(|(stream, _, _)| stream)
    .map_err(|error| format!("stub {i} ({local}): {error}; the scenario needs GEN_UPDATE_WAIT=1"))
}

/// Decode daemon messages until EOF, handing each UPDATE to `on_update`.
async fn read_updates(
    mut reader: OwnedReadHalf,
    mut on_update: impl FnMut(&UpdateMessage) -> Result<(), String>,
) -> Result<(), String> {
    let mut frame = BytesMut::with_capacity(1 << 16);
    let mut tmp = vec![0u8; 1 << 16];
    loop {
        let n = reader
            .read(&mut tmp)
            .await
            .map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Err("daemon closed the session".into());
        }
        frame.extend_from_slice(&tmp[..n]);
        while let Some(total) = peek_message_length(&frame, MAX_MESSAGE_LEN)
            .map_err(|e| e.to_string())?
            .map(usize::from)
            .filter(|total| frame.len() >= *total)
        {
            let mut bytes = frame.split_to(total).freeze();
            match decode_message(&mut bytes, MAX_MESSAGE_LEN).map_err(|e| e.to_string())? {
                Message::Update(update) => on_update(&update)?,
                Message::Notification(n) => {
                    return Err(format!("NOTIFICATION {:?}/{}", n.code, n.subcode))
                }
                _ => {}
            }
        }
    }
}

/// Keepalives, plus the 20 ms train on the source, until [`finish`] stops it.
/// Returns the write half so the session stays up while samples drain.
async fn write_loop(
    ctx: Arc<Ctx>,
    mut writer: OwnedWriteHalf,
    train: Option<Vec<PathAttribute>>,
) -> Result<OwnedWriteHalf, String> {
    let probe = ctx.wait_probe.as_ref().unwrap();
    let mut stop = probe.stop.subscribe();
    let keepalive = encode_message(&Message::Keepalive).unwrap();
    let mut ka = tokio::time::interval(Duration::from_secs(u64::from(HOLD_TIME) / 3));
    let mut tick = tokio::time::interval(INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if *stop.borrow_and_update() {
            return Ok(writer);
        }
        tokio::select! {
            biased;
            _ = stop.changed() => {}
            _ = ka.tick() => writer.write_all(&keepalive).await.map_err(|e| format!("keepalive: {e}"))?,
            _ = tick.tick(), if train.is_some() => {
                let mut attrs = train.clone().unwrap();
                let seq = probe.sent(now_us(&ctx));
                attrs.push(PathAttribute::Med(seq));
                let message = announce_msgs_packed(&attrs, &[prefix()], 1, false).pop().unwrap();
                let bytes = encode_message(&message).map_err(|e| format!("encode: {e}"))?;
                writer.write_all(&bytes).await.map_err(|e| format!("write: {e}"))?;
            }
        }
    }
}

/// Copy the timestamp before returning so a waiter never holds the watch
/// read guard while writing to a socket.
async fn quiet_receipt_after(
    rx: &mut watch::Receiver<(u32, u64)>,
    previous: u32,
) -> Result<u64, watch::error::RecvError> {
    rx.wait_for(|(seq, _)| *seq > previous).await.map(|r| r.1)
}

/// The quiet source: send one UPDATE, wait for its witness receipt, then wait
/// the configured gap from that receipt before the next. Keepalives continue
/// while a sample is in flight; no ticker paces the sends.
async fn quiet_loop(
    ctx: Arc<Ctx>,
    mut writer: OwnedWriteHalf,
    train: Vec<PathAttribute>,
) -> Result<OwnedWriteHalf, String> {
    let probe = ctx.wait_probe.as_ref().unwrap();
    let gap = probe.quiet_gap().expect("quiet writer needs a gap");
    let mut stop = probe.stop.subscribe();
    let mut receipts = probe.quiet_receipts.subscribe();
    let keepalive = encode_message(&Message::Keepalive).unwrap();
    let mut ka = tokio::time::interval(Duration::from_secs(u64::from(HOLD_TIME) / 3));
    loop {
        if *stop.borrow_and_update() {
            return Ok(writer);
        }
        let seq = probe.quiet_sent(now_us(&ctx));
        let mut attrs = train.clone();
        attrs.push(PathAttribute::Med(seq));
        let message = announce_msgs_packed(&attrs, &[quiet_prefix()], 1, false)
            .pop()
            .unwrap();
        let bytes = encode_message(&message).map_err(|e| format!("encode: {e}"))?;
        writer
            .write_all(&bytes)
            .await
            .map_err(|e| format!("write: {e}"))?;
        // One in flight: the next send follows this receipt, never a tick.
        let arrived_us = loop {
            tokio::select! {
                biased;
                _ = stop.changed() => return Ok(writer),
                _ = ka.tick() => writer.write_all(&keepalive).await.map_err(|e| format!("keepalive: {e}"))?,
                receipt = quiet_receipt_after(&mut receipts, seq - 1) => match receipt {
                    Ok(at) => break at,
                    Err(_) => return Ok(writer),
                },
            }
        };
        // The timer wheel may fire a little early; the checker and the probe's
        // own contract read the stamped send, so wait out any remainder.
        let target_us =
            arrived_us + u64::try_from(gap.as_micros()).expect("a 50–100 ms gap fits microseconds");
        loop {
            let remaining = target_us.saturating_sub(now_us(&ctx));
            if remaining == 0 {
                break;
            }
            tokio::select! {
                biased;
                _ = stop.changed() => return Ok(writer),
                _ = ka.tick() => writer.write_all(&keepalive).await.map_err(|e| format!("keepalive: {e}"))?,
                _ = tokio::time::sleep(Duration::from_micros(remaining)) => {}
            }
        }
    }
}

/// Establish the source and witness sessions and start the train.
///
/// The pair runs on its own OS thread with a current-thread runtime, so the
/// witness reader and the source's ticker never queue behind fleet readers on
/// the shared runtime. During a reload those readers drain one large envelope
/// per member, and a witness sharing their workers received the probe tens of
/// milliseconds after the daemon wrote it; the probe charged that harness
/// scheduling delay to the daemon. Send and receipt stamps are taken on the
/// pair's thread.
pub(crate) async fn start(ctx: &Arc<Ctx>) -> Option<Sessions> {
    ctx.wait_probe.as_ref()?;
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let ctx = Arc::clone(ctx);
    let thread = std::thread::Builder::new()
        .name("update-wait".into())
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(run_pair(&ctx, ready_tx))
        })
        .unwrap();
    ready_rx
        .await
        .expect("the update-wait thread exits only after the pair is up");
    Some(Sessions(thread))
}

#[derive(Clone, Copy, PartialEq)]
enum Lane {
    Witness,
    Train,
    Quiet,
}

/// The pair's whole life on its own thread: open both sessions, signal
/// `ready`, run until [`finish`] sets the stop flag, then drain and close.
async fn run_pair(ctx: &Arc<Ctx>, ready: tokio::sync::oneshot::Sender<()>) -> Reports {
    let probe = ctx.wait_probe.as_ref().unwrap();
    let mut stop = probe.stop.subscribe();
    let mut tasks = Tasks {
        writers: Vec::new(),
        readers: Vec::new(),
    };
    let matrix = std::env::var_os("RELOADSTALL_IXP_WITNESS").is_some();
    let coverage_only = matrix && std::env::var_os("RELOADSTALL_PROBE_COVERAGE_ONLY").is_some();
    if coverage_only {
        println!("# probe startup: coverage only (no End-of-RIB from OpenBGPD)");
    }
    let mut lanes = vec![(probe.witness, Lane::Witness), (probe.source, Lane::Train)];
    if probe.quiet_gap.is_some() {
        lanes.push((probe.quiet_source, Lane::Quiet));
    }
    for (index, lane) in lanes {
        let train = (lane == Lane::Train && probe.train_enabled).then(|| base_attrs(index));
        let stream = open_session(ctx, index).await.unwrap_or_else(|error| {
            eprintln!("FAIL: update-wait probe session: {error}");
            std::process::exit(1);
        });
        let (reader, writer) = stream.into_split();
        let rctx = Arc::clone(ctx);
        let (eor_tx, eor_rx) = tokio::sync::oneshot::channel();
        let mut eor_tx = Some(eor_tx);
        let mut last_seq = 0;
        let mut quiet_last = 0;
        tasks.readers.push(tokio::spawn(async move {
            let probe = rctx.wait_probe.as_ref().unwrap();
            let result = read_updates(reader, |update| {
                if update.withdrawn_routes.is_empty()
                    && update.path_attributes.is_empty()
                    && update.nlri.is_empty()
                {
                    if let Some(tx) = eor_tx.take() {
                        let _ = tx.send(());
                    } else if rctx.pacing.is_some() {
                        return Err("duplicate pair EoR".into());
                    }
                    return Ok(());
                }
                if lane != Lane::Witness {
                    if rctx.pacing.is_some() || matrix {
                        return Err("UPDATE reached probe source".into());
                    }
                    return Ok(());
                }
                if !probe.train_enabled {
                    return Err("UPDATE reached silent witness".into());
                }
                let parsed = update.parse(true, false, &[]).map_err(|e| e.to_string())?;
                let mut nlri = split_unicast_families(&parsed);
                if rctx.pacing.is_some() {
                    let (is_quiet, seq) = pacing_witness(probe, &nlri, &parsed.attributes)?;
                    let label = if is_quiet { "quiet probe" } else { "probe" };
                    let last = if is_quiet { quiet_last } else { last_seq };
                    if seq <= last {
                        return Err(format!(
                            "non-monotonic {label} witness MED {seq} after {last}"
                        ));
                    }
                    if is_quiet {
                        quiet_last = seq;
                        probe.quiet_arrived(Some(seq), now_us(&rctx));
                    } else {
                        last_seq = seq;
                        probe.arrived(Some(seq), now_us(&rctx));
                    }
                    return Ok(());
                }
                let train_present =
                    nlri.v4_ann.contains(&prefix()) || nlri.v4_wd.contains(&prefix());
                let quiet_present = probe.quiet_gap.is_some()
                    && (nlri.v4_ann.contains(&quiet_prefix())
                        || nlri.v4_wd.contains(&quiet_prefix()));
                if quiet_present {
                    match WaitProbe::take_quiet(&mut nlri, &parsed.attributes) {
                        Some(Seen::Announced(med)) => probe.quiet_arrived(med, now_us(&rctx)),
                        Some(Seen::Withdrawn) => {
                            return Err("quiet probe withdrawal reached witness".into())
                        }
                        None => {}
                    }
                    if nlri.families() == 0 {
                        return Ok(());
                    }
                }
                if train_present {
                    if let Some(Seen::Announced(med)) =
                        WaitProbe::take(&mut nlri, &parsed.attributes)
                    {
                        probe.arrived(med, now_us(&rctx));
                    }
                }
                if nlri.families() != 0 {
                    probe.witness_other();
                }
                Ok(())
            })
            .await;
            if let Err(error) = result {
                probe.session_error(format!("stub {index} reader: {error}"));
            }
        }));
        // Sample only once the daemon has finished this session's start-up
        // (its End-of-RIB), so the train never measures our own PeerUp.
        if !coverage_only
            && !matches!(
                tokio::time::timeout(CONNECT_WINDOW, eor_rx).await,
                Ok(Ok(()))
            )
        {
            eprintln!("FAIL: update-wait probe session: stub {index} sent no End-of-RIB");
            std::process::exit(1);
        }
        let writer = match lane {
            Lane::Quiet if probe.sends_quiet() => {
                tokio::spawn(quiet_loop(Arc::clone(ctx), writer, base_attrs(index)))
            }
            _ => tokio::spawn(write_loop(Arc::clone(ctx), writer, train)),
        };
        tasks.writers.push(writer);
    }
    if let Some(fleet) = &ctx.pacing {
        println!("{}", probe.pair_line(fleet.label()));
    }
    let _ = ready.send(());
    let _ = stop.wait_for(|stopped| *stopped).await;
    let deadline = Instant::now() + DRAIN_TIMEOUT;
    let mut writers = Vec::new();
    for mut task in tasks.writers {
        match tokio::time::timeout_at(deadline.into(), &mut task).await {
            Ok(Ok(Ok(writer))) => writers.push(writer),
            Ok(Ok(Err(error))) => probe.session_error(format!("writer: {error}")),
            Ok(Err(error)) => probe.session_error(format!("writer task: {error}")),
            Err(_) => {
                task.abort();
                probe.session_error("writer did not stop before the drain deadline".into());
            }
        }
    }
    while (probe.outstanding() > 0 || probe.quiet_outstanding() > 0) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Snapshot both reports before any socket closes: a clean self-close would
    // otherwise race the readers and be recorded as a probe session failure.
    let reports = Reports {
        train: probe.summary(),
        quiet: probe.quiet_summary(),
    };
    let cease = encode_message(&Message::Notification(NotificationMessage::new(
        NotificationCode::Cease,
        cease_subcode::ADMINISTRATIVE_SHUTDOWN,
        bytes::Bytes::new(),
    )))
    .unwrap();
    for mut writer in writers {
        let _ = writer.write_all(&cease).await;
        let _ = writer.shutdown().await;
    }
    for reader in tasks.readers {
        reader.abort();
    }
    reports
}

/// Wait for the next decoded marker so the measured events have live brackets.
pub(super) async fn bracket(ctx: &Ctx) -> Result<(), String> {
    let Some(probe) = &ctx.wait_probe else {
        return Ok(());
    };
    if probe.train_enabled {
        let before = probe.state.lock().unwrap().samples.len();
        tokio::time::timeout(DRAIN_TIMEOUT, async {
            while probe.state.lock().unwrap().pending <= before {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .map_err(|_| "no decoded bracket marker".to_owned())?;
    }
    if probe.sends_quiet() {
        // A sample's sequence is its send order, so requiring a receipt past
        // the samples already sent proves a quiet send and receipt after this
        // call: windows open and close with a live quiet sample on both sides.
        let before =
            u32::try_from(probe.quiet.lock().unwrap().samples.len()).expect("sample count fits");
        let mut receipts = probe.quiet_receipts.subscribe();
        match tokio::time::timeout(DRAIN_TIMEOUT, quiet_receipt_after(&mut receipts, before)).await
        {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return Err("quiet receipt channel closed".into()),
            Err(_) => return Err("no quiet bracket receipt".into()),
        }
    }
    Ok(())
}

/// Wait for [`WaitProbe::window`], whether or not its samples have arrived.
pub(super) async fn window(
    ctx: &Ctx,
    start: u64,
    count: usize,
) -> Result<(usize, usize, u64), String> {
    let probe = ctx.wait_probe.as_ref().ok_or("missing probe train")?;
    let limit = DRAIN_TIMEOUT + INTERVAL * 2 * u32::try_from(count).unwrap();
    tokio::time::timeout(limit, async {
        loop {
            if let Some(window) = probe.window(start, count) {
                return window;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .map_err(|_| format!("fewer than {count} probes sent in time"))
}

/// Stop both probes, let recorded samples land, print the raw samples and
/// summaries, then close the sessions.
pub(crate) async fn finish(ctx: &Ctx, sessions: Option<Sessions>) {
    let (Some(probe), Some(Sessions(thread))) = (ctx.wait_probe.as_ref(), sessions) else {
        return;
    };
    probe.stop.send_replace(true);
    let Reports {
        train: (json, error),
        quiet,
    } = tokio::task::spawn_blocking(move || thread.join())
        .await
        .unwrap()
        .expect("update-wait thread panicked");
    let label = ctx.pacing.as_ref().map(|fleet| fleet.label());
    if let Some(label) = label {
        for (i, s) in probe.state.lock().unwrap().samples.iter().enumerate() {
            println!("{}", s.line(label, i + 1));
        }
    } else if std::env::var_os("RELOADSTALL_IXP_WITNESS").is_some() {
        let state = probe.state.lock().unwrap();
        for (i, s) in state.samples.iter().enumerate() {
            println!("ixp_{}", s.line(&state.phases[s.phase], i + 1));
        }
    }
    if probe.sends_quiet() {
        for (i, sample) in probe.quiet.lock().unwrap().samples.iter().enumerate() {
            println!("{}", sample.line("pacing_quiet", i + 1));
        }
    }
    if probe.train_enabled {
        println!("{} {json}", summary_label(label));
    }
    let mut failure = error;
    if let Some((json, error)) = quiet {
        println!("quiet_wait_summary {json}");
        failure = failure.or(error);
    }
    if let Some(error) = failure {
        eprintln!("FAIL: update-wait probe: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary_field<'a>(json: &'a str, key: &str) -> &'a str {
        let start = json.find(&format!("\"{key}\":")).unwrap() + key.len() + 3;
        let end = json[start..].find([',', '}']).unwrap() + start;
        &json[start..end]
    }

    #[test]
    fn a_receipt_completes_every_earlier_pending_sample_at_its_time() {
        let probe = WaitProbe::new(12);
        assert_eq!((probe.source, probe.witness), (12, 13));
        assert_eq!(probe.sent(1_000), 1);
        probe.sent(21_000);
        probe.set_phase("reload1".to_owned());
        assert_eq!(probe.sent(41_000), 3);
        // A long turn holds 1 and 2; the daemon sends only the newest path.
        probe.arrived(Some(2), 300_000);
        // An older receipt after a newer one changes nothing.
        probe.arrived(Some(1), 400_000);
        assert_eq!(probe.outstanding(), 1);
        probe.arrived(Some(3), 42_500);
        assert_eq!(probe.outstanding(), 0);
        let (json, error) = probe.summary();
        assert_eq!(error, None, "{json}");
        assert_eq!(summary_field(&json, "max_us"), "299000");
        assert_eq!(summary_field(&json, "max_seq"), "1");
        assert_eq!(summary_field(&json, "max_phase"), "\"warmup\"");
        assert_eq!(summary_field(&json, "coalesced"), "1");
        assert!(
            json.contains("{\"phase\":\"warmup\",\"n\":2,\"max_us\":299000,"),
            "{json}"
        );
        assert!(
            json.contains("{\"phase\":\"reload1\",\"n\":1,\"max_us\":1500,"),
            "{json}"
        );
    }

    #[test]
    fn existing_probe_records_keep_their_exact_text() {
        let pair = r#"{"source":12,"witness":13,"established":2,"eor":2,"train_enabled":"#;
        assert_eq!(
            WaitProbe::new(12).pair_line("pacing"),
            format!("pacing_pair {pair}true}}")
        );
        assert_eq!(
            WaitProbe::silent(12).pair_line("pacing"),
            format!("pacing_pair {pair}false}}")
        );
        let mut sample = Sample {
            sent_us: 20,
            phase: 0,
            arrived_us: None,
            direct: false,
        };
        assert_eq!(
            sample.line("pacing", 3),
            r#"pacing_sample {"seq":3,"sent_us":20,"arrived_us":null,"direct":false}"#
        );
        (sample.arrived_us, sample.direct) = (Some(25), true);
        assert_eq!(
            sample.line("pacing", 3),
            r#"pacing_sample {"seq":3,"sent_us":20,"arrived_us":25,"direct":true}"#
        );
        for label in [None, Some("pacing")] {
            assert_eq!(summary_label(label), "update_wait_summary");
        }
        assert_eq!(summary_label(Some("changed_row")), "changed_row_summary");
    }

    #[test]
    fn a_window_is_the_first_probes_sent_from_its_start_even_if_unanswered() {
        let probe = WaitProbe::new(12);
        for at in [0, 20_000, 40_000, 60_000] {
            probe.sent(at);
        }
        // A probe stamped exactly at the start counts; earlier ones never do.
        assert_eq!(probe.window(20_000, 2), Some((2, 3, 40_000)));
        assert_eq!(probe.window(20_001, 2), Some((3, 4, 60_000)));
        assert_eq!(probe.window(20_001, 3), None);
        probe.sent(80_000);
        assert_eq!(probe.window(20_001, 3), Some((3, 5, 80_000)));
        // Later probes never extend or move it.
        probe.sent(100_000);
        assert_eq!(probe.window(20_001, 3), Some((3, 5, 80_000)));
    }

    #[test]
    fn a_missing_receipt_or_an_unsent_sequence_fails_the_probe() {
        let probe = WaitProbe::new(12);
        assert!(probe.summary().1.is_some(), "no samples is not a pass");
        probe.sent(0);
        probe.sent(20_000);
        probe.arrived(Some(1), 5_000);
        assert_eq!(
            probe.summary().1.as_deref(),
            Some("1 sample(s) never reached the witness")
        );
        probe.arrived(Some(2), 25_000);
        assert_eq!(probe.summary().1, None);
        probe.arrived(Some(9), 30_000);
        probe.arrived(None, 30_000);
        let (json, error) = probe.summary();
        assert_eq!(summary_field(&json, "invalid"), "2");
        assert!(error.is_some());
    }

    #[test]
    fn a_sample_recorded_but_never_received_fails_the_probe() {
        // The train records a sample before writing it, so a sample still in
        // flight when the probe stops is outstanding, never absent.
        let probe = WaitProbe::new(12);
        probe.sent(0);
        probe.arrived(Some(1), 2_000);
        probe.sent(20_000);
        assert_eq!(probe.outstanding(), 1);
        let (json, error) = probe.summary();
        assert_eq!(summary_field(&json, "sent"), "2");
        assert_eq!(
            error.as_deref(),
            Some("1 sample(s) never reached the witness")
        );
    }

    #[test]
    fn witness_traffic_or_a_session_error_fails_the_probe() {
        let clean = || {
            let probe = WaitProbe::new(12);
            probe.sent(0);
            probe.arrived(Some(1), 2_000);
            assert_eq!(probe.summary().1, None);
            probe
        };
        let probe = clean();
        probe.witness_other();
        let (json, error) = probe.summary();
        assert_eq!(summary_field(&json, "witness_other_updates"), "1");
        assert!(error.unwrap().starts_with("pair not isolated"));
        let probe = clean();
        let mut nlri = UnicastNlri {
            v4_ann: vec![prefix()],
            ..UnicastNlri::default()
        };
        assert!(probe.strip_member_markers(&mut nlri));
        assert_eq!(
            summary_field(&probe.summary().0, "member_probe_updates"),
            "1"
        );
        assert_eq!(probe.summary().1, None, "member receipts are report-only");
        let probe = clean();
        probe.session_error("stub 13 reader: daemon closed the session".into());
        assert!(probe
            .summary()
            .1
            .unwrap()
            .starts_with("probe session failed"));
    }

    #[test]
    fn take_strips_the_probe_prefix_and_reads_its_sequence() {
        let other = base_prefix(7);
        let mut nlri = UnicastNlri {
            v4_ann: vec![prefix()],
            v4_wd: vec![other],
            ..UnicastNlri::default()
        };
        let attrs = [PathAttribute::Origin(Origin::Igp), PathAttribute::Med(41)];
        assert_eq!(
            WaitProbe::take(&mut nlri, &attrs),
            Some(Seen::Announced(Some(41)))
        );
        assert!(nlri.v4_ann.is_empty());
        assert_eq!(nlri.v4_wd, vec![other]);
        assert_eq!(WaitProbe::take(&mut nlri, &attrs), None);
        let mut probe_only = UnicastNlri {
            v4_wd: vec![prefix()],
            ..UnicastNlri::default()
        };
        assert_eq!(WaitProbe::take(&mut probe_only, &[]), Some(Seen::Withdrawn));
        assert_eq!(probe_only.families(), 0);
    }

    fn quiet_probe() -> WaitProbe {
        WaitProbe::new(12).with_quiet_gap(Some(Duration::from_millis(75)))
    }

    #[test]
    fn a_quiet_gap_adds_the_third_session_to_the_pair_receipt() {
        let probe = quiet_probe();
        assert_eq!(probe.quiet_gap(), Some(Duration::from_millis(75)));
        assert_eq!(probe.quiet_source, 14);
        assert_eq!(
            probe.pair_line("pacing"),
            r#"pacing_pair {"source":12,"witness":13,"established":3,"eor":3,"train_enabled":true,"quiet_source":14,"quiet_gap_ms":75}"#
        );
        // A probe-off leg still establishes the third session, silently.
        let silent = WaitProbe::silent(12).with_quiet_gap(Some(Duration::from_millis(50)));
        assert_eq!(
            silent.pair_line("pacing"),
            r#"pacing_pair {"source":12,"witness":13,"established":3,"eor":3,"train_enabled":false,"quiet_source":14,"quiet_gap_ms":50}"#
        );
        assert!(!silent.sends_quiet());
        assert!(silent.quiet_summary().is_none());
        assert_eq!(
            WaitProbe::new(12).with_quiet_gap(None).pair_line("pacing"),
            r#"pacing_pair {"source":12,"witness":13,"established":2,"eor":2,"train_enabled":true}"#
        );
    }

    #[test]
    fn a_quiet_receipt_completes_exactly_its_own_sample() {
        let probe = quiet_probe();
        assert_eq!(probe.quiet_sent(1_000), 1);
        assert_eq!(probe.quiet_outstanding(), 1);
        // A receipt that skips the one in flight is not charged to it.
        probe.quiet_arrived(Some(2), 2_000);
        assert_eq!(probe.quiet_outstanding(), 1);
        assert_eq!(probe.quiet.lock().unwrap().invalid, 1);
        probe.quiet_arrived(Some(1), 5_000);
        assert_eq!(probe.quiet_outstanding(), 0);
        let (json, error) = probe.quiet_summary().unwrap();
        // Skipping the in-flight sample is never a pass, even after it lands.
        assert_eq!(
            error.as_deref(),
            Some("1 invalid quiet receipt(s)"),
            "{json}"
        );
        assert_eq!(summary_field(&json, "source"), "14");
        assert_eq!(summary_field(&json, "witness"), "13");
        assert_eq!(summary_field(&json, "interval_ms"), "75");
        assert_eq!(summary_field(&json, "sent"), "1");
        assert_eq!(summary_field(&json, "max_us"), "4000");
        assert_eq!(summary_field(&json, "coalesced"), "0");
        let quiet = probe.quiet.lock().unwrap();
        let sample = &quiet.samples[0];
        assert_eq!(
            sample.line("pacing_quiet", 1),
            r#"pacing_quiet_sample {"seq":1,"sent_us":1000,"arrived_us":5000,"direct":true}"#
        );
    }

    #[test]
    fn a_repeated_or_missing_quiet_receipt_fails_the_summary() {
        let probe = quiet_probe();
        assert_eq!(
            probe.quiet_summary().unwrap().1.as_deref(),
            Some("no quiet sample reached the witness")
        );
        probe.quiet_sent(0);
        assert_eq!(
            probe.quiet_summary().unwrap().1.as_deref(),
            Some("no quiet sample reached the witness")
        );
        probe.quiet_arrived(Some(1), 2_000);
        probe.quiet_sent(20_000);
        assert_eq!(
            probe.quiet_summary().unwrap().1.as_deref(),
            Some("1 quiet sample(s) never reached the witness")
        );
        probe.quiet_arrived(Some(2), 25_000);
        // A repeated receipt is not a second completion.
        probe.quiet_arrived(Some(2), 26_000);
        let (json, error) = probe.quiet_summary().unwrap();
        assert_eq!(summary_field(&json, "invalid"), "1");
        assert_eq!(error.as_deref(), Some("1 invalid quiet receipt(s)"));
    }

    #[test]
    fn quiet_take_reads_only_the_quiet_prefix() {
        let attrs = [PathAttribute::Med(9)];
        let mut nlri = UnicastNlri {
            v4_ann: vec![quiet_prefix()],
            ..UnicastNlri::default()
        };
        assert_eq!(
            WaitProbe::take_quiet(&mut nlri, &attrs),
            Some(Seen::Announced(Some(9)))
        );
        assert_eq!(nlri.families(), 0);
        assert_eq!(WaitProbe::take(&mut nlri, &attrs), None);
        let mut train = UnicastNlri {
            v4_ann: vec![prefix()],
            ..UnicastNlri::default()
        };
        assert_eq!(WaitProbe::take_quiet(&mut train, &attrs), None);
        assert_eq!(train.v4_ann, vec![prefix()]);
    }

    #[test]
    fn pacing_witness_accepts_only_one_announced_probe_marker() {
        let probe = quiet_probe();
        let row = |ann: &[Ipv4Prefix], wd: &[Ipv4Prefix]| UnicastNlri {
            v4_ann: ann.to_vec(),
            v4_wd: wd.to_vec(),
            ..UnicastNlri::default()
        };
        let attrs = |source, seq| {
            pacing_windows::rs_fixture_attrs(source, PathAttribute::Med(seq)).to_vec()
        };
        assert_eq!(
            pacing_witness(&probe, &row(&[prefix()], &[]), &attrs(probe.source, 1)),
            Ok((false, 1))
        );
        assert_eq!(
            pacing_witness(
                &probe,
                &row(&[quiet_prefix()], &[]),
                &attrs(probe.quiet_source, 2)
            ),
            Ok((true, 2))
        );
        for (nlri, attributes) in [
            // Duplicate NLRI, withdrawal, mixed streams, empty, wrong source.
            (
                row(&[quiet_prefix(), quiet_prefix()], &[]),
                attrs(probe.quiet_source, 2),
            ),
            (row(&[], &[quiet_prefix()]), Vec::new()),
            (
                row(&[prefix(), quiet_prefix()], &[]),
                attrs(probe.source, 2),
            ),
            (row(&[], &[]), Vec::new()),
            (row(&[quiet_prefix()], &[]), attrs(probe.source, 2)),
        ] {
            assert!(
                pacing_witness(&probe, &nlri, &attributes).is_err(),
                "an invalid pacing witness message passed"
            );
        }
        // Without the quiet probe, that prefix is an ordinary unexpected route.
        assert!(pacing_witness(&WaitProbe::new(12), &row(&[quiet_prefix()], &[]), &[]).is_err());
    }

    #[tokio::test]
    async fn a_bracket_requires_a_quiet_send_after_it_begins() {
        let mut ctx = crate::tests::finish_test_ctx();
        Arc::get_mut(&mut ctx).unwrap().wait_probe =
            Some(WaitProbe::new(12).with_quiet_gap(Some(Duration::from_millis(75))));
        let probe = ctx.wait_probe.as_ref().unwrap();
        // This sample was already in flight when the bracket began.
        probe.quiet_sent(0);
        let mut task = std::pin::pin!(bracket(&ctx));
        // Poll to Pending: the train watermark is now fixed at zero samples.
        assert!(tokio::time::timeout(Duration::ZERO, task.as_mut())
            .await
            .is_err());
        probe.sent(0);
        probe.arrived(Some(1), 1);
        // Poll until the quiet half has subscribed; it captures its watermark
        // first, so an already-recorded sample is not a bracket sample.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while probe.quiet_receipts.receiver_count() == 0 {
            let _ = tokio::time::timeout(Duration::ZERO, task.as_mut()).await;
            if probe.quiet_receipts.receiver_count() > 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "bracket never reached the quiet wait"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // The in-flight sample's receipt does not close the bracket.
        probe.quiet_arrived(Some(1), 5);
        assert!(tokio::time::timeout(Duration::ZERO, task.as_mut())
            .await
            .is_err());
        probe.quiet_sent(20_000);
        probe.quiet_arrived(Some(2), 25_000);
        assert!(matches!(
            tokio::time::timeout(Duration::ZERO, task.as_mut()).await,
            Ok(Ok(()))
        ));

        // A silent third session needs no quiet bracket at all.
        let mut ctx = crate::tests::finish_test_ctx();
        Arc::get_mut(&mut ctx).unwrap().wait_probe =
            Some(WaitProbe::silent(12).with_quiet_gap(Some(Duration::from_millis(75))));
        assert_eq!(bracket(&ctx).await, Ok(()));
    }

    #[test]
    fn member_markers_are_stripped_and_counted_per_stream() {
        let probe = WaitProbe::new(12);
        let mut nlri = UnicastNlri {
            v4_ann: vec![prefix(), base_prefix(7)],
            ..UnicastNlri::default()
        };
        assert!(probe.strip_member_markers(&mut nlri));
        assert_eq!(nlri.v4_ann, vec![base_prefix(7)]);
        assert_eq!(probe.state.lock().unwrap().member_receipts, 1);
        // The quiet prefix is an ordinary route while the quiet probe is off.
        let mut quiet_only = UnicastNlri {
            v4_ann: vec![quiet_prefix()],
            ..UnicastNlri::default()
        };
        assert!(!probe.strip_member_markers(&mut quiet_only));
        assert_eq!(quiet_only.v4_ann, vec![quiet_prefix()]);
        let probe = probe.with_quiet_gap(Some(Duration::from_millis(75)));
        let mut mixed = UnicastNlri {
            v4_ann: vec![quiet_prefix(), base_prefix(7)],
            v4_wd: vec![prefix()],
            ..UnicastNlri::default()
        };
        assert!(probe.strip_member_markers(&mut mixed));
        assert_eq!(mixed.v4_ann, vec![base_prefix(7)]);
        assert!(mixed.v4_wd.is_empty());
        assert_eq!(probe.state.lock().unwrap().member_receipts, 2);
        assert_eq!(probe.quiet.lock().unwrap().member_receipts, 1);
    }
}
