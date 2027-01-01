//! Encode-once fanout for update-group shared envelopes (LAN-455/LAN-458),
//! with progressive chunk publication (ADR-0109, amended).
//!
//! A clean grouped unicast export-policy transition releases the *same* announce
//! inventory (`Arc`-shared) to every member of an update-group, differing
//! per member only by `announce_source_exclusion`. Before this seam every
//! session task re-encoded the full table itself, so N members paid N full
//! encodes that fair-shared the cores and delayed everyone's first wire
//! UPDATE by the total encode time divided by the core count.
//!
//! VPN and dormant EVPN fanout share the same stream machinery for members
//! with identical eligible payloads. Family withdrawals stay ahead of the
//! shared announce phase; preparation uses the private encoder.
//!
//! The first member to consume its envelope is elected encoder through the
//! envelope's [`rustbgpd_rib::SharedGroupEncode`] cell, a synchronous `OnceLock`.
//! Election and terminal-guard installation complete before any suspension;
//! the producer retains the guard across slice yields, so an initialized cell
//! has either a live encoder or a terminal stream. After grouping the whole
//! inventory by source, the encoder prepares, groups, and encodes bounded
//! route slices, publishing each slice's chunks as they are produced. Every
//! other member proves it carries the same family payload allocation the
//! encoder bound at election, proves byte-equivalence with
//! [`SessionExportProfile::has_same_wire_encoding`], and then *streams* the
//! chunks — sending chunk `i` as soon as it exists instead of awaiting the
//! whole payload — skipping the chunks of its own source (split horizon)
//! and of families it did not negotiate. This makes a member's longest wire
//! silence track per-slice encode latency instead of the full-table encode.
//!
//! Failure semantics: any anomaly (preparation failure, OTC filter hit,
//! single-entry oversize, scoped-link-local IPv4 drop) terminates the
//! stream as `Failed`. The drop guard also publishes failure and notifies
//! waiters if the encoder unwinds or its suspended future is cancelled.
//! Every member falls back to the ordinary per-session encode, which owns
//! the established diagnostics and teardown semantics for each case.
//! Mid-stream fallback is safe by construction — the
//! invariant is per-NLRI attribute identity, not byte-identical chunks (an
//! extended-message member's local re-encode chunks at its negotiated
//! ceiling, and the shared stream's source-sorted walk yields different
//! NLRI order and UPDATE boundaries than the table-order local encode).
//! Every prefix a member already sent carries exactly the attributes the
//! local re-encode attaches to it — the per-route consequence of the
//! wire-equivalence proof — so the receiver sees idempotent
//! re-announcements at the BGP semantic level regardless of message
//! framing, and no route can be skipped: the fallback re-encodes the full
//! envelope from index 0.
//!
//! Chunks never mix source peers even when global attribute interning gives
//! two sources pointer-identical attribute sets: keeping the source in the
//! group key is what lets a member's stream compose exactly as "all chunks
//! minus its own source's". Chunking to the standard (non-extended) ceiling
//! keeps one shared byte stream valid for every member because
//! `has_same_wire_encoding` deliberately ignores the negotiated ceiling —
//! a 4096-byte message is well-formed for an RFC 8654 extended peer too.

use super::export::{
    MpAttrCache, PreparedAttrCache, PreparedUnicastCandidate, ReachNlri, SessionExportProfile,
};
use super::packing::{ChunkSizer, Fit, entry_len, ipv4_entry_len};
use super::{
    Afi, IpAddr, Ipv4NlriEntry, Ipv4UnicastMode, Ipv6Addr, Message, NlriEntry, OutboundRouteUpdate,
    PathAttribute, PeerSession, Route, Safi, UpdateMessage, debug,
};
use crate::fast_hash::FastMap as HashMap;
use bytes::Bytes;
use rustbgpd_rib::PeerId;
use std::any::Any;
use std::sync::{Arc, Mutex, Weak};

/// Routes per encoder slice: each slice is prepared, grouped, encoded, and
/// published as one unit, so consumers' streaming granularity (and the gap
/// floor between their UPDATEs) tracks one slice's encode latency — single-
/// digit milliseconds at reload-stall route shapes — instead of the full
/// table. Sources spanning a slice boundary cost one extra UPDATE each.
///
/// The elected encoder yields only after publishing a complete slice. Its
/// guard survives every suspension and publishes `Failed` if the producer
/// future is dropped, waking followers so they can use ordinary fallback.
/// Source grouping still prepares the whole inventory before the first slice.
pub(super) const PROGRESSIVE_SLICE_ROUTES: usize = 2048;

/// Commands owned work may hold for the run loop. Routine traffic during one
/// encode (a reload mutation, link checks, validation changes, operator
/// reads) fits, so it neither waits nor fails a group encode. A full queue
/// ends the owned work, since an unread close may be next.
pub(super) const DEFERRED_COMMAND_LIMIT: usize = 8;

/// Why owned work must hand its deferred commands to the run loop.
pub(super) enum DeferredStop {
    Close,
    QueueFull,
}

impl DeferredStop {
    // Not `label`: the v1 stable-surface checker traces every `.label()`
    // caller as a pinned metric label source and fails closed on others.
    fn reason(&self) -> &'static str {
        match self {
            Self::Close => "close",
            Self::QueueFull => "queue_full",
        }
    }
}

/// Outcome of one bounded offer to the session command FIFO. `Held` leaves the
/// unconsumed command at the front for the ordinary dispatcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ControlHead {
    /// One eligible command was answered, or an abandoned read discarded.
    Served,
    /// The FIFO head cannot run here; it remains at the front.
    Held,
    /// No command was available; nothing was consumed.
    Empty,
}

/// Test-only pause after a bounded outbound step completes and before its
/// control attempt starts. Inert in production.
#[cfg(test)]
pub(super) struct ControlCheckpointGate {
    pub(super) arrived: tokio::sync::oneshot::Sender<()>,
    pub(super) resume: tokio::sync::oneshot::Receiver<()>,
}

/// Why an elected encoder abandoned a shared encode for its commands. A test
/// hook: production reports each stop on its `debug!` line with `reason`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct SharedEncodeStops {
    /// A held command closes the session.
    pub(super) close: u64,
    /// The deferred-command queue filled.
    pub(super) queue_full: u64,
}

/// Inventory indices grouped by source peer: sources in address order,
/// inventory order kept within each source.
///
/// A counting sort over dense source ids. Every observer waits for this
/// before the first chunk exists, and comparison-sorting 400k indices by an
/// indirect `IpAddr` key costs tens of milliseconds; this pass is linear in
/// the inventory plus a sort of the distinct sources.
pub(super) fn source_grouped_order(announce: &[Route]) -> Vec<usize> {
    source_grouped_indices(announce.iter().map(|route| route.peer))
}

fn source_grouped_indices(peers: impl Iterator<Item = PeerId>) -> Vec<usize> {
    let mut ids: HashMap<IpAddr, usize> = HashMap::default();
    let source_ids: Vec<usize> = peers
        .map(|peer| {
            let next = ids.len();
            *ids.entry(peer.addr()).or_insert(next)
        })
        .collect();
    let mut sources: Vec<(IpAddr, usize)> = ids.into_iter().collect();
    sources.sort_unstable();
    let mut slot = vec![0usize; sources.len()];
    for &id in &source_ids {
        slot[id] += 1;
    }
    let mut start = 0;
    for &(_, id) in &sources {
        let count = slot[id];
        slot[id] = start;
        start += count;
    }
    let mut order = vec![0usize; source_ids.len()];
    for (i, &id) in source_ids.iter().enumerate() {
        order[slot[id]] = i;
        slot[id] += 1;
    }
    order
}

/// One pre-encoded wire UPDATE carrying routes from exactly one source peer
/// and one address family.
#[derive(Clone)]
pub(super) struct SharedAnnounceChunk {
    pub(super) source: PeerId,
    /// The RFC 7947 control rule of every route in the chunk (`0` for none).
    pub(super) rule: u32,
    pub(super) afi: Afi,
    pub(super) safi: Safi,
    pub(super) bytes: Bytes,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum StreamTerminal {
    /// Every chunk of the inventory has been published.
    Complete,
    /// The stream is truncated (encoder anomaly or unwind); every member
    /// falls back to its ordinary per-session encode.
    Failed,
}

#[derive(Default)]
struct ProgressiveStateInner {
    // Unlike the route inventory, retirement does not pace these
    // chunks; whichever holds the cell's last reference drops them in one
    // turn. Envelopes give up their reference once a member's cursor holds
    // the stream, so that is normally the last member's cursor, cleared when
    // its stream completes or fails or when `begin_retirement` tears it down
    // in the session turn. An unstarted follower or the RIB's staged
    // update-group pass can still hold the last reference briefly.
    // Measured with release jemalloc dropping 1M chunks: 10.6 ms at one
    // allocation each, 18.8 ms with an extra shared header each, 0.1 ms as
    // 2,500 grouped 4 KiB chunks, all under the 50 ms stall bar. Release
    // them in the retirement slices if chunk counts grow well past that.
    chunks: Vec<SharedAnnounceChunk>,
    terminal: Option<StreamTerminal>,
}

/// The one announce inventory a shared stream encodes: its family and its
/// `Arc` allocation. The RIB cell carries no payload, so without this a cell
/// reaching envelopes with different inventories (or another family) would
/// let one member stream another member's routes. `Weak` pins the
/// allocation address, so a freed and reused address cannot match, without
/// retaining the routes.
enum SharedPayload {
    /// The announce rows and their control rule column: chunks carry rule
    /// ids, so a member must read the same column the encoder grouped by.
    /// An empty column is not pinned: every envelope owns its own default.
    Unicast(Weak<Vec<Route>>, Option<Weak<Vec<u32>>>),
    Vpn(Weak<Vec<rustbgpd_rib::VpnRibRoute>>),
    Evpn(Weak<Vec<rustbgpd_rib::EvpnRibRoute>>),
}

impl SharedPayload {
    /// Eligibility admits exactly one non-empty announce family.
    fn of(update: &OutboundRouteUpdate) -> Self {
        if !update.evpn_announce.is_empty() {
            Self::Evpn(Arc::downgrade(&update.evpn_announce))
        } else if !update.vpn_announce.is_empty() {
            Self::Vpn(Arc::downgrade(&update.vpn_announce))
        } else {
            Self::Unicast(
                Arc::downgrade(&update.announce),
                (!update.announce_rules.is_empty()).then(|| Arc::downgrade(&update.announce_rules)),
            )
        }
    }

    fn matches(&self, update: &OutboundRouteUpdate) -> bool {
        match self {
            Self::Unicast(payload, rules) => {
                std::ptr::eq(payload.as_ptr(), Arc::as_ptr(&update.announce))
                    && match rules {
                        None => update.announce_rules.is_empty(),
                        Some(rules) => {
                            std::ptr::eq(rules.as_ptr(), Arc::as_ptr(&update.announce_rules))
                        }
                    }
            }
            Self::Vpn(payload) => std::ptr::eq(payload.as_ptr(), Arc::as_ptr(&update.vpn_announce)),
            Self::Evpn(payload) => {
                std::ptr::eq(payload.as_ptr(), Arc::as_ptr(&update.evpn_announce))
            }
        }
    }
}

/// Cell payload created by the elected encoder *before* it encodes anything.
pub(super) struct ProgressiveGroupEncode {
    /// The encoder's profile; consumers reuse chunks only after proving
    /// [`SessionExportProfile::has_same_wire_encoding`] against it.
    profile: SessionExportProfile,
    /// The electing envelope's payload; consumers must carry the same one.
    payload: SharedPayload,
    state: Mutex<ProgressiveStateInner>,
    progress: tokio::sync::Notify,
}

impl ProgressiveGroupEncode {
    fn new(profile: SessionExportProfile, update: &OutboundRouteUpdate) -> Self {
        Self {
            profile,
            payload: SharedPayload::of(update),
            state: Mutex::new(ProgressiveStateInner::default()),
            progress: tokio::sync::Notify::new(),
        }
    }

    fn publish(&self, chunks: Vec<SharedAnnounceChunk>) {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.chunks.extend(chunks);
        }
        self.progress.notify_waiters();
    }

    /// First terminal wins; the encoder's explicit `Complete` makes the
    /// drop guard's `Failed` a no-op on the success path.
    fn finish(&self, terminal: StreamTerminal) {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.terminal.is_none() {
                state.terminal = Some(terminal);
            }
        }
        self.progress.notify_waiters();
    }

    /// Chunks published since `from`, plus the terminal state. Bytes are
    /// refcounted, so the clone-out is cheap.
    pub(super) fn snapshot_from(
        &self,
        from: usize,
        limit: usize,
    ) -> (Vec<SharedAnnounceChunk>, Option<StreamTerminal>) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let end = from.saturating_add(limit).min(state.chunks.len());
        (
            state.chunks.get(from..end).unwrap_or(&[]).to_vec(),
            (end == state.chunks.len())
                .then_some(state.terminal)
                .flatten(),
        )
    }

    pub(super) async fn ready(&self, next: usize) {
        let notified = self.progress.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let (chunks, terminal) = self.snapshot_from(next, 1);
        if chunks.is_empty() && terminal.is_none() {
            notified.await;
        }
    }

    #[cfg(test)]
    pub(super) fn test_new(profile: SessionExportProfile, update: &OutboundRouteUpdate) -> Self {
        Self::new(profile, update)
    }
    #[cfg(test)]
    pub(super) fn test_publish(&self, chunks: Vec<SharedAnnounceChunk>) {
        self.publish(chunks);
    }
    #[cfg(test)]
    pub(super) fn test_finish(&self, terminal: StreamTerminal) {
        self.finish(terminal);
    }
    #[cfg(test)]
    pub(super) fn test_snapshot(&self) -> (usize, Option<StreamTerminal>) {
        let (chunks, terminal) = self.snapshot_from(0, usize::MAX);
        (chunks.len(), terminal)
    }

    /// Logical wire bytes and chunk-vector allocation; excludes allocator
    /// overhead and any spare capacity hidden behind `Bytes`.
    #[cfg(test)]
    pub(super) fn test_retained_bytes(&self) -> (usize, usize, usize) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            state.chunks.len(),
            state.chunks.iter().map(|chunk| chunk.bytes.len()).sum(),
            state.chunks.capacity() * std::mem::size_of::<SharedAnnounceChunk>(),
        )
    }
}

/// Publishes `Failed` and notifies waiters if the producer returns early,
/// unwinds, or is cancelled before its explicit `finish(Complete)`. Installed
/// before the first suspension and retained across slice yields, the guard
/// keeps the stream backed by either a live encoder or a terminal result.
pub(super) struct EncoderGuard<'cell>(pub(super) &'cell ProgressiveGroupEncode);

impl Drop for EncoderGuard<'_> {
    fn drop(&mut self) {
        self.0.finish(StreamTerminal::Failed);
    }
}

/// Whether an envelope carries grouped unicast, VPN or EVPN announcements, optionally
/// bracketed by refresh markers or `EoR` and preceded by that family's
/// withdrawals. Those phases stay per member in the ordinary
/// cursor; only the announce inventory is shared. Anything richer
/// keeps the ordinary path, which handles every payload kind.
fn shared_encode_eligible(update: &OutboundRouteUpdate) -> bool {
    let family_payload = match (
        !update.announce.is_empty(),
        !update.vpn_announce.is_empty(),
        !update.evpn_announce.is_empty(),
    ) {
        (true, false, false) => update.vpn_withdraw.is_empty() && update.evpn_withdraw.is_empty(),
        (false, true, false) => {
            update.shared_withdraw.is_empty()
                && update.withdraw.is_empty()
                && update.evpn_withdraw.is_empty()
        }
        (false, false, true) => {
            update.shared_withdraw.is_empty()
                && update.withdraw.is_empty()
                && update.vpn_withdraw.is_empty()
        }
        _ => false,
    };
    update.shared_group_encode.is_some()
        && family_payload
        && update.flowspec_announce.is_empty()
        && update.flowspec_withdraw.is_empty()
        && update.bgpls_announce.is_empty()
        && update.bgpls_withdraw.is_empty()
        && update.labeled_announce.is_empty()
        && update.labeled_withdraw.is_empty()
        && update.rtc_announce.is_empty()
        && update.rtc_withdraw.is_empty()
        && update.otc_blocked.is_empty()
        && !update.request_refresh_all_negotiated
}

/// Byte-sized chunker mirroring `send_v4_chunked` / `send_mp_chunked`,
/// producing encoded bytes instead of enqueueing. `None` = unshareable
/// (build failure or a single entry over the shared ceiling).
fn encode_chunks<E>(
    entries: &[E],
    max_len: usize,
    size: Option<Fit<'_, E>>,
    mut build: impl FnMut(&[E]) -> Result<UpdateMessage, rustbgpd_wire::EncodeError>,
) -> Option<Vec<Bytes>> {
    let mut out = Vec::new();
    let mut sizer = ChunkSizer::new(max_len);
    let mut idx: usize = 0;
    while idx < entries.len() {
        let end = idx + sizer.next(&entries[idx..], size);
        let candidate = build(&entries[idx..end]);
        if sizer.measured_only(candidate.as_ref().ok()) {
            continue;
        }
        let msg = match candidate {
            Ok(msg) if msg.encoded_len() <= max_len => msg,
            other => {
                if end - idx <= 1 {
                    return None;
                }
                sizer.rejected_build(end - idx, other.as_ref());
                continue;
            }
        };
        sizer.accepted(&msg, end - idx);
        let encoded = rustbgpd_wire::encode_message_with_limit(
            &Message::Update(msg),
            rustbgpd_wire::MAX_MESSAGE_LEN,
        )
        .ok()?;
        out.push(Bytes::from(encoded));
        idx = end;
    }
    Some(out)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct SharedGroupKey {
    source: PeerId,
    rule: u32,
    attrs_ptr: usize,
    next_hop: Option<IpAddr>,
    link_local_next_hop: Option<Ipv6Addr>,
}

enum SharedGroupBody {
    V4Body {
        attrs: Arc<Vec<PathAttribute>>,
        entries: Vec<Ipv4NlriEntry>,
    },
    Mp {
        afi: Afi,
        next_hop: IpAddr,
        link_local_next_hop: Option<Ipv6Addr>,
        attrs: Arc<Vec<PathAttribute>>,
        ipv4_mode: Ipv4UnicastMode,
        entries: Vec<NlriEntry>,
    },
}

struct SharedGroup {
    source: PeerId,
    rule: u32,
    body: SharedGroupBody,
}

/// Prepare, group, and encode one slice of the shared inventory exactly
/// like the per-session path, with the source peer added to the group key.
/// `indices` selects the slice's routes (and their parallel next-hop
/// overrides) out of the full inventory; the encoder passes source-sorted
/// index windows so each slice's groups stay per-source-dense.
/// `None` = the stream is unshareable (the per-session fallback owns the
/// diagnostics and teardown semantics for the failing case).
#[expect(
    clippy::too_many_lines,
    reason = "mirrors the per-session grouping branches in one auditable pass"
)]
pub(super) fn encode_shared_unicast_slice<'r>(
    export: &SessionExportProfile,
    cache: &mut PreparedAttrCache<'r>,
    announce: &'r [Route],
    next_hop_override: &[Option<rustbgpd_policy::NextHopAction>],
    rules: &[u32],
    indices: &[usize],
) -> Option<Vec<SharedAnnounceChunk>> {
    let max_len = usize::from(rustbgpd_wire::MAX_MESSAGE_LEN);
    let mut index: HashMap<SharedGroupKey, usize> = HashMap::default();
    let mut groups: Vec<SharedGroup> = Vec::new();
    for &i in indices {
        let route = &announce[i];
        if export.otc_blocks_unicast_egress(route) {
            // RIB staging removes OTC-blocked routes before this seam; if
            // one slips through, the per-session path owns the per-member
            // diagnostics.
            return None;
        }
        let nh_override = next_hop_override.get(i).and_then(Option::as_ref);
        let rule = rules.get(i).copied().unwrap_or(0);
        let attrs = export.prepared_unicast_attributes_cached(cache, route, nh_override);
        // `finish_unicast_candidate` picks IPv4-body vs MP_REACH from the
        // profile's Extended Next Hop state itself, so this match covers
        // both per-session grouping branches without re-deriving the mode.
        let (key, body_seed) = match export.finish_unicast_candidate(route, nh_override, attrs) {
            Ok(PreparedUnicastCandidate::Ipv4Body { attrs, entry }) => {
                cache
                    .dropped_ipv6_next_hops
                    .note_ipv4_body(nh_override, entry.prefix);
                (
                    SharedGroupKey {
                        source: route.peer,
                        rule,
                        attrs_ptr: Arc::as_ptr(&attrs) as usize,
                        next_hop: None,
                        link_local_next_hop: None,
                    },
                    SharedGroupBody::V4Body {
                        attrs,
                        entries: vec![entry],
                    },
                )
            }
            Ok(PreparedUnicastCandidate::Mp {
                afi,
                next_hop,
                link_local_next_hop,
                attrs,
                entry,
                ipv4_mode,
            }) => (
                SharedGroupKey {
                    source: route.peer,
                    rule,
                    attrs_ptr: Arc::as_ptr(&attrs) as usize,
                    next_hop: Some(next_hop),
                    link_local_next_hop,
                },
                SharedGroupBody::Mp {
                    afi,
                    next_hop,
                    link_local_next_hop,
                    attrs,
                    ipv4_mode,
                    entries: vec![entry],
                },
            ),
            // The exact-export preflight probed every route on this same
            // snapshot before commit; a failure here is the anomaly the
            // per-session path turns into a teardown.
            Err(_) => return None,
        };
        if let Some(&at) = index.get(&key) {
            match (&mut groups[at].body, body_seed) {
                (
                    SharedGroupBody::V4Body { entries, .. },
                    SharedGroupBody::V4Body {
                        entries: seed_entries,
                        ..
                    },
                ) => entries.extend(seed_entries),
                (
                    SharedGroupBody::Mp { entries, .. },
                    SharedGroupBody::Mp {
                        entries: seed_entries,
                        ..
                    },
                ) => entries.extend(seed_entries),
                // A key collision across body kinds cannot happen (MP keys
                // always carry a next hop, body keys never do), but sharing
                // must stay provable rather than clever.
                _ => return None,
            }
        } else {
            index.insert(key, groups.len());
            groups.push(SharedGroup {
                source: route.peer,
                rule,
                body: body_seed,
            });
        }
    }
    let mut chunks = Vec::new();
    for group in &groups {
        let (afi, encoded) = match &group.body {
            SharedGroupBody::V4Body { attrs, entries } => (
                Afi::Ipv4,
                encode_chunks(
                    entries,
                    max_len,
                    Some(&ipv4_entry_len(
                        export.add_path_send((Afi::Ipv4, Safi::Unicast)),
                    )),
                    |chunk| export.build_ipv4_body(chunk, &[], attrs),
                ),
            ),
            SharedGroupBody::Mp {
                afi,
                next_hop,
                link_local_next_hop,
                attrs,
                ipv4_mode,
                entries,
            } => (
                *afi,
                encode_chunks(
                    entries,
                    max_len,
                    Some(&entry_len(export.add_path_send((*afi, Safi::Unicast)))),
                    |chunk| {
                        export.build_mp_reach(
                            *afi,
                            Safi::Unicast,
                            *next_hop,
                            *link_local_next_hop,
                            attrs,
                            ReachNlri::Unicast(chunk),
                            *ipv4_mode,
                        )
                    },
                ),
            ),
        };
        chunks.extend(encoded?.into_iter().map(|bytes| SharedAnnounceChunk {
            source: group.source,
            rule: group.rule,
            afi,
            safi: Safi::Unicast,
            bytes,
        }));
    }
    Some(chunks)
}

/// Use the same label, Add-Path and scoped next-hop preparation as the
/// private encoder. Source-separated groups keep split horizon explicit.
pub(super) fn encode_shared_vpn_slice(
    export: &SessionExportProfile,
    announce: &[rustbgpd_rib::VpnRibRoute],
    indices: &[usize],
) -> Option<Vec<SharedAnnounceChunk>> {
    use super::outbound::{MpGroupIndex, MpRouteGroup};
    let mut cache = MpAttrCache::default();
    let mut sources: HashMap<
        PeerId,
        (MpGroupIndex, Vec<MpRouteGroup<rustbgpd_wire::VpnNlriEntry>>),
    > = HashMap::default();
    for &i in indices {
        let route = &announce[i];
        let family = route.afi_safi();
        // Add-Path disqualifies a peer from the RIB's group. Refuse an
        // inconsistent envelope rather than share path identifiers.
        if route.path_id != 0 || export.add_path_send(family) {
            return None;
        }
        let prepared = export
            .prepare_vpn_candidate_with(route, || {
                export.prepare_mp_attributes_cached(
                    &mut cache,
                    &route.attributes,
                    route.origin_type,
                    route.peer_router_id,
                    family,
                    route.status.is_llgr_stale(),
                )
            })
            .ok()?;
        let (index, groups) = sources.entry(route.peer).or_default();
        index.push(groups, family, prepared);
    }
    let mut chunks = Vec::new();
    for (source, (_, groups)) in sources {
        for ((afi, safi), next_hop, link_local, attrs, entries) in groups {
            let encoded = encode_chunks(
                &entries,
                usize::from(rustbgpd_wire::MAX_MESSAGE_LEN),
                None,
                |entries| {
                    export.build_mp_reach(
                        afi,
                        safi,
                        next_hop,
                        link_local,
                        &attrs,
                        ReachNlri::Vpn(entries),
                        Ipv4UnicastMode::Body,
                    )
                },
            )?;
            chunks.extend(encoded.into_iter().map(|bytes| SharedAnnounceChunk {
                source,
                rule: 0,
                afi,
                safi,
                bytes,
            }));
        }
    }
    Some(chunks)
}

/// Reuse private EVPN reflection/next-hop preparation, retaining source
/// separation and the same standard message ceiling as other shared families.
pub(super) fn encode_shared_evpn_slice(
    export: &SessionExportProfile,
    announce: &[rustbgpd_rib::EvpnRibRoute],
    indices: &[usize],
) -> Option<Vec<SharedAnnounceChunk>> {
    use super::outbound::{MpGroupIndex, MpRouteGroup};
    let family = (Afi::L2Vpn, Safi::Evpn);
    if export.add_path_send(family) {
        return None;
    }
    let mut cache = MpAttrCache::default();
    let mut sources: HashMap<PeerId, (MpGroupIndex, Vec<MpRouteGroup<rustbgpd_wire::EvpnRoute>>)> =
        HashMap::default();
    for &i in indices {
        let route = &announce[i];
        let prepared = SessionExportProfile::prepare_evpn_candidate_with(route, || {
            export.prepare_mp_attributes_cached(
                &mut cache,
                &route.attributes,
                route.origin_type,
                route.peer_router_id,
                family,
                route.is_llgr_stale,
            )
        });
        let (index, groups) = sources.entry(route.peer).or_default();
        index.push(groups, family, prepared);
    }
    let mut chunks = Vec::new();
    for (source, (_, groups)) in sources {
        for ((afi, safi), next_hop, link_local, attrs, routes) in groups {
            let encoded = encode_chunks(
                &routes,
                usize::from(rustbgpd_wire::MAX_MESSAGE_LEN),
                None,
                |routes| {
                    export.build_mp_reach(
                        afi,
                        safi,
                        next_hop,
                        link_local,
                        &attrs,
                        ReachNlri::Evpn(routes),
                        Ipv4UnicastMode::Body,
                    )
                },
            )?;
            chunks.extend(encoded.into_iter().map(|bytes| SharedAnnounceChunk {
                source,
                rule: 0,
                afi,
                safi,
                bytes,
            }));
        }
    }
    Some(chunks)
}

impl PeerSession {
    /// Judge one arriving command on arrival: only a live snapshot, a
    /// ROUTE-REFRESH request, or a link check with work may run ahead of
    /// owned output. A held check reads the current snapshot when it runs, so
    /// a later one adds nothing and is dropped. A canceled read is dropped
    /// here; a mutation or close is returned for normal handling.
    fn admit_control_command(&mut self, command: crate::PeerCommand) -> Option<crate::PeerCommand> {
        let nothing_to_do = match command {
            crate::PeerCommand::CheckLinks => {
                self.check_links_effect().is_none()
                    || self
                        .deferred_commands
                        .iter()
                        .any(|held| matches!(held, crate::PeerCommand::CheckLinks))
            }
            ref command => command.is_canceled_read(),
        };
        (!nothing_to_do).then_some(command)
    }

    /// Queue a command read during owned work, in arrival order, then serve
    /// what may run ahead of the run loop.
    pub(super) fn handle_read_during_wait(&mut self, command: crate::PeerCommand) {
        if let Some(command) = self.admit_control_command(command) {
            self.deferred_commands.push_back(command);
        }
        self.serve_deferred_reads();
    }

    /// One synchronous control-service head operation: answer an eligible
    /// command or drop an abandoned read (`None`), or return the command for
    /// the ordinary dispatcher. It does not await. The dispatcher, the owned-work
    /// checkpoint drains and the bounded post-slice checkpoint all use it.
    pub(super) fn serve_control_head(
        &mut self,
        command: crate::PeerCommand,
    ) -> Option<crate::PeerCommand> {
        if command.is_canceled_read() {
            return None;
        }
        match command {
            crate::PeerCommand::QueryState { reply } => {
                self.answer_state_query(reply);
                None
            }
            crate::PeerCommand::QueryImportPolicyTermHits { reply } => {
                self.answer_import_policy_term_hits(reply);
                None
            }
            crate::PeerCommand::SendRouteRefresh {
                afi,
                safi,
                replay_retained,
                only_if_owed,
                ticket,
                reply,
            } => {
                if ticket.claim() {
                    let answer =
                        self.answer_refresh_command(afi, safi, replay_retained, only_if_owed);
                    let _ = reply.send(answer);
                } else {
                    tracing::info!(
                        peer = %self.peer_label,
                        ?afi,
                        ?safi,
                        "route-refresh command withdrawn by its caller; ignoring it"
                    );
                }
                None
            }
            crate::PeerCommand::ExplainImportPolicy {
                afi,
                safi,
                prefix,
                path_id,
                reply,
            } => {
                self.answer_explain_import_policy(afi, safi, prefix, path_id, reply);
                None
            }
            crate::PeerCommand::ListRejectedRoutes {
                after,
                page_size,
                reply,
            } => {
                self.answer_list_rejected_routes(after.as_ref(), page_size, reply);
                None
            }
            crate::PeerCommand::ListPrePolicyRoutes {
                afi,
                after,
                page_size,
                reply,
            } => {
                self.answer_pre_policy_routes(afi, after.as_ref(), page_size, reply);
                None
            }
            crate::PeerCommand::BmpPrePolicyPage { request } => {
                self.answer_bmp_pre_policy_page(*request);
                None
            }
            command => Some(command),
        }
    }

    /// Offer one control-service turn to the FIFO head: the oldest deferred
    /// command, otherwise at most one live command. Does not await or fetch
    /// a successor when the head is held.
    pub(super) fn try_serve_control_head(&mut self) -> ControlHead {
        let (command, already_admitted) = match self.deferred_commands.pop_front() {
            Some(command) => (command, true),
            None => match self.commands.try_recv() {
                Ok(command) => (command, false),
                Err(_) => return ControlHead::Empty,
            },
        };
        // The deferred queue already judged its commands on arrival; only a
        // live command needs that judgement here.
        let command = if already_admitted {
            command
        } else {
            match self.admit_control_command(command) {
                Some(command) => command,
                None => return ControlHead::Served,
            }
        };
        match self.serve_control_head(command) {
            None => ControlHead::Served,
            Some(command) => {
                self.deferred_commands.push_front(command);
                ControlHead::Held
            }
        }
    }

    /// Discard abandoned snapshots, then answer the leading small operator
    /// snapshots and ROUTE-REFRESH requests in order. The first other
    /// command, a mutation included, stops the run, so nothing passes it.
    pub(super) fn serve_deferred_reads(&mut self) {
        self.deferred_commands
            .retain(|held| !held.is_canceled_read());
        while let Some(command) = self.deferred_commands.pop_front() {
            match self.serve_control_head(command) {
                None => {}
                Some(command) => {
                    self.deferred_commands.push_front(command);
                    break;
                }
            }
        }
    }

    /// Whether owned work must hand its held commands to the run loop now:
    /// one closes the session (a link check whose link is down now and a
    /// graceful-restart close that applies now and that its caller has not
    /// withdrawn included), or the queue is full and the next unread command
    /// may be a close. A held link check re-reads the current snapshot: no
    /// allocation unless its link is down.
    pub(super) fn deferred_commands_stop(&self) -> Option<DeferredStop> {
        if self.deferred_commands.iter().any(|held| {
            held.closes_session()
                || match held {
                    crate::PeerCommand::CheckLinks => self.check_links_closes(),
                    crate::PeerCommand::CloseForGracefulRestart { ticket, .. } => {
                        !ticket.is_claimed() && self.graceful_restart_close_applies()
                    }
                    _ => false,
                }
        }) {
            Some(DeferredStop::Close)
        } else if self.deferred_commands.len() >= DEFERRED_COMMAND_LIMIT {
            Some(DeferredStop::QueueFull)
        } else {
            None
        }
    }

    /// Each `PROGRESSIVE_SLICE_ROUTES` slice (2,048 routes) admits up to
    /// `DEFERRED_COMMAND_LIMIT` (8) new commands. These can be operator reads:
    /// an all-path Explain scans the decision cache. Return why the encode
    /// must stop, if anything needs the ordinary dispatcher.
    ///
    /// Once a close has started, this encode belongs to its drain. The queued
    /// commands arrived after that close and wait for it; the drain's own
    /// deadline bounds the encode.
    fn poll_shared_group_command(&mut self) -> Option<DeferredStop> {
        if self
            .writer_close_started
            .as_ref()
            .is_some_and(super::writer::CloseStarted::started)
        {
            return None;
        }
        self.serve_deferred_reads();
        for _ in 0..DEFERRED_COMMAND_LIMIT {
            if self.deferred_commands.len() >= DEFERRED_COMMAND_LIMIT {
                break;
            }
            let Ok(command) = self.commands.try_recv() else {
                break;
            };
            self.handle_read_during_wait(command);
        }
        let stop = self.deferred_commands_stop()?;
        match stop {
            DeferredStop::Close => self.shared_encode_stops.close += 1,
            DeferredStop::QueueFull => self.shared_encode_stops.queue_full += 1,
        }
        Some(stop)
    }

    /// Elect synchronously, then publish with cooperative slice boundaries.
    /// Both roles subsequently resume from the ordinary session cursor.
    pub(super) async fn prepare_shared_group(
        &mut self,
        update: &OutboundRouteUpdate,
    ) -> Option<(Arc<ProgressiveGroupEncode>, usize)> {
        if !shared_encode_eligible(update) {
            return None;
        }
        let shared = update.shared_group_encode.as_ref()?;
        let snapshot = update.exact_export_snapshot.as_ref()?;
        let export = snapshot.as_any().downcast_ref::<SessionExportProfile>()?;
        if rustbgpd_rib::ExactExportSnapshot::owner_id(export)
            != rustbgpd_rib::ExactExportEncoder::owner_id(self.export_encoder.as_ref())
        {
            return None;
        }
        let mut elected_encoder = false;
        let cell = shared.cell.get_or_init(|| {
            elected_encoder = true;
            Arc::new(ProgressiveGroupEncode::new(export.clone(), update))
                as Arc<dyn Any + Send + Sync>
        });
        let encode = Arc::clone(cell).downcast::<ProgressiveGroupEncode>().ok()?;
        if elected_encoder {
            let next = self
                .encode_and_send_shared_group(&encode, update, export)
                .await?;
            Some((encode, next))
        } else if encode.payload.matches(update) && export.has_same_wire_encoding(&encode.profile) {
            Some((encode, 0))
        } else {
            None
        }
    }

    /// Encoder role: encode the inventory slice by slice, publishing each
    /// slice's chunks for the group and sending its own filtered copy along
    /// the way. Scoped-link-local peers and any slice failure terminate the
    /// stream as `Failed` (via the guard) and fall back locally.
    ///
    /// Election and guard construction precede the first suspension. The
    /// producer owns the guard through every slice yield, so cancellation
    /// publishes `Failed` and wakes every follower. Yield only after whole
    /// chunks are published and the stream mutex has been released.
    async fn encode_and_send_shared_group(
        &mut self,
        encode: &ProgressiveGroupEncode,
        update: &OutboundRouteUpdate,
        export: &SessionExportProfile,
    ) -> Option<usize> {
        let guard = EncoderGuard(encode);
        if export.is_scoped_link_local_peer() {
            // The per-session path owns the per-member IPv4-drop warning.
            return None;
        }
        let mut cache = PreparedAttrCache::default();
        // Iterate the inventory in source-peer order rather than table
        // order. The inventory interleaves sources per prefix, so grouping
        // per slice in table order fragments every source across every
        // slice — measured at reload-stall shape as tens of thousands of
        // tiny UPDATEs per member and writer-channel saturation teardown.
        // Permuting an index keeps announce/next-hop-override alignment and
        // is safe to reorder: the inventory carries one route per prefix,
        // and announcements of distinct prefixes are order-independent.
        let vpn = !update.vpn_announce.is_empty();
        let evpn = !update.evpn_announce.is_empty();
        let order = if evpn {
            source_grouped_indices(update.evpn_announce.iter().map(|route| route.peer))
        } else if vpn {
            source_grouped_indices(update.vpn_announce.iter().map(|route| route.peer))
        } else {
            source_grouped_order(&update.announce)
        };
        // Keep publishing after this member runs out of writer capacity.
        // Its first unsent chunk becomes the same pending cursor consumers use;
        // the group's publication cannot depend on one member's reader.
        // A member with its own withdrawals or BoRR sends none of its copy
        // here: every earlier phase must precede announcements. It streams
        // from chunk 0 once the ordinary cursor has admitted those phases.
        // Requests remain excluded by shared_encode_eligible.
        let mut own_send_healthy = update.shared_withdraw.is_empty()
            && update.withdraw.is_empty()
            && update.vpn_withdraw.is_empty()
            && update.evpn_withdraw.is_empty()
            && !update
                .refresh_markers
                .iter()
                .any(|(_, _, subtype)| *subtype == rustbgpd_wire::RouteRefreshSubtype::BoRR);
        let mut next = 0;
        let mut sent: u64 = 0;
        let mut idx = 0;
        while idx < order.len() {
            if let Some(stop) = self.poll_shared_group_command() {
                // The guard fails the stream: every member, this one
                // included, falls back to its own encoding.
                debug!(
                    peer = %self.peer_label,
                    reason = stop.reason(),
                    "shared encode stopped for a session command"
                );
                return None;
            }
            let end = (idx + PROGRESSIVE_SLICE_ROUTES).min(order.len());
            let chunks = if evpn {
                encode_shared_evpn_slice(export, &update.evpn_announce, &order[idx..end])
            } else if vpn {
                encode_shared_vpn_slice(export, &update.vpn_announce, &order[idx..end])
            } else {
                encode_shared_unicast_slice(
                    export,
                    &mut cache,
                    &update.announce,
                    &update.next_hop_override,
                    &update.announce_rules,
                    &order[idx..end],
                )
            }?;
            if own_send_healthy {
                for chunk in &chunks {
                    if self.wants_shared_chunk(update, chunk) {
                        if self
                            .writer_bulk_tx
                            .as_ref()
                            .is_none_or(|tx| tx.capacity() == 0)
                            || chunk.bytes.len() > self.writer_bytes_available()
                            || self
                                .enqueue_bulk_encoded(chunk.bytes.clone(), true)
                                .is_err()
                        {
                            own_send_healthy = false;
                            break;
                        }
                        self.config.neighbor_counters.record_update_sent();
                        self.metrics.record_message_sent(&self.peer_label, "update");
                        sent += 1;
                    }
                    next += 1;
                }
            }
            encode.publish(chunks);
            idx = end;
            if idx < order.len() && idx.is_multiple_of(2 * PROGRESSIVE_SLICE_ROUTES) {
                tokio::task::yield_now().await;
            }
        }
        // One warning covers every member: they share this encoding.
        cache.dropped_ipv6_next_hops.warn(&self.peer_label, true);
        encode.finish(StreamTerminal::Complete);
        drop(guard);
        debug!(
            peer = %self.peer_label,
            updates = sent,
            "encoded and sent update-group announcements as shared encode"
        );
        Some(next)
    }

    /// Split horizon (own-source exclusion), the RFC 7947 control rules the
    /// RIB excluded for this member, plus negotiated-family filter.
    pub(super) fn wants_shared_chunk(
        &self,
        update: &OutboundRouteUpdate,
        chunk: &SharedAnnounceChunk,
    ) -> bool {
        update.announce_source_exclusion != Some(chunk.source)
            && update
                .announce_rule_exclusion
                .as_deref()
                .is_none_or(|exclusion| !exclusion.excludes(chunk.rule))
            && self
                .negotiated_families()
                .contains(&(chunk.afi, chunk.safi))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use rustbgpd_wire::UpdateMessage;

    /// The size of a chunk is estimated. When the built message is too long
    /// after all, the routes go into smaller ones instead of being lost.
    #[test]
    fn an_oversized_shared_message_is_split() {
        let chunks = encode_chunks(&[0_u8; 5], 64, None, |chunk| {
            let entry_bytes = if chunk.len() == 1 { 10 } else { 30 };
            Ok(UpdateMessage {
                withdrawn_routes: Bytes::new(),
                path_attributes: Bytes::new(),
                nlri: Bytes::from(vec![0_u8; chunk.len() * entry_bytes]),
            })
        })
        .expect("each route fits by itself");
        let sizes: Vec<_> = chunks.iter().map(Bytes::len).collect();
        assert_eq!(sizes, [19 + 4 + 10; 5]);
    }
}
