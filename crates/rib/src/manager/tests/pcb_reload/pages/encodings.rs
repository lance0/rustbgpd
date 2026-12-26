//! Paths that encode to messages of different length, and clients with
//! different limits. A reload that encodes them in its pages ends as one that
//! encodes all of them in its last turn.
use std::sync::atomic::AtomicUsize;

mod both_checks;

use super::*;
use crate::manager::update_groups::ENCODE_AT_COMMIT;
use crate::update::{
    ExactExportCandidate, ExactExportEncoder, ExactExportError, ExactExportErrorCode,
    ExactExportResult, ExactExportSnapshot,
};

/// What the other encoding adds to every message, as 4-byte AS numbers do.
const LONGER: usize = 8;

/// An encoder that makes a message as long as the MED of its route.
pub(in crate::manager::tests) struct LengthEncoder {
    owner: u64,
    limit: AtomicUsize,
    longer: AtomicBool,
}

struct LengthSnapshot {
    owner: u64,
    limit: usize,
    longer: bool,
}

impl LengthEncoder {
    pub(in crate::manager::tests) fn new(owner: u64, limit: usize) -> Arc<Self> {
        Arc::new(Self {
            owner,
            limit: AtomicUsize::new(limit),
            longer: AtomicBool::new(false),
        })
    }

    pub(in crate::manager::tests) fn change(&self, limit: usize, longer: bool) {
        self.limit.store(limit, Ordering::Relaxed);
        self.longer.store(longer, Ordering::Relaxed);
    }
}

impl ExactExportEncoder for LengthEncoder {
    fn owner_id(&self) -> u64 {
        self.owner
    }

    fn snapshot(&self) -> Arc<dyn ExactExportSnapshot> {
        Arc::new(LengthSnapshot {
            owner: self.owner,
            limit: self.limit.load(Ordering::Relaxed),
            longer: self.longer.load(Ordering::Relaxed),
        })
    }
}

impl LengthSnapshot {
    fn result(&self, encoded_len: usize) -> Result<ExactExportResult, ExactExportError> {
        if encoded_len > self.limit {
            return Err(ExactExportError::new(
                ExactExportErrorCode::MessageTooLong,
                format_args!("{encoded_len} bytes; maximum is {}", self.limit),
            ));
        }
        Ok(ExactExportResult {
            encoded_len,
            max_len: self.limit,
            generation: 1,
        })
    }
}

impl ExactExportSnapshot for LengthSnapshot {
    fn owner_id(&self) -> u64 {
        self.owner
    }

    fn generation(&self) -> u64 {
        1
    }

    fn probe_announcement(
        &self,
        candidate: ExactExportCandidate<'_>,
    ) -> Result<ExactExportResult, ExactExportError> {
        let ExactExportCandidate::Unicast {
            route,
            next_hop_override,
        } = candidate
        else {
            unreachable!("only unicast paths here");
        };
        let med = route.attributes.iter().find_map(|attr| match attr {
            PathAttribute::Med(med) => Some(*med as usize),
            _ => None,
        });
        let extra = both_checks::extra(route, next_hop_override);
        self.result(med.unwrap_or(60) + extra + if self.longer { LONGER } else { 0 })
    }

    fn reuse_successful_probes(
        &self,
        source: &dyn ExactExportSnapshot,
        encoded_lengths: &[usize],
    ) -> Option<Vec<Result<ExactExportResult, ExactExportError>>> {
        let source = source.as_any().downcast_ref::<Self>()?;
        let lengths = encoded_lengths.iter();
        (self.longer == source.longer).then(|| lengths.map(|&len| self.result(len)).collect())
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

fn hash(parts: [u32; 3]) -> u32 {
    let mut state = 0x9E37_79B9_u32;
    for part in parts {
        state = (state ^ part).wrapping_mul(0x85EB_CA6B);
        state ^= state >> 13;
    }
    state = state.wrapping_mul(0xC2B2_AE35);
    state ^ (state >> 16)
}

type Row = (Prefix, u32, PeerId, Arc<AttrSet>, Option<NextHopAction>);

/// One envelope that a client was sent.
#[derive(Debug, PartialEq)]
struct Envelope {
    client: u8,
    announced: Vec<Row>,
    withdrawn: Vec<(Prefix, u32)>,
}

/// The encoders of a model's clients, and what the clients were sent.
pub(super) struct Encoders {
    seed: u32,
    clients: BTreeMap<u8, Arc<LengthEncoder>>,
    sent: Vec<Envelope>,
}

impl Encoders {
    /// Most paths are short. How many are not depends on the history.
    pub(super) fn set_length(&self, route: &mut Route, path: [u32; 3]) {
        let hash = hash(path);
        let long = hash % 200 < [0, 2, 6, 16][self.seed as usize % 4];
        let len = match (long, hash / 200 % 20) {
            (false, short) => 100 + short,
            (true, 0..6) => 4096 - 4,
            (true, 6..14) => 5000,
            (true, 14..19) => 60_000,
            (true, _) => 70_000,
        };
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Med(len));
        });
    }

    fn encoding(hash: u32) -> (usize, bool) {
        let limit = if hash % 10 < 3 { 4096 } else { 65535 };
        (limit, hash / 10 % 10 < 2)
    }

    pub(super) fn join(&mut self, n: u8, session_id: u64) -> RibUpdate {
        let session = u32::try_from(session_id).unwrap();
        let (limit, longer) = Self::encoding(hash([self.seed, n.into(), session]));
        let encoder = LengthEncoder::new(u64::from(n) * 100 + session_id, limit);
        encoder.change(limit, longer);
        self.clients.insert(n, Arc::clone(&encoder));
        RibUpdate::SetPeerExportEncoder {
            peer: client(n),
            session_id,
            encoder,
        }
    }

    pub(super) fn install(&self, manager: &mut RibManager) {
        for (&n, encoder) in &self.clients {
            let encoder = Arc::clone(encoder);
            manager.peer_export_encoders.insert(client(n), encoder);
        }
    }

    /// The session of one client negotiates or configures something else.
    fn change(&self, salt: u32) {
        let n = salt as usize % self.clients.len();
        let (limit, longer) = Self::encoding(hash([self.seed, salt, 77]));
        self.clients.values().nth(n).unwrap().change(limit, longer);
    }

    /// Every row that reaches a client fits the encoder it was sent with.
    pub(super) fn read(&mut self, client: u8, update: &OutboundRouteUpdate) {
        let mut announced = Vec::new();
        for (i, route) in update.announce.iter().enumerate() {
            if !update.announces(i) || update.announce_source_exclusion == Some(route.peer) {
                continue;
            }
            let next_hop = update.next_hop_override.get(i).cloned().flatten();
            let candidate = ExactExportCandidate::Unicast {
                route,
                next_hop_override: next_hop.as_ref(),
            };
            let encoder = update.exact_export_snapshot.as_ref().unwrap();
            let result = encoder.probe_announcement(candidate);
            assert!(
                result.is_ok(),
                "client {client}: {} {result:?}",
                route.prefix
            );
            let attributes = Arc::clone(&route.attributes);
            announced.push((
                route.prefix,
                route.path_id,
                route.peer,
                attributes,
                next_hop,
            ));
        }
        // The order within an envelope depends on hash seeds.
        announced.sort_by_key(|row| row.0);
        let mut withdrawn: Vec<_> = update.unicast_withdrawals().copied().collect();
        withdrawn.sort_unstable();
        self.sent.push(Envelope {
            client,
            announced,
            withdrawn,
        });
    }
}

/// Pages of a build that input follows. 64 rows take at least 16 pages.
const INPUT_PAGES: u32 = 14;

type Table = Vec<(Prefix, PeerId, Arc<AttrSet>)>;

/// The table that every client is sent from.
fn tables(manager: &RibManager) -> Vec<(PeerId, Table)> {
    let mut peers: Vec<_> = manager.outbound_peers.keys().copied().collect();
    peers.sort_unstable();
    let table = |peer| {
        let table = manager.grouped_member_of(peer).map_or_else(
            || &manager.adj_ribs_out[&peer],
            |gid| &manager.group_ribs[&gid].table,
        );
        let row = |route: &Route| (route.prefix, route.peer, Arc::clone(&route.attributes));
        let mut rows: Vec<_> = table.iter().map(row).collect();
        rows.sort_by_key(|row| row.0);
        rows
    };
    peers.into_iter().map(|peer| (peer, table(peer))).collect()
}

/// What a history leaves behind, without the counts of `proof_state`.
#[derive(Debug, PartialEq)]
struct Outcome {
    pending: Vec<Vec<PeerId>>,
    /// The envelopes of the turns that moved the clients. How others are
    /// split can depend on hash seeds.
    moves: Vec<Vec<Envelope>>,
    tables: Vec<(PeerId, Table)>,
    wires: Vec<Wire>,
    refused: Vec<String>,
    fallbacks: Vec<(String, String, f64)>,
}

fn policies() -> [PolicyChain; 3] {
    [
        community_chain(NEW),
        denying(NEW, |entry| entry.match_local_pref_le = Some(200)),
        denying(NEW, |entry| entry.match_local_pref_ge = Some(350)),
    ]
}

fn install_with_lengths(case: u32, rows: u16) -> (RibManager, mpsc::Sender<RibUpdate>, Model) {
    let mut model = model(case, rows, PER_CLIENT_BEST, community_chain(OLD));
    model.encoders = Some(Encoders {
        seed: case,
        clients: BTreeMap::new(),
        sent: Vec::new(),
    });
    full_pages(|| install(5, model))
}

/// Three reloads, the last back to the first policy, with route input and
/// encoder changes between their pages. What the actor would keep behind a
/// reload comes after it. Also gives which reloads checked the whole table.
fn history(case: u32) -> (Outcome, Vec<bool>) {
    let (mut manager, _primary, mut model) = install_with_lengths(case, 64);
    TEST_PAGE_ROWS.set(8);
    let handle = |manager: &mut RibManager, messages: Vec<RibUpdate>| {
        for message in messages {
            manager.handle_update(message);
            drain_route_chunks(manager);
        }
    };
    let proof_state = |manager: &RibManager| {
        let mut counts = paced_fallbacks(&manager.metrics);
        counts.retain(|(job, cause, _)| job == "reload_build" && cause == "proof_state");
        counts.first().map_or(0.0, |count| count.2)
    };
    let policies = [
        policies()[case as usize / 4 % 3].share(),
        community_chain(THIRD),
        community_chain(OLD),
    ];
    let (mut pending, mut checked, mut moves) = (Vec::new(), Vec::new(), Vec::new());
    for (round, policy) in (0..).zip(policies) {
        let before = proof_state(&manager);
        model.policy = policy;
        let (command, mut response) = reload_command(&model.peers(), &model.policy);
        manager.handle_update(command);
        assert!(manager.first_group_build.is_some(), "case {case}");
        for step in 0.. {
            if manager.first_group_build.is_none() {
                break;
            }
            model.read();
            model.encoders.as_mut().unwrap().sent.clear();
            manager.advance_first_group_build();
            let salt = hash([case, round, step]);
            // How many pages repairs take can depend on hash seeds, so all
            // input comes before the first build could end.
            if step >= INPUT_PAGES || salt.is_multiple_of(4) {
                continue;
            }
            assert!(
                manager.first_group_build.is_some(),
                "case {case} page {step}"
            );
            if (salt / 4).is_multiple_of(2) {
                model.encoders.as_ref().unwrap().change(salt / 8);
            }
            let input = model.send(INPUT[salt as usize / 64 % 3], salt / 256);
            handle(&mut manager, input);
        }
        model.read();
        moves.push(std::mem::take(&mut model.encoders.as_mut().unwrap().sent));
        let back = response.try_recv().unwrap().unwrap();
        checked.push(proof_state(&manager) > before);
        full_pages(|| {
            // Each of these can happen once in a history.
            let events = [
                Event::ClientJoins,
                Event::ClientLeaves,
                Event::ClientFlaps,
                Event::SourceLeaves,
                Event::Limit,
            ];
            if let Some(&event) = events.get((case + round) as usize % 7) {
                let messages = model.send(event, 0);
                handle(&mut manager, messages);
                for turn in 0.. {
                    assert!(turn < 1000, "case {case} {event:?}");
                    if manager.source_departure.is_some() {
                        manager.advance_source_departure();
                    } else if manager.optional_destination_retirement_active() {
                        manager.advance_optional_destination_retirement();
                    } else if manager.first_group_build.is_some() {
                        manager.advance_first_group_build();
                    } else if manager.registration_runnable() {
                        manager.advance_pending_initial_registration();
                    } else {
                        break;
                    }
                }
            }
            walk_pending(&mut manager, &mut model, back.clone());
        });
        pending.push(back);
    }
    let refused = manager.peer_unexportable.iter();
    let refused = refused.flat_map(|(peer, keys)| keys.iter().map(move |key| (peer, key)));
    let mut refused: Vec<_> = refused.map(|row| format!("{row:?}")).collect();
    refused.sort_unstable();
    let mut fallbacks = paced_fallbacks(&manager.metrics);
    fallbacks.retain(|(_, cause, _)| cause != "proof_state");
    let outcome = Outcome {
        pending,
        moves,
        tables: tables(&manager),
        wires: model.clients.into_values().map(|(_, wire)| wire).collect(),
        refused,
        fallbacks,
    };
    (outcome, checked)
}

/// Long paths come and go, and clients and their encoders change. Each reload
/// refuses the same clients, builds the same tables and sends the same
/// envelopes as one that encodes the whole table in its last turn.
#[test]
fn a_paged_check_ends_like_a_check_of_the_whole_table() {
    let cases = std::env::var("RELOAD_ENCODING_CASES").map_or(100, |n| n.parse().unwrap());
    // Reloads by whether the pages were enough and somebody was refused.
    let mut met = [[0; 2]; 2];
    for case in 0..cases {
        let [(paged, checked), (at_commit, _)] = [false, true].map(|at_commit| {
            ENCODE_AT_COMMIT.set(at_commit);
            history(case)
        });
        ENCODE_AT_COMMIT.set(false);
        assert_eq!(paged.pending, at_commit.pending, "case {case}");
        assert_eq!(paged.fallbacks, at_commit.fallbacks, "case {case}");
        assert_eq!(paged.moves, at_commit.moves, "case {case}");
        assert_eq!(paged.refused, at_commit.refused, "case {case}");
        assert!(paged == at_commit, "case {case}: tables differ");
        for (pending, checked) in paged.pending.iter().zip(checked) {
            met[usize::from(checked)][usize::from(!pending.is_empty())] += 1;
        }
    }
    eprintln!("[pages, whole table] by [all moved, some handed back]: {met:?}");
    assert!(met.iter().flatten().all(|&n| n > cases / 20), "{met:?}");
}

/// The same through the actor, which decides what waits for the reload. Every
/// client ends with the routes and the refusals of a fresh one.
#[tokio::test]
async fn reloads_with_long_paths_match_fresh_clients() {
    for case in 0..42_u32 {
        let held = HELD[case as usize % HELD.len()];
        let mut events: VecDeque<_> = INPUT.into();
        events.extend([Event::Retag, held]);
        events.extend(INPUT);
        let installed = install_with_lengths(case, 512);
        TEST_PAGE_ROWS.set(64);
        let policy = &policies()[case as usize / HELD.len() % 3];
        let (mut manager, mut model, pending, _) = reload_with(installed, policy, |model, _, _| {
            let event = events.pop_front()?;
            let salt = hash([case, u32::try_from(events.len()).unwrap(), 0]);
            Some(model.send(event, salt / 256))
        })
        .await;
        full_pages(|| {
            walk_pending(&mut manager, &mut model, pending);
            model.check(&manager, &format!("case {case} {held:?}"));
        });
    }
}
