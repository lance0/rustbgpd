//! Random histories of clients at or near a small outbound prefix limit. At
//! rest, each client has what its limit allows, and it shows as blocking if and
//! only if a route is withheld from it.
use super::orr_and_held_first_table::*;
use super::outbound_prefix_limits::{apply, limit_config, prepare, stage};
use super::own_policy_first_table::run_jobs;
use super::rearmed_hold_histories::{Client, FAMILIES, Kind, World, addr, peer};
use super::*;

/// Routes of each family.
const KEYS: usize = 5;
/// The last client has its own table. The others are in two groups.
const KINDS: [Kind; 4] = [Kind::Grouped, Kind::Grouped, Kind::OwnTable, Kind::Orr];

/// The prefixes that count against a client's maximum. `None` without one, or
/// while its first maximum waits for a complete replay to know them.
fn admitted(m: &RibManager, peer: PeerId, afi: Afi) -> Option<BTreeSet<Prefix>> {
    let limits = m.outbound_prefix_limits.get(&peer)?;
    let family = limits.family(afi)?;
    family.configured_limit().filter(|_| !family.rebuilding)?;
    let sent: BTreeSet<Prefix> =
        if m.grouped_member_of(peer).is_some() || limits.grouped_len(afi) > 0 {
            (limits.grouped_prefixes())
                .filter(|prefix| prefix_family(prefix).0 == afi)
                .collect()
        } else {
            m.adj_ribs_out
                .get(&peer)
                .map(|rib| rib.unicast_prefixes(afi).collect())
                .unwrap_or_default()
        };
    let rows = m.outbound_prefix_limit_rows(peer);
    let usage = rows[usize::from(afi == Afi::Ipv6)].usage;
    (usage != u64::MAX).then(|| {
        assert_eq!(sent.len() as u64, usage, "{peer} {afi:?}");
        sent
    })
}

/// What a client had of a family when a maximum came back below it. It can
/// lose these prefixes and get no others until it is at its maximum.
type Above = [[Option<BTreeSet<Prefix>>; 2]; KINDS.len()];

fn check_above(w: &World, limits: &[[Option<u32>; 2]], above: &mut Above, context: &str) {
    for (i, (limits, above)) in limits.iter().zip(above).enumerate() {
        for (((afi, _), limit), above) in FAMILIES.iter().zip(limits).zip(above) {
            let Some(limit) = limit else {
                *above = None;
                continue;
            };
            let Some(sent) = admitted(&w.m, peer(i), *afi) else {
                continue;
            };
            let over = sent.len() > *limit as usize;
            assert!(
                !over || above.as_ref().is_some_and(|had| sent.is_subset(had)),
                "client {i} got {sent:?} above {limit}, had {above:?}, {context}"
            );
            *above = over.then_some(sent);
        }
    }
}

/// How often a client at rest had a route withheld, how often a limited one had
/// all routes at its maximum, how often one outside a group was still marked
/// then, and how often one was above a maximum that came back.
#[expect(clippy::too_many_lines, reason = "one match arm per operation")]
fn history(seed: u64) -> [usize; 4] {
    let mut rng = Rng::new(seed.wrapping_mul(0x5851_f42d_4c95_7f2d));
    for _ in 0..3 {
        rng.next(2);
    }
    let deny = deny_prefixes_chain(&[v4_prefix(3), v6_prefix(3), v4_prefix(1)]);
    let policies = [None, Some(deny)];
    let clients = KINDS.map(|kind| Client {
        kind,
        policy: rng.next(4) / 3,
        limited: false,
        filter: None,
        up: true,
        session: 1,
    });
    let mut w = World::new([1, 2, 4][rng.next(3)], clients.to_vec(), false);
    if rng.next(3) == 0 {
        w.m.initial_dump_defer_min_routes = 1;
        w.m.initial_member_replays.min_routes = Some(1);
    }
    if rng.next(3) == 0 {
        // No record says what a client that is behind was sent.
        w.m.pending_group_admitted.set_test_daemon_limit(0);
    }
    let mut routes: BTreeMap<(Ipv4Addr, Prefix), u32> = BTreeMap::new();
    let mut limits = [[None::<u32>; 2]; KINDS.len()];
    let mut above = Above::default();
    let mut log = Vec::new();
    let odd = rng.next(4);
    for i in 0..KINDS.len() {
        w.connect(i, policies[w.clients[i].policy].clone());
    }
    for txn in 1..=20 + rng.next(60) as u64 {
        let i = rng.next(KINDS.len());
        let action = rng.next(24);
        log.push(match action {
            0..=8 => {
                let source = [SRC_X, SRC_X, SRC_Y, addr(0)][rng.next(4)];
                let session = if source == addr(0) {
                    w.clients[0].session
                } else {
                    1
                };
                let (mut come, mut go) = (Vec::new(), Vec::new());
                for _ in 0..=rng.next(3) {
                    let n = rng.next(KEYS);
                    let prefix = [v4_prefix(n), v6_prefix(n)][rng.next(2)];
                    if come.iter().any(|r: &Route| r.prefix == prefix) || go.contains(&(prefix, 0))
                    {
                        continue;
                    }
                    if rng.next(2) == 0 {
                        let lp = 100 + 2 * rng.next(9) + usize::from(rng.next(8) < odd);
                        let lp = u32::try_from(lp).unwrap();
                        routes.insert((source, prefix), lp);
                        let hop = next_hop_of(if source == SRC_Y { SRC_Y } else { SRC_X });
                        come.push(ibgp_route(prefix, source, hop, lp, Vec::new()));
                    } else {
                        routes.remove(&(source, prefix));
                        go.push((prefix, 0));
                    }
                }
                let text = format!(
                    "{source} +{:?} -{go:?}",
                    come.iter()
                        .map(|r| (r.prefix, r.local_pref()))
                        .collect::<Vec<_>>()
                );
                w.m.handle_update(received(source, session, come, go));
                drain_route_chunks(&mut w.m);
                text
            }
            9..=11 => {
                let mut next = limits;
                next[i][rng.next(2)] = [None, Some(1), Some(2), Some(3)][rng.next(4)];
                let rows: Vec<_> = (0..KINDS.len())
                    .map(|c| (peer(c), next[c][0], next[c][1]))
                    .collect();
                let config = limit_config(&rows, &[]);
                let way = rng.next(4);
                let done = if way == 0 {
                    // A paused client had what its queue holds too.
                    let paused = std::mem::replace(&mut w.paused, vec![false; KINDS.len()]);
                    w.read();
                    w.paused = paused;
                    for c in 0..KINDS.len() {
                        for f in 0..2 {
                            if next[c][f] != limits[c][f] {
                                let had = w.readers[c].paths(&[FAMILIES[f]]);
                                above[c][f] = Some(had.into_keys().collect());
                            }
                        }
                    }
                    let (reply, mut rx) = oneshot::channel();
                    w.m.handle_update(RibUpdate::RestoreOutboundPrefixLimits {
                        txn,
                        config,
                        reply,
                    });
                    rx.try_recv().unwrap().unwrap();
                    true
                } else {
                    let ready = prepare(&mut w.m, txn, config).is_ok()
                        && (way != 1 || stage(&mut w.m, txn).is_ok());
                    let commit = way != 1 || rng.next(2) == 0;
                    if ready {
                        w.read();
                        apply(&mut w.m, txn, commit).unwrap();
                    }
                    ready && commit
                };
                if done {
                    limits = next;
                }
                format!("limits {next:?} way {way} {done}")
            }
            12 | 13 => {
                w.paused[i] = !w.paused[i];
                format!("pause {i}")
            }
            14 => {
                w.clients[i].policy ^= 1;
                w.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer: peer(i),
                    export_policy: policies[w.clients[i].policy].clone(),
                    reply: oneshot::channel().0,
                });
                format!("policy {i}")
            }
            15 => {
                let slow = rng.next(2) == 0;
                w.m.handle_update(RibUpdate::PeerSlowState {
                    peer: peer(i),
                    session_id: w.clients[i].session,
                    slow,
                });
                format!("slow {i} {slow}")
            }
            16 if rng.next(2) == 0 => {
                w.clients[i].session += 1;
                above[i] = [None, None];
                w.connect(i, policies[w.clients[i].policy].clone());
                if i == 0 {
                    routes.retain(|(source, _), _| *source != addr(0));
                }
                format!("session {i}")
            }
            16 | 17 => {
                w.m.handle_update(RibUpdate::RefreshPeerOutbound {
                    peer: peer(i),
                    reply: oneshot::channel().0,
                    done: None,
                });
                format!("resend {i}")
            }
            18 | 19 => {
                let (afi, safi) = FAMILIES[rng.next(2)];
                w.m.handle_update(RibUpdate::RouteRefreshRequest {
                    queued: Arc::new(true.into()),
                    peer: peer(i),
                    session_id: w.clients[i].session,
                    afi,
                    safi,
                });
                format!("refresh {i} {afi:?}")
            }
            _ => {
                run_jobs(&mut w.m, peer(i));
                "jobs".into()
            }
        });
        w.read();
        let context = format!("seed {seed}\n{log:#?}");
        check_above(&w, &limits, &mut above, &context);
    }
    for i in 0..KINDS.len() {
        w.m.handle_update(RibUpdate::PeerSlowState {
            peer: peer(i),
            session_id: w.clients[i].session,
            slow: false,
        });
    }
    let mut last = World::new(4096, w.clients.clone(), false);
    for i in 0..KINDS.len() {
        last.connect(i, policies[w.clients[i].policy].clone());
    }
    for (&(source, prefix), &lp) in &routes {
        let session = if source == addr(0) {
            w.clients[0].session
        } else {
            1
        };
        last.route(source, session, prefix, Some(lp));
        last.read();
    }
    assert!(last.settle(), "seed {seed}: reference");
    let mut reached = [0; 4];
    // A client on its own asks for its routes before its mark counts.
    for asked in [false, true] {
        if asked {
            for (afi, safi) in FAMILIES {
                w.m.handle_update(RibUpdate::RouteRefreshRequest {
                    queued: Arc::new(true.into()),
                    peer: peer(3),
                    session_id: w.clients[3].session,
                    afi,
                    safi,
                });
                assert!(w.settle(), "seed {seed}: refresh");
            }
        }
        let context = format!("seed {seed}, asked {asked}\n{log:#?}");
        assert!(w.settle(), "at rest, {context}");
        check_above(&w, &limits, &mut above, &context);
        for (i, limits) in limits.iter().enumerate() {
            let rows = w.m.outbound_prefix_limit_rows(peer(i));
            for (f, ((family, limit), row)) in FAMILIES.iter().zip(limits).zip(&rows).enumerate() {
                let context =
                    format!("seed {seed}, asked {asked}: client {i} {limit:?} {row:?}\n{log:#?}");
                let held = w.readers[i].paths(&[*family]);
                let all = last.readers[i].paths(&[*family]);
                assert!(
                    held.iter().all(|(p, r)| all.get(p) == Some(r)),
                    "{held:?} of {all:?}, {context}"
                );
                let most = limit.map_or(usize::MAX, |n| n as usize);
                let over = above[i][f].as_ref();
                assert!(
                    over.map_or(held.len() == all.len().min(most), |had| held.keys().eq(had)),
                    "{held:?} of {all:?}, above {over:?}, {context}"
                );
                assert_eq!(
                    (row.usage, row.limit),
                    (held.len() as u64, *limit),
                    "{context}"
                );
                let withheld = held.len() < all.len() || held.len() > most;
                assert!(row.blocking || !withheld, "a route is withheld, {context}");
                let own = w.m.grouped_member_of(peer(i)).is_none();
                assert!(
                    withheld || !row.blocking || (own && !asked),
                    "nothing is withheld, {context}"
                );
                reached[0] += usize::from(withheld);
                reached[1] += usize::from(!withheld && held.len() == most);
                reached[2] += usize::from(!withheld && row.blocking);
                reached[3] += usize::from(over.is_some());
            }
        }
    }
    reached
}

#[test]
fn a_limited_client_blocks_only_while_a_route_is_withheld() {
    let _guard = PageSizeGuard::set(4, 16);
    let first = setting("LIMIT_FIRST", 0);
    let mut total = [0; 4];
    for seed in first..first + setting("LIMIT_SEEDS", 200) {
        let reached = history(seed);
        total = std::array::from_fn(|n| total[n] + reached[n]);
    }
    assert!(total.iter().all(|&n| n > 0), "{total:?}");
}
