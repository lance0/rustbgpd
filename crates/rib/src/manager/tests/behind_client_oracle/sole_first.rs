//! A session that starts as the daemon's only neighbor stays on the private
//! export path. A second neighbor joins it live: at rest, while source routes
//! arrive, or while a reload runs. Either neighbor can leave and rejoin, a
//! prefix's best path moves between the second neighbor and another source,
//! and both policies change after the join. After each case the routes equal
//! a fresh session's and the first session is still private.
//!
//! The ordinary, limited and wide history generators supply the
//! configurations and route, policy and family mixes. [`prepare`] forces the
//! first two clients to be otherwise groupable and drops operations that
//! would make either one private for another reason.

use super::*;

/// Policies that leave an otherwise groupable peer groupable.
const GROUPABLE_POLICIES: [u8; 4] = [0, 2, 3, 4];

fn groupable_policy(variant: u8) -> bool {
    matches!(
        variant,
        0..=4 | small_pages::LISTED | wide::CHECKED | wide::LIMITED
    )
}

fn choice(seed: u64, offset: u64) -> u8 {
    let at = usize::try_from((seed + offset) % 4).expect("four groupable policies");
    GROUPABLE_POLICIES[at]
}

/// One received UPDATE of a range of routes from one of the two sources.
fn source_load(part: u8) -> Vec<Op> {
    let source = CLIENTS;
    let other = CLIENTS + 1;
    let update = |peer: usize, fam: Fam, announce: (u8, u8)| Op::Update {
        peer,
        fam,
        announce,
        body: (0, 0),
        withdraw: (0, 0),
    };
    match part {
        0 => vec![
            update(source, Fam::V4, (0, PREFIXES / 2)),
            update(other, Fam::V4, (PREFIXES / 2, PREFIXES - PREFIXES / 2)),
            update(source, Fam::V6, (0, FEW)),
            update(source, Fam::Vpn, (0, FEW)),
            update(source, Fam::Evpn, (0, FEW)),
        ],
        1 => vec![
            update(other, Fam::V4, (0, PREFIXES)),
            update(other, Fam::V6, (0, FEW)),
            update(other, Fam::Labeled, (0, FEW)),
            update(source, Fam::FlowSpec, (0, FEW)),
        ],
        _ => {
            let mut all = source_load(0);
            all.extend(source_load(1));
            all
        }
    }
}

/// One client asks for RT-Constrain routes, when its families allow it.
fn interest(peer: usize) -> Op {
    Op::Update {
        peer,
        fam: Fam::Rtc,
        announce: (0, FEW),
        body: (0, 0),
        withdraw: (0, 0),
    }
}

/// Drop operations that would replace, delete or otherwise disqualify the
/// two sessions under test. Their leave/rejoin and policy changes are added
/// explicitly.
fn safe_op(mut op: Op) -> Option<Op> {
    let special = |peer: usize| peer == SOLE_FIRST || peer == SOLE_SECOND;
    let replaces = match &op {
        Op::Down(peer)
        | Op::Up(peer)
        | Op::Slow(peer, _)
        | Op::Paged(
            small_pages::Op::Restart(peer)
            | small_pages::Op::Role(peer)
            | small_pages::Op::Wide(
                wide::Op::Delete(peer, _) | wide::Op::LongLived(peer) | wide::Op::Router(peer, _),
            ),
        ) => special(*peer),
        _ => false,
    };
    if replaces {
        return None;
    }
    match &mut op {
        Op::Attach(peer, attached) if special(*peer) => *attached = false,
        Op::Policy(peer, variant) if special(*peer) && !groupable_policy(*variant) => {
            *variant = 0;
        }
        Op::Reload(variant) if !groupable_policy(*variant) => *variant = 0,
        _ => {}
    }
    Some(op)
}

fn prepare(mut config: Config, ops: Vec<Op>, seed: u64) -> (Config, Vec<Op>) {
    config.sole_client = Some(SOLE_FIRST);
    config.contract = None;
    config.paced_from = Some(1);
    config.limited.make_sole();
    config.sole_again = (seed / 9) % 2 == 1;
    for client in [SOLE_FIRST, SOLE_SECOND] {
        let plain = &mut config.clients[client];
        plain.add_path = 0;
        // Per-client best forms groups too, on a session with unicast alone.
        if plain.per_client_best {
            plain.families &= 0b11;
        }
        plain.orr = false;
        plain.conditional = false;
        plain.withheld = false;
        plain.families &= !wide::ORF;
        if !groupable_policy(plain.policy) {
            plain.policy = 0;
        }
    }
    let join = seed % 3;
    let rejoin = (seed / 3) % 3;
    let mut seq = Vec::new();
    seq.push(interest(SOLE_FIRST));
    match join {
        0 => {
            seq.extend(source_load(2));
            seq.push(Op::SoleCheck);
            seq.push(Op::Up(SOLE_SECOND));
            seq.push(interest(SOLE_SECOND));
            seq.push(Op::SoleCheck);
        }
        1 => {
            seq.extend(source_load(0));
            seq.push(Op::Up(SOLE_SECOND));
            seq.push(interest(SOLE_SECOND));
            seq.extend(source_load(1));
            seq.push(Op::SoleCheck);
        }
        _ => {
            seq.extend(source_load(2));
            seq.push(Op::SoleCheck);
            seq.push(Op::Reload(choice(seed, 1)));
            seq.push(Op::Up(SOLE_SECOND));
            seq.push(interest(SOLE_SECOND));
            seq.push(Op::SoleCheck);
        }
    }
    seq.push(Op::Up(2));
    seq.push(Op::Up(3));
    seq.extend(ops.into_iter().filter_map(safe_op));
    append_after_history(&mut seq, seed, rejoin);
    (config, seq)
}

/// Winner flips, policy changes and a reload after the second join, then the
/// leave/rejoin the seed selects.
fn append_after_history(seq: &mut Vec<Op>, seed: u64, rejoin: u64) {
    // A prefix's best path moves from another source to the second neighbor
    // and back, then returns to the second neighbor.
    let prefix = PREFIXES - 1;
    let announce = |peer: usize, body: Body| Op::Update {
        peer,
        fam: Fam::V4,
        announce: (prefix, 1),
        body,
        withdraw: (0, 0),
    };
    seq.push(Op::Up(CLIENTS));
    seq.push(announce(CLIENTS, (0, 0)));
    seq.push(announce(SOLE_SECOND, (2, 0)));
    seq.push(Op::Update {
        peer: SOLE_SECOND,
        fam: Fam::V4,
        announce: (0, 0),
        body: (0, 0),
        withdraw: (prefix, 1),
    });
    seq.push(announce(SOLE_SECOND, (2, 0)));

    // Both policies change, then a reload changes everyone's. The first
    // session is still private after each.
    seq.push(Op::Policy(SOLE_FIRST, choice(seed, 2)));
    seq.push(Op::Policy(SOLE_SECOND, choice(seed, 3)));
    seq.push(Op::SoleCheck);
    seq.push(Op::Reload(choice(seed, 4)));
    seq.push(Op::SoleCheck);

    match rejoin {
        1 => {
            seq.push(Op::Down(SOLE_SECOND));
            seq.push(Op::SoleCheck);
            seq.push(Op::Up(SOLE_SECOND));
            seq.push(interest(SOLE_SECOND));
            seq.push(Op::SoleCheck);
        }
        2 => {
            seq.push(Op::Down(SOLE_FIRST));
            seq.push(Op::Up(SOLE_FIRST));
            seq.push(interest(SOLE_FIRST));
            seq.push(Op::SoleCheck);
            // A new session also keeps the new answer across a policy change.
            seq.push(Op::Policy(SOLE_FIRST, choice(seed, 5)));
            seq.push(Op::SoleCheck);
        }
        _ => {}
    }
}

fn ordinary_history(seed: u64) -> (Config, Vec<Op>) {
    let (config, ops) = history(seed);
    let (mut config, ops) = prepare(config, ops, seed);
    if config.sole_again {
        // A reconnect then finds a table of more than one page.
        config.filler = true;
        config.credit = config.credit.map(|_| 256);
    }
    (config, ops)
}

fn limited_history(seed: u64) -> (Config, Vec<Op>) {
    let (config, ops) = limited::limited_history(seed);
    prepare(config, ops, seed)
}

fn wide_history(seed: u64) -> (Config, Vec<Op>) {
    let (config, ops) = wide::wide_history(seed);
    prepare(config, ops, seed)
}

fn check_histories(history: fn(u64) -> (Config, Vec<Op>)) {
    // Three join points, crossed with no rejoin, a second rejoin and a first
    // rejoin, crossed with a first session that is private once or always.
    let cases = std::env::var("BEHIND_CLIENT_SEEDS").map_or(0..18, |_| seeds());
    for seed in cases {
        let (config, ops) = history(seed);
        if let Err(reason) = run(config, &ops) {
            panic!("seed {seed}: {reason}\n{config:#?}\n{ops:#?}");
        }
    }
}

impl Harness {
    pub(super) async fn check_sole(&self) -> Result<(), String> {
        if self.config.sole_client.is_some() {
            for client in [SOLE_FIRST, SOLE_SECOND] {
                let Some(session) = &self.sessions[client] else {
                    continue;
                };
                let label = self
                    .ask(|reply| RibUpdate::QueryPeerUpdateGroup {
                        peer: id(client),
                        reply,
                    })
                    .await;
                let sole = Some(session.session_id) == self.sole_session;
                let expected = if sole { "sole_neighbor" } else { "group:" };
                if !label.starts_with(expected) {
                    return Err(format!("client {client}: {label}, expected {expected}"));
                }
            }
        }
        Ok(())
    }
}

#[test]
fn sole_first_session_stays_private_in_ordinary_histories() {
    check_histories(ordinary_history);
}

#[test]
fn sole_first_session_stays_private_in_limited_histories() {
    check_histories(limited_history);
}

#[test]
fn sole_first_session_stays_private_in_wide_histories() {
    check_histories(wide_history);
}
