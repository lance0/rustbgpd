//! The random histories of this module with prefixes of the configuration.
//!
//! Between the other operations a reload replaces the list of own prefixes,
//! repeats it or puts the earlier one back, and a controller
//! injects and deletes routes for the same prefixes.
//!
//! At the end the local rows are exactly the last list and the injected
//! routes, every prefix of the list has a local route as the best one, and
//! every client has the table that it would get from a RIB that started with
//! this configuration and received the same routes.

use std::cell::RefCell;

use super::*;
use crate::route::CONFIGURED_PATH_ID;

/// A local row's preference and MED, by key: an IPv4 prefix, then IPv6.
type Local = BTreeMap<u8, u8>;
const KEYS: u8 = PREFIXES + FEW;
const HISTORIES: u64 = 400;

#[derive(Clone, Copy, Debug)]
pub(super) enum Op {
    /// The seed of a list, and the prefixes per message.
    List(u64, u8),
    Repeat(u8),
    Undo(u8),
    Inject(u8, u8),
    Delete(u8),
}

#[derive(Default)]
pub(super) struct State {
    on: bool,
    own: Local,
    before: Local,
    injected: Local,
}

thread_local! {
    /// The list that the next RIB has before its first session.
    static START: RefCell<Local> = const { RefCell::new(Local::new()) };
}

fn row(key: u8, body: u8, path_id: u32) -> Route {
    let mut row = make_route(v4(0), Ipv4Addr::UNSPECIFIED);
    row.prefix = if key < PREFIXES {
        Prefix::V4(v4(key))
    } else {
        row.next_hop = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        v6(key - PREFIXES)
    };
    set_peer(&mut row, PeerId::LOCAL);
    row.origin_type = crate::route::RouteOrigin::Local;
    row.peer_router_id = Ipv4Addr::UNSPECIFIED;
    row.path_id = path_id;
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
    ];
    if body / 2 != 0 {
        attributes.push(PathAttribute::LocalPref(100 * u32::from(body / 2)));
    }
    if body % 2 != 0 {
        attributes.push(PathAttribute::Med(5));
    }
    row.attributes = AttrSet::new(attributes);
    row
}

fn list(seed: u64) -> Local {
    let mut rng = Rng(seed);
    let count = rng.pick(&[0, 1, 4, 20, KEYS]);
    let same = rng.one_in(2).then(|| rng.byte(8));
    (0..count)
        .map(|n| {
            let key = if count == KEYS { n } else { rng.byte(KEYS) };
            (key, same.unwrap_or_else(|| rng.byte(8)))
        })
        .collect()
}

/// The messages that turn `old` into `new`, of up to `page` prefixes each.
fn updates(old: &Local, new: &Local, page: usize) -> Vec<RibUpdate> {
    let routes: Vec<_> = (new.iter())
        .map(|(&key, &body)| row(key, body, CONFIGURED_PATH_ID))
        .collect();
    let withdrawn: Vec<_> = (old.keys())
        .filter(|key| !new.contains_key(key))
        .map(|&key| row(key, 0, 0).prefix)
        .collect();
    (routes.chunks(page))
        .map(|routes| (routes.to_vec(), vec![]))
        .chain(withdrawn.chunks(page).map(|gone| (vec![], gone.to_vec())))
        .map(|(routes, withdrawn)| RibUpdate::UpdateConfiguredRoutes { routes, withdrawn })
        .collect()
}

impl Harness {
    /// Before the first session, as the daemon does.
    pub(super) async fn start_own(&mut self) {
        let own = START.take();
        if !own.is_empty() {
            for update in updates(&Local::new(), &own, usize::from(KEYS)) {
                self.send(update).await;
            }
            self.own.own = own;
        }
    }

    pub(super) async fn apply_own(&mut self, op: Op) {
        self.own.on = true;
        // The daemon changes its configuration after the last policy is in.
        if matches!(op, Op::List(..) | Op::Repeat(_) | Op::Undo(_)) {
            self.finish_reload().await;
        }
        match op {
            Op::List(..) | Op::Repeat(_) | Op::Undo(_) => {
                let State { own, before, .. } = &mut self.own;
                let (next, page) = match op {
                    Op::List(seed, page) => (list(seed), page),
                    Op::Undo(page) => (before.clone(), page),
                    Op::Repeat(page) => (own.clone(), page),
                    Op::Inject(..) | Op::Delete(_) => unreachable!(),
                };
                let messages = updates(own, &next, usize::from(page));
                if !matches!(op, Op::Repeat(_)) {
                    *before = std::mem::replace(own, next);
                }
                for update in messages {
                    self.send(update).await;
                }
            }
            Op::Inject(key, body) => {
                self.own.injected.insert(key, body);
                let route = row(key, body, 0);
                self.ask(|reply| RibUpdate::InjectRoute { route, reply })
                    .await
                    .expect("injected");
            }
            Op::Delete(key) => {
                let held = self.own.injected.remove(&key).is_some();
                let removed = self
                    .ask(|reply| RibUpdate::WithdrawInjected {
                        prefix: row(key, 0, 0).prefix,
                        path_id: 0,
                        allow_missing: true,
                        owner: String::new(),
                        override_owner: false,
                        reply,
                    })
                    .await
                    .expect("an unowned row");
                assert_eq!(removed.removed, held);
            }
        }
    }

    async fn local_rows(&self) -> Vec<(String, u32, String)> {
        let (mut rows, mut cursor) = (Vec::new(), None);
        loop {
            let chunk = self
                .ask(|reply| RibUpdate::QueryMrtSnapshotChunk { cursor, reply })
                .await
                .expect("a snapshot");
            rows.extend(
                chunk
                    .routes
                    .into_iter()
                    .filter(|row| row.peer == PeerId::LOCAL),
            );
            cursor = chunk.next;
            if cursor.is_none() {
                break;
            }
        }
        render(rows)
    }

    /// Follows [`Self::check`]: every client then has a new session without
    /// limits.
    pub(super) async fn check_own(&mut self) -> Result<(), String> {
        if !self.own.on {
            return Ok(());
        }
        let State { own, injected, .. } = &self.own;
        let wanted = (own.iter())
            .map(|(&key, &body)| row(key, body, CONFIGURED_PATH_ID))
            .chain(injected.iter().map(|(&key, &body)| row(key, body, 0)));
        let (wanted, rows) = (render(wanted.collect()), self.local_rows().await);
        if rows != wanted {
            return Err(format!("local: {rows:?}, not {wanted:?}"));
        }
        let best = self
            .ask(|reply| RibUpdate::QueryBestRoutes {
                deadline: full_snapshot_query_deadline(),
                reply,
            })
            .await;
        for &key in own.keys() {
            let prefix = row(key, 0, 0).prefix;
            let best = best.iter().find(|route| route.prefix == prefix);
            if best.is_none_or(|best| best.peer != PeerId::LOCAL) {
                return Err(format!("best of {prefix}: {best:?}"));
            }
        }
        // The prefix list and the topology belong to the thread.
        if (self.policies.contains(&small_pages::LISTED))
            || self.config.clients.iter().any(|client| client.orr)
        {
            return Ok(());
        }
        let mut config = self.config;
        for (client, setup) in config.clients.iter_mut().enumerate() {
            setup.policy = self.policies[client];
            setup.conditional = self.attached[client];
            setup.withheld = self.withheld[client];
            setup.limit = 0;
        }
        config.non_clients = self.non_clients;
        START.set(self.own.own.clone());
        let mut fresh = Box::pin(Self::new(config)).await;
        fresh.unbounded = true;
        fresh.condition = self.condition;
        fresh.routes = self.routes.clone();
        for (&key, &body) in &self.own.injected {
            fresh.apply_own(Op::Inject(key, body)).await;
        }
        for peer in (0..PEERS).rev() {
            if self.sessions[peer].is_some() {
                fresh.up(peer).await;
            } else {
                fresh.down(peer).await;
            }
        }
        fresh.settle().await?;
        for client in 0..CLIENTS {
            let (Some(old), Some(new)) = (&self.sessions[client], &fresh.sessions[client]) else {
                continue;
            };
            compare(&old.held, &new.held, 0, usize::MAX)
                .map_err(|(kind, what)| format!("restart {kind}: client {client} {what}"))?;
        }
        Ok(())
    }
}

fn render(rows: Vec<Route>) -> Vec<(String, u32, String)> {
    let mut rows: Vec<_> = rows
        .into_iter()
        .map(|row| {
            let attributes = format!("{} {:?}", row.next_hop, row.attributes.to_vec());
            (row.prefix.to_string(), row.path_id, attributes)
        })
        .collect();
    rows.sort();
    rows
}

fn woven(seed: u64, (config, ops): (Config, Vec<super::Op>)) -> (Config, Vec<super::Op>) {
    let mut rng = Rng(seed.rotate_left(17) ^ 0x5eed);
    let event = |rng: &mut Rng| {
        super::Op::Own(match rng.below(12) {
            0..=4 => Op::List(rng.below(u64::MAX), rng.pick(&[1, 8, 32, 32])),
            5 => Op::Repeat(rng.pick(&[8, 32])),
            6..=7 => Op::Undo(rng.pick(&[1, 8, 32])),
            8..=10 => Op::Inject(rng.byte(KEYS), rng.byte(8)),
            _ => Op::Delete(rng.byte(KEYS)),
        })
    };
    let mut all = vec![event(&mut rng)];
    for op in ops {
        all.push(op);
        while rng.one_in(3) {
            all.push(event(&mut rng));
        }
    }
    (config, all)
}

#[test]
fn networks_end_as_after_a_restart() {
    small_pages::check_histories_with(
        |seed| {
            woven(
                seed,
                match seed % 3 {
                    0 => small_pages::reflector_history(seed),
                    1 => small_pages::paged_history(seed),
                    _ => history(seed),
                },
            )
        },
        HISTORIES,
    );
}
