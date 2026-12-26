//! Compare each admitted change with a full reload at the same commit frontier.
use super::*;
use crate::loc_rib::TEST_PAGE_ROWS;
use crate::manager::first_group_build::authoritative_reload_build_pages;
use crate::route::FlowSpecKey;
use rustbgpd_wire::{FlowSpecComponent, FlowSpecPrefix};

const CLIENTS: u8 = 3;
const FAMILIES: [(Afi, Safi); 2] = [DUAL[0], (Afi::Ipv4, Safi::FlowSpec)];

#[derive(Debug, Clone, Copy)]
enum Change {
    Cover(u16, Option<u32>),
    Rule(u16, Option<u32>),
    Both(u16, u32),
    Reload(u32, bool),
}

fn rule(index: u16, pref: u32) -> FlowSpecRoute {
    let Prefix::V4(prefix) = prefixes(index)[0] else {
        unreachable!()
    };
    let mut row = make_flowspec_route(SOURCE);
    row.rule.components = vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(
        prefix,
    ))];
    row.attributes = make_route_with_lp(prefix, SOURCE, pref).attributes;
    row
}

impl Change {
    fn message(self) -> (RibUpdate, Option<Reply>) {
        let mut input = test_routes_received(peer_v4(SOURCE), vec![]);
        let RibUpdate::RoutesReceived {
            announced,
            withdrawn,
            flowspec_announced,
            flowspec_withdrawn,
            ..
        } = &mut input
        else {
            unreachable!()
        };
        match self {
            Self::Cover(i, Some(lp)) => announced.push(route(prefixes(i)[0], SOURCE, lp)),
            Self::Cover(i, None) => withdrawn.push((prefixes(i)[0], 0)),
            Self::Rule(i, Some(lp)) => flowspec_announced.push(rule(i, lp)),
            Self::Rule(i, None) => flowspec_withdrawn.push(rule(i, 100).selection_key()),
            Self::Both(i, lp) => {
                announced.push(route(prefixes(i)[0], SOURCE, 100));
                flowspec_announced.push(rule(i, lp));
            }
            Self::Reload(tag, restore) => {
                let (op, reply) = command(&policy(tag), restore, CLIENTS);
                return (op, Some(reply));
            }
        }
        (input, None)
    }
}

type RuleDelta = Option<(PeerId, Arc<AttrSet>)>;

// Preserve every change in order within a key, ignoring only the packing of
// independent keys into envelopes. A removed rule cannot hide a bad update.
#[derive(Default, Debug, PartialEq, Eq)]
struct Changes {
    routes: Deltas,
    rules: HashMap<FlowSpecKey, Vec<RuleDelta>>,
}

fn changes(rx: &mut Feed) -> Changes {
    let mut seen = Changes::default();
    while let Ok(update) = rx.try_recv().map(delivered) {
        for &(key, path) in update.unicast_withdrawals() {
            assert_eq!(path, 0);
            seen.routes.entry(key).or_default().push(Delta::Withdraw);
        }
        for row in update.announce.iter() {
            seen.routes
                .entry(row.prefix)
                .or_default()
                .push(Delta::Announce(
                    row.peer,
                    row.next_hop,
                    Arc::clone(&row.attributes),
                ));
        }
        for key in &update.flowspec_withdraw {
            seen.rules.entry(key.clone()).or_default().push(None);
        }
        for row in &update.flowspec_announce {
            seen.rules
                .entry(row.selection_key())
                .or_default()
                .push(Some((row.peer, Arc::clone(&row.attributes))));
        }
    }
    seen
}

struct Side {
    manager: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    clients: Vec<Feed>,
}

impl Side {
    fn new() -> Self {
        let (manager, tx, _) = fixture(0);
        let mut manager = manager.with_flowspec_validation(64512);
        let clients = (1..=CLIENTS)
            .map(|n| join(&mut manager, receiver(n), 1, &FAMILIES))
            .collect();
        let mut side = Self {
            manager,
            tx,
            clients,
        };
        for i in 0..6 {
            side.apply(Change::Both(i, 100));
        }
        assert_eq!(side.manager.loc_rib.flowspec_len(), 6);
        side
    }

    fn apply(&mut self, event: Change) {
        self.manager.handle_update(event.message().0);
        self.drain();
    }

    fn drain(&mut self) {
        drain_route_chunks(&mut self.manager);
        while self.manager.process_flowspec_validation_chunk() {}
    }

    fn full_step(&mut self, tag: u32, restore: bool) {
        let chain = policy(tag);
        let replacements = (1..=CLIENTS)
            .map(|n| PeerExportPolicyReplacement {
                original_registration: None,
                peer: receiver(n),
                export_policy: Some(chain.share()),
            })
            .collect();
        if restore {
            self.manager
                .restore_export_policy_replacements_synchronously(replacements)
                .unwrap();
        } else {
            self.manager
                .apply_export_policy_replacements_synchronously(replacements)
                .unwrap();
        }
    }

    fn compare(&mut self, reference: &mut Self, seed: u64, step: &str) {
        for (rx, expected) in self.clients.iter_mut().zip(&mut reference.clients) {
            let actual = changes(rx);
            assert_eq!(actual, changes(expected), "seed {seed}: {step}");
            if step == "lost cover" {
                assert_eq!(actual.rules[&rule(0, 100).selection_key()], [None]);
            }
        }
    }
}

fn history(seed: u64) {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut draw = |n: u16| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        u16::try_from(state % u64::from(n)).unwrap()
    };
    let (mut paged, mut reference) = (Side::new(), Side::new());
    paged.compare(&mut reference, seed, "setup");
    let (first, second) = if draw(2) == 0 {
        (NEW, THIRD)
    } else {
        (THIRD, NEW)
    };
    let mut queued = [
        Change::Rule(1 + draw(5), Some(90 + u32::from(draw(140)))),
        Change::Rule(1 + draw(5), None),
        Change::Both(6 + draw(4), 90 + u32::from(draw(140))),
        Change::Reload(second, false),
        Change::Reload(OLD, true),
    ];
    for i in (1..5_u16).rev() {
        queued.swap(usize::from(i), usize::from(draw(i + 1)));
    }
    let mut replies = std::collections::VecDeque::new();
    let mut enqueue = |event: Change| {
        let (op, response) = event.message();
        paged.tx.try_send(op).unwrap();
        if let Some(reply) = response {
            replies.push_back(reply);
        }
    };
    enqueue(Change::Reload(first, false));
    let start = paged.manager.try_recv_primary().unwrap();
    paged.manager.handle_update(start);
    assert!(paged.manager.accepted_reload_build());
    for event in [
        Change::Cover(0, None),
        Change::Cover(1 + draw(5), Some(90 + u32::from(draw(140)))),
    ] {
        paged.manager.advance_first_group_build();
        enqueue(event);
        let input = paged
            .manager
            .try_recv_primary()
            .expect("pure unicast passes");
        paged.manager.handle_update(input);
        drain_route_chunks(&mut paged.manager);
        while paged.manager.process_flowspec_validation_chunk() {}
        reference.apply(event);
    }
    for event in queued {
        enqueue(event);
    }
    paged.compare(&mut reference, seed, "lost cover");
    let mut events = queued.into_iter();
    let mut current = Change::Reload(first, false);
    loop {
        let Change::Reload(tag, restore) = current else {
            unreachable!()
        };
        assert!(
            paged.manager.accepted_reload_build(),
            "seed {seed}: {current:?}"
        );
        let before = authoritative_reload_build_pages();
        assert!(
            paged.manager.try_recv_primary().is_none(),
            "queued rules and reloads must wait"
        );
        let mut reply = replies.pop_front().unwrap();
        for _ in 0..128 {
            paged.manager.advance_first_group_build();
            if !paged.manager.accepted_reload_build() {
                break;
            }
        }
        assert!(reply.received());
        assert!(authoritative_reload_build_pages() > before);
        reference.full_step(tag, restore);
        paged.compare(&mut reference, seed, "commit");
        while paged.manager.optional_destination_retirement_active() {
            paged.manager.advance_optional_destination_retirement();
        }
        loop {
            let Some(event) = events.next() else { return };
            let next = paged.manager.try_recv_primary().expect("queued primary");
            paged.manager.handle_update(next);
            if matches!(event, Change::Reload(..)) {
                current = event;
                break;
            }
            paged.drain();
            reference.apply(event);
            paged.compare(&mut reference, seed, "rule edit");
        }
    }
}

#[test]
fn flowspec_authoritative_reload_histories_match_one_full_step() {
    let histories = std::env::var("RUSTBGPD_FLOWSPEC_RELOAD_HISTORIES")
        .map_or(32, |value| value.parse::<u64>().unwrap());
    let old = TEST_PAGE_ROWS.replace(2);
    for seed in 0..histories {
        history(seed);
    }
    TEST_PAGE_ROWS.set(old);
    eprintln!("{histories} mixed-family histories");
}
