//! A hold that starts after clients have learned rules keeps those rules
//! while their source still has them, as unicast does. A rule that is new,
//! or that loses its source, waits for the release.

use super::*;

const OTHER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 84);
const FAMILIES: [(Afi, bool); 4] = [
    (Afi::Ipv4, false),
    (Afi::Ipv6, false),
    (Afi::Ipv4, true),
    (Afi::Ipv6, true),
];

/// One change at the client: the rule's source and `LOCAL_PREF`, or `None`
/// for a withdrawal.
type Seen = Option<(PeerId, u32)>;

fn from(source: Ipv4Addr, local_pref: u32) -> (PeerId, u32) {
    (peer_v4(source), local_pref)
}

/// One UPDATE from `source`; `rule` is announced (`Ok`) or withdrawn (`Err`).
fn received(
    manager: &mut RibManager,
    source: Ipv4Addr,
    announced: Vec<crate::route::Route>,
    withdrawn: Vec<(Prefix, u32)>,
    rule: Option<Result<FlowSpecRoute, FlowSpecKey>>,
) {
    let (flowspec_announced, flowspec_withdrawn) = match rule {
        Some(Ok(route)) => (vec![route], vec![]),
        Some(Err(key)) => (vec![], vec![key]),
        None => (vec![], vec![]),
    };
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: u64::from(source.octets()[3]),
        announced,
        withdrawn,
        flowspec_announced,
        flowspec_withdrawn,
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

/// A connected client that read one learned rule before the hold started.
struct Held {
    manager: RibManager,
    client: mpsc::Receiver<OutboundRouteUpdate>,
    case: Case,
    family: (Afi, Safi),
    _sessions: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
}

impl Held {
    fn new((afi, vpn): (Afi, bool), sources: &[(Ipv4Addr, u32)]) -> Self {
        let case = Case { afi, vpn, ..PLAIN };
        let family = rule(case, 1, peer_v4(SOURCE)).family();
        let mut manager = holding_manager(family);
        let mut sessions: Vec<_> = sources
            .iter()
            .map(|&(source, _)| connect_waiter_for(&mut manager, source, &[family]))
            .collect();
        let client = connect_waiter_for(&mut manager, OBSERVER, &[family]);
        let mut held = Self {
            manager,
            client,
            case,
            family,
            _sessions: vec![],
        };
        for &(source, local_pref) in sources {
            held.send(source, Some(local_pref));
        }
        assert_eq!(
            held.seen().last(),
            Some(&Some(from(sources[0].0, sources[0].1)))
        );
        sessions.push(connect_waiter_for(&mut held.manager, WAITER, &[family]));
        assert!(held.manager.selection_deferred(family));
        assert_eq!(held.seen(), []);
        Self {
            _sessions: sessions,
            ..held
        }
    }

    fn rule(&self, source: Ipv4Addr, local_pref: u32) -> FlowSpecRoute {
        let mut route = rule(self.case, 1, peer_v4(source));
        route.peer = peer_v4(source);
        route.peer_router_id = source;
        route.attributes = AttrSet::new(vec![PathAttribute::LocalPref(local_pref)]);
        route
    }

    /// `source` announces the rule, or withdraws it for `None`.
    fn send(&mut self, source: Ipv4Addr, local_pref: Option<u32>) {
        let rule = self.rule(source, local_pref.unwrap_or(0));
        let change = match local_pref {
            Some(_) => Ok(rule),
            None => Err(rule.selection_key()),
        };
        received(&mut self.manager, source, vec![], vec![], Some(change));
    }

    /// The source's session ends and its rules are kept as stale.
    fn restart_source(&mut self) {
        self.manager.handle_update(RibUpdate::PeerGracefulRestart {
            peer: peer_v4(SOURCE),
            session_id: u64::from(SOURCE.octets()[3]),
            restart_time: 120,
            stale_routes_time: 360,
            gr_families: vec![self.family],
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        });
        drain_source_departure(&mut self.manager);
    }

    fn seen(&mut self) -> Vec<Seen> {
        drain_resync_ticks(&mut self.manager);
        let mut all = vec![];
        while let Ok(update) = self.client.try_recv() {
            all.extend(update.flowspec_withdraw.iter().map(|_| None));
            all.extend(
                update
                    .flowspec_announce
                    .iter()
                    .map(|route| Some((route.peer, route.local_pref()))),
            );
        }
        all
    }

    fn release(&mut self) -> Vec<Seen> {
        assert!(self.manager.selection_deferred(self.family));
        release(&mut self.manager, self.family);
        assert!(!self.manager.selection_deferred(self.family));
        self.seen()
    }
}

#[test]
fn rule_sent_again_stays() {
    for family in FAMILIES {
        let mut held = Held::new(family, &[(SOURCE, 100)]);
        held.send(SOURCE, Some(100));
        assert_eq!(held.seen(), [], "{family:?}");
        assert_eq!(held.release(), [], "{family:?}");
    }
}

#[test]
fn rule_stays_while_its_source_restarts() {
    for family in FAMILIES {
        let mut held = Held::new(family, &[(SOURCE, 100)]);
        held.restart_source();
        assert_eq!(held.seen(), [], "{family:?}");
        // The stale mark counts as a change at release, so the same rule is
        // sent once more.
        assert_eq!(held.release(), [Some(from(SOURCE, 100))], "{family:?}");
    }
}

#[test]
fn rule_withdrawn_by_its_source_leaves_at_once() {
    for family in FAMILIES {
        let mut held = Held::new(family, &[(SOURCE, 100)]);
        held.send(SOURCE, None);
        assert_eq!(held.seen(), [None], "{family:?}");
        // It is new now, so it waits like any received rule.
        held.send(SOURCE, Some(100));
        assert_eq!(held.seen(), [], "{family:?}");
        assert_eq!(held.release(), [Some(from(SOURCE, 100))], "{family:?}");
    }
}

/// The client keeps the old attributes until the release, for `FlowSpec` and
/// for an ordinary unicast route.
#[test]
fn changed_attributes_wait_for_the_release() {
    for family in FAMILIES {
        let mut held = Held::new(family, &[(SOURCE, 100)]);
        held.send(SOURCE, Some(150));
        assert_eq!(held.seen(), [], "{family:?}");
        assert_eq!(held.release(), [Some(from(SOURCE, 150))], "{family:?}");
    }

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
    let mut manager = holding_manager(FAMILY);
    let _source = connect_waiter_for(&mut manager, SOURCE, &[FAMILY]);
    let mut client = connect_waiter_for(&mut manager, OBSERVER, &[FAMILY]);
    let mut send = |manager: &mut RibManager, local_pref| {
        received(
            manager,
            SOURCE,
            vec![make_route_with_lp(prefix, SOURCE, local_pref)],
            vec![],
            None,
        );
        drain_resync_ticks(manager);
        std::iter::from_fn(|| client.try_recv().ok())
            .flat_map(|update| {
                assert_eq!(update.unicast_withdrawals().count(), 0);
                update
                    .announce
                    .iter()
                    .map(crate::route::Route::local_pref)
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(send(&mut manager, 100), [100]);
    let _waiter = connect_waiter_for(&mut manager, WAITER, &[FAMILY]);
    assert_eq!(send(&mut manager, 150), [0; 0]);
    release(&mut manager, FAMILY);
    // The release sends the new attributes; this repeat adds nothing.
    assert_eq!(send(&mut manager, 150), [150]);
}

/// An injected rule passes the hold and its removal does too. The learned
/// rule it displaced waits for the release.
#[test]
fn injected_rule_displaces_the_learned_one() {
    for family in FAMILIES {
        let mut held = Held::new(family, &[(SOURCE, 100)]);
        let local = rule(held.case, 1, crate::PeerId::LOCAL);
        let key = local.selection_key();
        inject(&mut held.manager, local);
        assert_eq!(
            held.seen(),
            [Some((crate::PeerId::LOCAL, 200))],
            "{family:?}"
        );
        // The learned rule is not the winner now, so this changes nothing.
        held.send(SOURCE, Some(100));
        assert_eq!(held.seen(), [], "{family:?}");
        let (reply, mut response) = oneshot::channel();
        held.manager
            .handle_withdraw_flowspec(key, false, "", false, None, reply);
        assert!(response.try_recv().unwrap().unwrap().removed);
        assert_eq!(held.seen(), [None], "{family:?}");
        held.send(SOURCE, Some(100));
        assert_eq!(held.seen(), [], "{family:?}");
        assert_eq!(held.release(), [Some(from(SOURCE, 100))], "{family:?}");
    }
}

/// The other source's rule never stands in for the winner inside the hold.
#[test]
fn second_source_waits_when_the_winners_source_leaves() {
    for family in FAMILIES {
        for restart in [false, true] {
            let mut held = Held::new(family, &[(SOURCE, 200), (OTHER, 100)]);
            held.send(OTHER, None);
            held.send(OTHER, Some(100));
            assert_eq!(held.seen(), [], "{family:?}: not the winner");
            if restart {
                held.restart_source();
                assert_eq!(held.seen(), [], "{family:?}");
            }
            held.manager.handle_update(RibUpdate::PeerDown {
                peer: peer_v4(SOURCE),
                session_id: u64::from(SOURCE.octets()[3]),
            });
            drain_source_departure(&mut held.manager);
            // Also ends the retention of a session that is restarting.
            assert_eq!(held.seen(), [None], "{family:?}");
            assert_eq!(held.release(), [Some(from(OTHER, 100))], "{family:?}");
        }
    }
}

/// RFC 9117 validation still decides: a rule that is no longer valid leaves
/// inside the hold, and one with new attributes is unproven until checked,
/// as outside the hold.
#[test]
fn rule_that_fails_validation_leaves_at_once() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Change {
        SentAgain,
        CoverWithdrawn,
        OtherNeighborAs,
        NewAttributes,
    }
    let flow = (Afi::Ipv4, Safi::FlowSpec);
    let cover = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    for change in [
        Change::SentAgain,
        Change::CoverWithdrawn,
        Change::OtherNeighborAs,
        Change::NewAttributes,
    ] {
        let mut manager = holding_manager(flow).with_flowspec_validation(65_000);
        let _source = connect_waiter_for(&mut manager, SOURCE, &[FAMILY, flow]);
        let mut client = connect_waiter_for(&mut manager, OBSERVER, &[flow]);
        let ruled = |asn, local_pref| {
            let mut route = rule(PLAIN, 1, peer_v4(SOURCE));
            route.attributes = make_route_with_as_path(cover, SOURCE, vec![asn]).attributes;
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.retain(|attr| !matches!(attr, PathAttribute::LocalPref(_)));
                attrs.push(PathAttribute::LocalPref(local_pref));
            });
            Some(Ok(route))
        };
        let mut seen = |manager: &mut RibManager| {
            while manager.process_flowspec_validation_chunk() {}
            drain_resync_ticks(manager);
            std::iter::from_fn(|| client.try_recv().ok())
                .flat_map(|update| {
                    let gone = update.flowspec_withdraw.iter().map(|_| None);
                    let new = update
                        .flowspec_announce
                        .iter()
                        .map(|r| Some(r.local_pref()));
                    gone.chain(new).collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        let route = make_route_with_as_path(cover, SOURCE, vec![65_001]);
        received(
            &mut manager,
            SOURCE,
            vec![route],
            vec![],
            ruled(65_001, 100),
        );
        assert_eq!(seen(&mut manager), [Some(100)], "{change:?}");
        let _waiter = connect_waiter_for(&mut manager, WAITER, &[flow]);
        assert!(manager.selection_deferred(flow));

        let (withdrawn, rule) = match change {
            Change::SentAgain => (vec![], ruled(65_001, 100)),
            Change::CoverWithdrawn => (vec![(Prefix::V4(cover), 0)], None),
            Change::OtherNeighborAs => (vec![], ruled(65_002, 100)),
            Change::NewAttributes => (vec![], ruled(65_001, 150)),
        };
        received(&mut manager, SOURCE, vec![], withdrawn, rule);
        let in_hold = seen(&mut manager);
        assert!(manager.selection_deferred(flow));
        release(&mut manager, flow);
        let at_release = seen(&mut manager);
        let expected: (&[Option<u32>], &[Option<u32>]) = match change {
            Change::SentAgain => (&[], &[]),
            Change::CoverWithdrawn | Change::OtherNeighborAs => (&[None], &[]),
            Change::NewAttributes => (&[None], &[Some(150)]),
        };
        assert_eq!((&in_hold[..], &at_release[..]), expected, "{change:?}");
    }
}

/// A returning client that read the learned rule after an injected one is
/// not told to drop it when the source sends it again.
#[test]
fn returning_client_keeps_the_learned_rule() {
    for family in FAMILIES {
        for restart in [false, true] {
            let case = Case {
                afi: family.0,
                vpn: family.1,
                ..PLAIN
            };
            let learned = rule(case, 1, peer_v4(SOURCE));
            let (key, family) = (learned.selection_key(), learned.family());
            let mut manager = holding_manager(family);
            let source = connect_waiter_for(&mut manager, SOURCE, &[family]);
            let mut old = connect_waiter_for(&mut manager, OBSERVER, &[family]);
            learn(&mut manager, vec![learned.clone()]);
            inject(&mut manager, rule(case, 1, crate::PeerId::LOCAL));
            let (reply, mut response) = oneshot::channel();
            manager.handle_withdraw_flowspec(key.clone(), false, "", false, None, reply);
            assert!(response.try_recv().unwrap().unwrap().removed);
            drain_resync_ticks(&mut manager);
            let mut rules = Rules::new();
            read(&mut old, &mut rules, family, &[]);
            assert_eq!(rules[&key].0, peer_v4(SOURCE));

            let _waiter = connect_waiter_for(&mut manager, WAITER, &[family]);
            end_session(&mut manager, family);
            let mut held = Held {
                manager,
                client: old,
                case,
                family,
                _sessions: vec![source],
            };
            if restart {
                held.restart_source();
            } else {
                learn(&mut held.manager, vec![learned]);
            }
            held.client = connect_waiter_for(&mut held.manager, OBSERVER, &[family]);
            assert_eq!(held.seen(), [], "{family:?} restart={restart}");
            assert!(held.manager.eor_withheld(peer_v4(OBSERVER), family));
        }
    }
}

/// The latest session decides what a client may hold. Here every flush of
/// the second session was refused, as with spent send credit, so the first
/// session's record is still there when the client reads the learned rule.
/// The state is set directly: only one record may remain, the one that
/// protects the learned rule.
#[test]
fn a_later_session_replaces_the_record_of_an_earlier_one() {
    for family in FAMILIES {
        let case = Case {
            afi: family.0,
            vpn: family.1,
            ..PLAIN
        };
        let client = peer_v4(OBSERVER);
        let learned = rule(case, 1, peer_v4(SOURCE));
        let family = learned.family();
        let injected = super::super::super::ExemptKey::from(learned.selection_key());
        let mut manager = holding_manager(family);
        let mut first = connect(&mut manager, SESSION, family, false, false);
        inject(&mut manager, rule(case, 1, crate::PeerId::LOCAL));
        drain_resync_ticks(&mut manager);
        let mut rules = Rules::new();
        read(&mut first.1, &mut rules, family, &[]);
        assert_eq!(rules[&learned.selection_key()].0, crate::PeerId::LOCAL);
        end_session(&mut manager, family);
        let only = std::slice::from_ref(&injected);
        let carried = |manager: &RibManager| {
            let keys = &manager.helper_stale_exempt[&client].keys;
            keys.iter().cloned().collect::<Vec<_>>()
        };
        assert_eq!(carried(&manager), only, "{family:?}");

        let _second = connect(&mut manager, SESSION, family, false, true);
        assert_eq!(carried(&manager), only, "{family:?}");
        manager.hold_exempt_withdrawn.insert(
            super::super::super::HoldWithdrawOwner::Peer(client),
            [injected.clone()].into(),
        );
        manager
            .adj_ribs_out
            .entry(client)
            .or_insert_with(|| crate::adj_rib_out::AdjRibOut::new(client))
            .insert_flowspec(learned);
        end_session(&mut manager, family);
        assert_eq!(
            carried(&manager),
            [injected.with_replacement(true)],
            "{family:?}"
        );
    }
}
