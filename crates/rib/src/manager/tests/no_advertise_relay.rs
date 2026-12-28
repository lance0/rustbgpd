//! A transparent route server passes on the `NO_ADVERTISE` that one client
//! sent to the others, and withholds it everywhere else: toward every other
//! kind of session, from every other source, and whenever a policy of ours
//! (which `honor_blackhole` is too) added the community.

use std::collections::{BTreeMap, BTreeSet};

use rustbgpd_policy::{PolicyChain, RouteModifications};
use rustbgpd_wire::{COMMUNITY_BLACKHOLE, COMMUNITY_NO_ADVERTISE};

use super::lifecycle::{test_peer_up, test_routes_received};
use super::update_groups::{community_chain, peer_context_chain};
use super::*;
use crate::PeerId;
use crate::attr_set::AttrSet;
use crate::test_support::peer_v4;
use crate::update::{ExplainDecision, ExportGateVerdict};

const PREFIXES: u8 = 4;
const SOURCES: u8 = 3;

fn prefix(n: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, n, 0), 24))
}

fn source(n: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(198, 51, 100, n + 1))
}

/// Where a route's `NO_ADVERTISE` comes from.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Tag {
    Untagged,
    /// A route-server client sent it.
    Client,
    /// A client sent it and our import policy adds it as well.
    ClientAndPolicy,
    /// Import policy added it to a client's untagged route.
    Policy,
    /// A client sent it on a blackhole route that `honor_blackhole` matches.
    ClientAndBlackhole,
    /// A session that is no route-server client sent it.
    OtherPeer,
}

const TAGS: [Tag; 6] = [
    Tag::Untagged,
    Tag::Client,
    Tag::ClientAndPolicy,
    Tag::Policy,
    Tag::ClientAndBlackhole,
    Tag::OtherPeer,
];

fn route(p: u8, s: u8, pref: u32, tag: Tag) -> Route {
    let sent = match tag {
        Tag::Untagged | Tag::Policy => vec![65_000 << 16],
        Tag::ClientAndBlackhole => vec![COMMUNITY_BLACKHOLE, COMMUNITY_NO_ADVERTISE],
        Tag::Client | Tag::ClientAndPolicy | Tag::OtherPeer => vec![COMMUNITY_NO_ADVERTISE],
    };
    let added = match tag {
        Tag::ClientAndPolicy | Tag::Policy => vec![COMMUNITY_NO_ADVERTISE],
        Tag::ClientAndBlackhole => vec![COMMUNITY_BLACKHOLE, COMMUNITY_NO_ADVERTISE],
        Tag::Untagged | Tag::Client | Tag::OtherPeer => vec![],
    };
    let attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::LocalPref(pref),
        PathAttribute::Communities(sent),
    ];
    let mut attributes = if tag == Tag::OtherPeer {
        AttrSet::new(attributes)
    } else {
        AttrSet::from_route_server_client(attributes)
    };
    AttrSet::apply_import_modifications(
        &mut attributes,
        &RouteModifications {
            communities_add: added,
            ..Default::default()
        },
    );
    let Prefix::V4(v4) = prefix(p) else {
        unreachable!()
    };
    let mut route = make_route(v4, Ipv4Addr::new(198, 51, 100, s + 1));
    route.attributes = attributes;
    route
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Paths {
    Best,
    FirstPermitted,
    All,
}

struct Receiver {
    name: &'static str,
    peer: PeerId,
    paths: Paths,
    grouped: bool,
    /// Passes on what another client tagged.
    relays: bool,
    /// Its export policy adds `NO_ADVERTISE` to every route.
    adds: bool,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    sent: BTreeMap<(Prefix, u32), Route>,
}

impl Receiver {
    fn accepts(&self, tag: Tag) -> bool {
        !self.adds && (tag == Tag::Untagged || self.relays && tag == Tag::Client)
    }

    fn drain(&mut self) {
        while let Ok(update) = self.rx.try_recv() {
            for key in update.unicast_withdrawals() {
                assert!(
                    self.sent.remove(key).is_some(),
                    "{}: unsent {key:?}",
                    self.name
                );
            }
            for route in update.announce.iter() {
                if Some(route.peer) != update.announce_source_exclusion {
                    self.sent
                        .insert((route.prefix, route.path_id), route.clone());
                }
            }
        }
    }
}

type Table = BTreeMap<(u8, u8), (u32, Tag)>;

struct Fabric {
    manager: RibManager,
    receivers: Vec<Receiver>,
    table: Table,
    families: Vec<(Afi, Safi)>,
}

impl Fabric {
    fn new() -> Self {
        let mut fabric = Self::without_receivers();
        fabric.join_all();
        fabric
    }

    fn without_receivers() -> Self {
        let (_tx, rx) = mpsc::channel(64);
        let mut fabric = Self {
            manager: RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()),
            receivers: Vec::new(),
            table: Table::new(),
            families: ipv4_sendable(),
        };
        for s in 0..SOURCES {
            register_test_peer(&mut fabric.manager, source(s), 0);
        }
        fabric
    }

    /// Every role a receiver can have. The arguments after the name are:
    /// route-server client, `interpret_rfc1997`, eBGP, path choice, whether
    /// it shares its table with a policy group, and the export policy.
    fn join_all(&mut self) {
        let policy = || Some(community_chain((65_000 << 16) | 7));
        let private = || Some(peer_context_chain());
        let adds = || Some(community_chain(COMMUNITY_NO_ADVERTISE));
        self.join("client", true, false, true, Paths::Best, true, None);
        self.join(
            "client with policy",
            true,
            false,
            true,
            Paths::Best,
            true,
            policy(),
        );
        self.join(
            "private client",
            true,
            false,
            true,
            Paths::Best,
            false,
            private(),
        );
        for (name, grouped, chain) in [
            ("per-client best", true, None),
            ("per-client best with policy", true, policy()),
            ("private per-client best", false, private()),
            ("per-client best, policy adds", true, adds()),
        ] {
            self.join(
                name,
                true,
                false,
                true,
                Paths::FirstPermitted,
                grouped,
                chain,
            );
        }
        self.join("Add-Path", true, false, true, Paths::All, false, None);
        self.join(
            "Add-Path, policy adds",
            true,
            false,
            true,
            Paths::All,
            false,
            adds(),
        );
        self.join("policy adds", true, false, true, Paths::Best, true, adds());
        self.join("client, on", true, true, true, Paths::Best, true, None);
        self.join(
            "per-client best, on",
            true,
            true,
            true,
            Paths::FirstPermitted,
            true,
            None,
        );
        self.join("Add-Path, on", true, true, true, Paths::All, false, None);
        self.join("eBGP", false, true, true, Paths::Best, true, None);
        self.join("eBGP, off", false, false, true, Paths::Best, true, None);
        self.join(
            "eBGP Add-Path, off",
            false,
            false,
            true,
            Paths::All,
            false,
            None,
        );
        self.join("iBGP", false, true, false, Paths::Best, true, None);
        self.join("iBGP, off", false, false, false, Paths::Best, true, None);
        self.join("reflector", false, false, false, Paths::Best, true, None);
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::fn_params_excessive_bools,
        reason = "one receiver of the role table"
    )]
    fn join(
        &mut self,
        name: &'static str,
        route_server_client: bool,
        interpret: bool,
        ebgp: bool,
        paths: Paths,
        grouped: bool,
        policy: Option<PolicyChain>,
    ) {
        let n = u8::try_from(self.receivers.len()).unwrap();
        let peer = peer_v4(Ipv4Addr::new(192, 0, 2, n + 1));
        let adds = policy.as_ref().is_some_and(|chain| {
            chain.policies.iter().flat_map(|p| &p.entries).any(|entry| {
                entry
                    .modifications
                    .communities_add
                    .contains(&COMMUNITY_NO_ADVERTISE)
            })
        });
        self.manager.handle_update(RibUpdate::SetPeerSourceContext {
            peer,
            session_id: 0,
            context: Arc::new(crate::update::PeerSourceContext {
                dampening_admission: None,
                peer_interface: None,
                accepted_dynamic_range: None,
                route_server_client,
                exact_export_families: vec![],
            }),
        });
        let (tx, rx) = mpsc::channel(256);
        let mut up = test_peer_up(peer, 0, tx);
        let RibUpdate::PeerUp {
            export_policy,
            is_ebgp,
            route_reflector_client,
            per_client_best,
            interpret_rfc1997,
            add_path_send_families,
            sendable_families,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *export_policy = policy;
        *is_ebgp = ebgp;
        *route_reflector_client = name == "reflector";
        *per_client_best = paths == Paths::FirstPermitted;
        *interpret_rfc1997 = interpret;
        sendable_families.clone_from(&self.families);
        if paths == Paths::All {
            *add_path_send_families = add_path_limits(ipv4_sendable(), u32::MAX);
        }
        self.manager.handle_update(up);
        self.receivers.push(Receiver {
            name,
            peer,
            paths,
            grouped,
            relays: route_server_client && !interpret,
            adds,
            rx,
            sent: BTreeMap::new(),
        });
    }

    fn announce(&mut self, p: u8, s: u8, pref: u32, tag: Tag) {
        self.table.insert((p, s), (pref, tag));
        self.manager.handle_update(test_routes_received(
            source(s),
            vec![route(p, s, pref, tag)],
        ));
        self.settle();
    }

    fn withdraw(&mut self, p: u8, s: u8) {
        self.table.remove(&(p, s));
        let mut update = test_routes_received(source(s), vec![]);
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
            unreachable!()
        };
        withdrawn.push((prefix(p), 0));
        self.manager.handle_update(update);
        self.settle();
    }

    fn settle(&mut self) {
        drain_route_chunks(&mut self.manager);
        for receiver in &mut self.receivers {
            receiver.drain();
        }
    }

    fn explain(&mut self, peer: PeerId, prefix: Prefix) -> crate::update::ExplainAdvertisedRoute {
        let (reply, mut answer) = oneshot::channel();
        self.manager
            .handle_explain_advertised_route(peer, prefix, None, false, None, reply);
        answer.try_recv().unwrap().unwrap()
    }

    /// Every client holds what the roles and tags allow, and explain agrees.
    fn check(&mut self, step: &str) {
        for i in 0..self.receivers.len() {
            let receiver = &self.receivers[i];
            let (name, peer) = (receiver.name, receiver.peer);
            assert_eq!(
                self.manager.grouped_member_of(peer).is_some(),
                receiver.grouped,
                "{name}"
            );
            for p in 0..PREFIXES {
                let mut ranked: Vec<_> = (0..SOURCES)
                    .filter_map(|s| self.table.get(&(p, s)).map(|&(pref, tag)| (pref, s, tag)))
                    .collect();
                ranked.sort_unstable_by_key(|&(pref, ..)| std::cmp::Reverse(pref));
                let receiver = &self.receivers[i];
                let accepted = |&(_, s, tag): &(u32, u8, Tag)| {
                    receiver
                        .accepts(tag)
                        .then_some((source(s), tag == Tag::Client))
                };
                let expected: BTreeSet<(PeerId, bool)> = match receiver.paths {
                    Paths::Best => ranked.first().and_then(accepted).into_iter().collect(),
                    Paths::FirstPermitted => ranked.iter().find_map(accepted).into_iter().collect(),
                    Paths::All => ranked.iter().filter_map(accepted).collect(),
                };
                let sent: BTreeSet<_> = receiver
                    .sent
                    .values()
                    .filter(|route| route.prefix == prefix(p))
                    .map(|route| {
                        let tagged = route.communities().contains(&COMMUNITY_NO_ADVERTISE);
                        (route.peer, tagged)
                    })
                    .collect();
                assert_eq!(sent, expected, "{step}: {name}, prefix {p}, {ranked:?}");
                if ranked.is_empty() {
                    continue;
                }
                // Toward an Add-Path client explain answers for the best path.
                let advertised = match receiver.paths {
                    Paths::All => receiver.accepts(ranked[0].2),
                    Paths::Best | Paths::FirstPermitted => !expected.is_empty(),
                };
                let explain = self.explain(peer, prefix(p));
                assert_eq!(
                    explain.decision == ExplainDecision::Advertise,
                    advertised,
                    "{step}: {name}, prefix {p}, {explain:?}"
                );
            }
        }
    }

    fn stop_gate(&mut self, name: &str) -> Option<crate::update::ExportGateStep> {
        let peer = self.receivers.iter().find(|r| r.name == name).unwrap().peer;
        self.explain(peer, prefix(0))
            .gates
            .into_iter()
            .find(|gate| gate.verdict == ExportGateVerdict::Stop)
    }

    fn stop(&mut self, name: &str) -> &'static str {
        self.stop_gate(name).map_or("sent", |gate| gate.code)
    }
}

/// One route walks through every origin of the community and back, so each
/// change from sent to withheld and back is also a change on the wire.
#[test]
fn only_a_clients_own_no_advertise_passes_and_only_to_clients() {
    let mut fabric = Fabric::new();
    for from in TAGS {
        for to in TAGS {
            fabric.announce(0, 0, 100, from);
            fabric.check(&format!("{from:?}"));
            fabric.announce(0, 0, 100, to);
            fabric.check(&format!("{from:?} to {to:?}"));
        }
        fabric.withdraw(0, 0);
        fabric.check(&format!("{from:?} withdrawn"));
    }

    fabric.announce(0, 0, 100, Tag::Client);
    assert_eq!(fabric.stop("client"), "sent");
    assert_eq!(fabric.stop("per-client best"), "sent");
    assert_eq!(fabric.stop("client, on"), "no_advertise_suppressed");
    assert_eq!(fabric.stop("eBGP, off"), "no_advertise_suppressed");
    assert_eq!(fabric.stop("iBGP, off"), "no_advertise_suppressed");
    assert_eq!(fabric.stop("policy adds"), "no_advertise_policy_suppressed");
    fabric.announce(0, 0, 100, Tag::ClientAndBlackhole);
    assert_eq!(fabric.stop("client"), "no_advertise_suppressed");
    // A client that takes such routes from others is told why not this one.
    for (name, why) in [
        ("client", "added by local policy"),
        ("private client", "added by local policy"),
        ("per-client best", "added by local policy"),
        ("client, on", "RFC 1997 forbids"),
        ("eBGP, off", "RFC 1997 forbids"),
    ] {
        let detail = fabric.stop_gate(name).unwrap().detail;
        assert!(detail.contains(why), "{name}: {detail}");
    }
}

/// Random announcements, tag changes and withdrawals from three sources,
/// against a model that ranks the paths and knows only the roles and tags.
#[test]
fn random_histories_match_the_role_and_tag_model() {
    for seed in 1..=6_u64 {
        let mut fabric = Fabric::new();
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut below = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            u8::try_from((state >> 32) % n).unwrap()
        };
        for step in 0..120 {
            let (p, s) = (below(PREFIXES.into()), below(SOURCES.into()));
            if below(4) == 0 {
                if fabric.table.contains_key(&(p, s)) {
                    fabric.withdraw(p, s);
                }
            } else {
                // Preferences stay distinct across sources, so rank is total.
                let pref = 100 + u32::from(below(5)) * 10 + u32::from(s);
                fabric.announce(p, s, pref, TAGS[usize::from(below(6))]);
            }
            fabric.check(&format!("seed {seed}, step {step}"));
        }
    }
}

/// Clients that connect later get the same routes in their first table.
#[test]
fn a_first_table_follows_the_same_rule() {
    for tag in TAGS {
        let mut fabric = Fabric::without_receivers();
        fabric.announce(0, 0, 100, tag);
        fabric.announce(1, 0, 100, tag);
        fabric.announce(1, 1, 200, Tag::Client);
        fabric.join_all();
        fabric.settle();
        fabric.check(&format!("{tag:?} before the sessions"));
    }
}

/// One route of `family` with `NO_ADVERTISE`, from a client or another peer.
fn tagged_route(family: (Afi, Safi), from_client: bool) -> RibUpdate {
    const SOURCE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
    let tag = |attrs: &mut Arc<AttrSet>| {
        let mut list = attrs.to_vec();
        list.push(PathAttribute::Communities(vec![COMMUNITY_NO_ADVERTISE]));
        *attrs = if from_client {
            AttrSet::from_route_server_client(list)
        } else {
            AttrSet::new(list)
        };
    };
    macro_rules! received {
        ($variant:ident, $route:expr) => {{
            let mut route = $route;
            tag(&mut route.attributes);
            RibUpdate::$variant {
                session_id: 0,
                peer: peer_v4(SOURCE),
                announced: vec![route],
                withdrawn: vec![],
            }
        }};
    }
    match family.1 {
        Safi::MplsVpn => received!(VpnRoutesReceived, make_vpn_rib_route(SOURCE, 1, 100, 100)),
        Safi::LabeledUnicast => received!(
            LabeledRoutesReceived,
            make_labeled_rib_route(SOURCE, 1, 100, 100)
        ),
        Safi::RtConstrain => {
            received!(RtcRoutesReceived, make_rtc_rib_route(SOURCE, 7, 100))
        }
        Safi::BgpLs => received!(BgpLsRoutesReceived, make_bgpls_route(SOURCE, 1, 100)),
        _ => {
            let mut update = test_routes_received(peer_v4(SOURCE), vec![]);
            let RibUpdate::RoutesReceived {
                evpn_announced,
                flowspec_announced,
                ..
            } = &mut update
            else {
                unreachable!()
            };
            if family.1 == Safi::Evpn {
                let mut route = make_evpn_imet(SOURCE, 1);
                tag(&mut route.attributes);
                evpn_announced.push(route);
            } else {
                let mut route = make_flowspec_route(SOURCE);
                tag(&mut route.attributes);
                flowspec_announced.push(route);
            }
            update
        }
    }
}

/// The other address families have their own staging paths but one rule.
#[test]
fn every_family_passes_on_only_what_a_client_sent() {
    for family in [
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
        (Afi::Ipv4, Safi::RtConstrain),
        (Afi::BgpLs, Safi::BgpLs),
        (Afi::L2Vpn, Safi::Evpn),
        (Afi::Ipv4, Safi::FlowSpec),
    ] {
        let mut fabric = Fabric::without_receivers();
        fabric.families = vec![family];
        for (name, client, interpret) in [
            ("client", true, false),
            ("client, on", true, true),
            ("eBGP, off", false, false),
        ] {
            fabric.join(name, client, interpret, true, Paths::Best, false, None);
        }
        // The first tables hold only what this speaker originates itself.
        drain_route_chunks(&mut fabric.manager);
        for receiver in &mut fabric.receivers {
            while receiver.rx.try_recv().is_ok() {}
        }
        for from_client in [true, false, true] {
            fabric
                .manager
                .handle_update(tagged_route(family, from_client));
            drain_route_chunks(&mut fabric.manager);
            for receiver in &mut fabric.receivers {
                let (mut announced, mut withdrawn) = (0, 0);
                while let Ok(update) = receiver.rx.try_recv() {
                    announced += update.vpn_announce.len()
                        + update.labeled_announce.len()
                        + update.rtc_announce.len()
                        + update.bgpls_announce.len()
                        + update.evpn_announce.len()
                        + update.flowspec_announce.len();
                    withdrawn += update.vpn_withdraw.len()
                        + update.labeled_withdraw.len()
                        + update.rtc_withdraw.len()
                        + update.bgpls_withdraw.len()
                        + update.evpn_withdraw.len()
                        + update.flowspec_withdraw.len();
                }
                let expected = match (receiver.relays, from_client) {
                    (true, true) => (1, 0),
                    (true, false) => (0, 1),
                    (false, _) => (0, 0),
                };
                assert_eq!(
                    (announced, withdrawn),
                    expected,
                    "{family:?}: {}",
                    receiver.name
                );
            }
        }
    }
}

/// A route injected here with `NO_ADVERTISE` stays here.
#[test]
fn an_injected_no_advertise_route_stays_local() {
    let mut fabric = Fabric::new();
    let mut injected = route(0, 0, 100, Tag::OtherPeer);
    injected.peer = crate::manager::helpers::LOCAL_PEER;
    injected.origin_type = crate::route::RouteOrigin::Local;
    let (reply, _answer) = oneshot::channel();
    fabric.manager.handle_update(RibUpdate::InjectRoute {
        route: injected,
        reply,
    });
    fabric.settle();
    assert!(fabric.manager.loc_rib.get(&prefix(0)).is_some());
    assert!(fabric.receivers.iter().all(|r| r.sent.is_empty()));
    assert_eq!(fabric.stop("client"), "no_advertise_suppressed");
}

/// Export policy changes, for one client or a group at once, and a new
/// session with another setting or role, between random route changes. Runs
/// the real actor, so deferred and paged work completes as in the daemon.
#[expect(clippy::too_many_lines, reason = "one history of mixed changes")]
#[tokio::test(start_paused = true)]
async fn policy_and_setting_changes_follow_the_same_rule() {
    use crate::update::{ExportPolicyCohortOutcome, PeerExportPolicyReplacement};
    let chain = |variant: u8| match variant {
        0 => None,
        1 => Some(community_chain((65_000 << 16) | 7)),
        2 => Some(community_chain((65_000 << 16) | 8)),
        _ => Some(community_chain(COMMUNITY_NO_ADVERTISE)),
    };
    let (mut clean, mut fallback) = (0, 0);
    let (mut sent_tagged, mut withheld_tagged) = (0, 0);
    for seed in 1..=12_u64 {
        let mut fabric = Fabric::without_receivers();
        for name in ["g0", "g1", "g2", "g3"] {
            fabric.join(name, true, false, true, Paths::Best, true, chain(1));
        }
        for name in ["p0", "p1"] {
            fabric.join(name, true, false, true, Paths::FirstPermitted, true, None);
        }
        fabric.join("a0", true, false, true, Paths::All, false, None);
        fabric.join("e0", false, false, true, Paths::Best, true, chain(1));
        let Fabric {
            mut manager,
            mut receivers,
            mut table,
            ..
        } = fabric;
        let (tx, rx) = mpsc::channel(64);
        manager.rx = rx;
        let actor = tokio::spawn(manager.run());
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut below = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            u8::try_from((state >> 32) % n).unwrap()
        };
        for step in 0..150 {
            match below(6) {
                0 => {
                    let i = usize::from(below(8));
                    let variant = below(4);
                    let (reply, response) = oneshot::channel();
                    tx.send(RibUpdate::ReplacePeerExportPolicy {
                        peer: receivers[i].peer,
                        expected_registration: None,
                        export_policy: chain(variant),
                        reply,
                    })
                    .await
                    .unwrap();
                    response.await.unwrap().unwrap();
                    receivers[i].adds = variant == 3;
                }
                1 => {
                    let variant = below(4);
                    let peers: Vec<_> = receivers[..4].iter().map(|r| r.peer).collect();
                    let replacements = || -> Vec<_> {
                        peers
                            .iter()
                            .map(|&peer| PeerExportPolicyReplacement {
                                original_registration: None,
                                peer,
                                export_policy: chain(variant),
                            })
                            .collect()
                    };
                    let (reply, response) = oneshot::channel();
                    tx.send(RibUpdate::ReplacePeerExportPolicies {
                        preparation: None,
                        replacements: replacements(),
                        reply,
                    })
                    .await
                    .unwrap();
                    if matches!(
                        response.await.unwrap().unwrap(),
                        ExportPolicyCohortOutcome::Committed
                    ) {
                        clean += 1;
                    } else {
                        fallback += 1;
                        for replacement in replacements() {
                            let (reply, response) = oneshot::channel();
                            tx.send(RibUpdate::ReplacePeerExportPolicy {
                                peer: replacement.peer,
                                expected_registration: None,
                                export_policy: replacement.export_policy,
                                reply,
                            })
                            .await
                            .unwrap();
                            response.await.unwrap().unwrap();
                        }
                    }
                    for receiver in &mut receivers[..4] {
                        receiver.adds = variant == 3;
                    }
                }
                2 => {
                    let i = usize::from(below(8));
                    let (role, interpret) =
                        [(true, false), (true, true), (false, false)][usize::from(below(3))];
                    let receiver = &mut receivers[i];
                    if receiver.paths == Paths::FirstPermitted && !role {
                        continue;
                    }
                    let peer = receiver.peer;
                    tx.send(RibUpdate::PeerDown {
                        peer,
                        session_id: 0,
                    })
                    .await
                    .unwrap();
                    tx.send(RibUpdate::SetPeerSourceContext {
                        peer,
                        session_id: 0,
                        context: Arc::new(crate::update::PeerSourceContext {
                            dampening_admission: None,
                            peer_interface: None,
                            accepted_dynamic_range: None,
                            route_server_client: role,
                            exact_export_families: vec![],
                        }),
                    })
                    .await
                    .unwrap();
                    let (out, rx) = mpsc::channel(256);
                    let mut up = test_peer_up(peer, 0, out);
                    let RibUpdate::PeerUp {
                        export_policy,
                        per_client_best,
                        interpret_rfc1997,
                        add_path_send_families,
                        ..
                    } = &mut up
                    else {
                        unreachable!()
                    };
                    let variant = below(4);
                    *export_policy = chain(variant);
                    *per_client_best = receiver.paths == Paths::FirstPermitted;
                    *interpret_rfc1997 = interpret;
                    if receiver.paths == Paths::All {
                        *add_path_send_families = add_path_limits(ipv4_sendable(), u32::MAX);
                    }
                    receiver.relays = role && !interpret;
                    receiver.adds = variant == 3;
                    receiver.rx = rx;
                    receiver.sent.clear();
                    tx.send(up).await.unwrap();
                }
                _ => {
                    let (p, s) = (below(PREFIXES.into()), below(SOURCES.into()));
                    let mut update = test_routes_received(source(s), vec![]);
                    let RibUpdate::RoutesReceived {
                        announced,
                        withdrawn,
                        ..
                    } = &mut update
                    else {
                        unreachable!()
                    };
                    if below(5) == 0 {
                        if table.remove(&(p, s)).is_some() {
                            withdrawn.push((prefix(p), 0));
                        }
                    } else {
                        let pref = 100 + u32::from(below(5)) * 10 + u32::from(s);
                        let tag = TAGS[usize::from(below(6))];
                        table.insert((p, s), (pref, tag));
                        announced.push(route(p, s, pref, tag));
                    }
                    tx.send(update).await.unwrap();
                }
            }
            for _ in 0..20 {
                tokio::time::advance(std::time::Duration::from_millis(100)).await;
                query_best_routes(&tx).await;
            }
            for receiver in &mut receivers {
                receiver.drain();
                for p in 0..PREFIXES {
                    let mut ranked: Vec<_> = (0..SOURCES)
                        .filter_map(|s| table.get(&(p, s)).map(|&(pref, tag)| (pref, s, tag)))
                        .collect();
                    ranked.sort_unstable_by_key(|&(pref, ..)| std::cmp::Reverse(pref));
                    let accepted = |&(_, s, tag): &(u32, u8, Tag)| {
                        receiver
                            .accepts(tag)
                            .then_some((source(s), tag == Tag::Client))
                    };
                    let expected: BTreeSet<(PeerId, bool)> = match receiver.paths {
                        Paths::Best => ranked.first().and_then(accepted).into_iter().collect(),
                        Paths::FirstPermitted => {
                            ranked.iter().find_map(accepted).into_iter().collect()
                        }
                        Paths::All => ranked.iter().filter_map(accepted).collect(),
                    };
                    let sent: BTreeSet<_> = receiver
                        .sent
                        .values()
                        .filter(|route| route.prefix == prefix(p))
                        .map(|route| {
                            let tagged = route.communities().contains(&COMMUNITY_NO_ADVERTISE);
                            (route.peer, tagged)
                        })
                        .collect();
                    assert_eq!(
                        sent, expected,
                        "seed {seed}, step {step}: {}, prefix {p}, {ranked:?}",
                        receiver.name
                    );
                    if ranked.first().is_some_and(|best| best.2 == Tag::Client) {
                        if sent.iter().any(|&(_, tagged)| tagged) {
                            sent_tagged += 1;
                        } else {
                            withheld_tagged += 1;
                        }
                    }
                }
            }
        }
        drop(tx);
        actor.abort();
    }
    assert!(clean > 0 && fallback > 0 && sent_tagged > 0 && withheld_tagged > 0);
}
