//! Members with and without an IPv6 address of their own: random events, with
//! each member's socket compared to what policy and its address allow.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    Keep,
    SelfAll,
    /// Next-hop self on the preferred path only.
    SelfPreferred,
}

const RULES: [Rule; 3] = [Rule::Keep, Rule::SelfAll, Rule::SelfPreferred];

impl Rule {
    fn chain(self) -> PolicyChain {
        let statement = |sets_self: bool, local_pref| {
            let mut statement = next_hop_statement(NextHopAction::Self_, None, None);
            statement.match_local_pref_ge = local_pref;
            if !sets_self {
                statement.modifications.set_next_hop = None;
            }
            statement
        };
        PolicyChain::new(vec![Policy {
            entries: vec![
                statement(self != Rule::Keep, Some(PREFERENCES[0])),
                statement(self == Rule::SelfAll, None),
            ],
            default_action: PolicyAction::Deny,
        }])
    }
}

/// `LOCAL_PREF` of the two sources' routes: the first source is preferred.
const PREFERENCES: [u32; 2] = [200, 100];

fn received(source: usize) -> Ipv6Addr {
    local_v6(100 + source)
}

fn v6_prefix(index: usize) -> Prefix {
    prefix(u32::try_from(index * 2 + 1).unwrap())
}

fn route_from(source: PeerId, index: usize, prefix: Prefix) -> Route {
    let mut route = make_v6_unicast_route(received(index));
    route.prefix = prefix;
    route.peer = source;
    route.peer_router_id = router_id(source);
    route.origin_type = RouteOrigin::Ibgp;
    AttrSet::edit(&mut route.attributes, |attributes| {
        attributes.push(PathAttribute::LocalPref(PREFERENCES[index]));
    });
    route
}

/// Which source holds each prefix.
type Held = BTreeMap<Prefix, [bool; 2]>;
/// Next hops per prefix, one for each path.
type Hops = BTreeMap<Prefix, BTreeSet<IpAddr>>;

/// A refused path leaves nothing in its place, except that Add-Path still
/// sends the other one.
fn allowed(held: &Held, mode: Mode, rule: Rule, address: Option<usize>) -> Hops {
    let hop = |source: usize| {
        if rule == Rule::SelfAll || (rule == Rule::SelfPreferred && source == 0) {
            address.map(local_v6)
        } else {
            Some(received(source))
        }
    };
    let paths = if mode == Mode::AddPath { 2 } else { 1 };
    held.iter()
        .map(|(&prefix, sources)| {
            let hops = (0..2)
                .filter(|&source| sources[source])
                .take(paths)
                .filter_map(hop)
                .map(IpAddr::V6)
                .collect::<BTreeSet<_>>();
            (prefix, hops)
        })
        .filter(|(_, hops)| !hops.is_empty())
        .collect()
}

struct Member {
    client: Client,
    address: Option<usize>,
    paths: BTreeMap<(Prefix, u32), IpAddr>,
    end_of_rib: bool,
}

impl Member {
    async fn drain(&mut self, mode: Mode) {
        let add_path: &[(Afi, Safi)] = match mode {
            Mode::AddPath => &[(Afi::Ipv6, Safi::Unicast)],
            _ => &[],
        };
        while let Ok(envelope) = self.client.exports.try_recv() {
            self.client.session.test_drain_outbound(envelope).await;
            self.client
                .session
                .enqueue_bulk(&Message::Keepalive)
                .unwrap();
            while let Message::Update(update) = tokio::time::timeout(
                Duration::from_secs(5),
                read_single_bgp_message(&mut self.client.socket),
            )
            .await
            .expect("wire read timed out")
            {
                for attribute in update.parse(true, false, add_path).unwrap().attributes {
                    match attribute {
                        PathAttribute::MpReachNlri(reach) => {
                            for row in &reach.announced {
                                self.paths.insert((row.prefix, row.path_id), reach.next_hop);
                            }
                        }
                        PathAttribute::MpUnreachNlri(unreach) => {
                            self.end_of_rib |= unreach.withdrawn.is_empty();
                            for row in &unreach.withdrawn {
                                self.paths.remove(&(row.prefix, row.path_id));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn hops(&self) -> Hops {
        let mut hops = Hops::new();
        for ((prefix, _), hop) in &self.paths {
            hops.entry(*prefix).or_default().insert(*hop);
        }
        hops
    }
}

impl Lab {
    async fn member(
        &self,
        kind: Kind,
        mode: Mode,
        index: usize,
        address: Option<usize>,
        rule: Rule,
    ) -> Member {
        let shape = MemberShape {
            local: 0,
            local_v6: address,
            extended_next_hop: false,
            rs_control: false,
            mode,
        };
        Member {
            client: self.client(kind, index, shape, &rule.chain()).await,
            address,
            paths: BTreeMap::new(),
            end_of_rib: false,
        }
    }

    /// The export decision for `prefix`, and the whole answer as text.
    async fn explain(&self, peer: PeerId, prefix: Prefix) -> (String, String) {
        for _ in 0..1000 {
            let (reply, response) = oneshot::channel();
            self.send(RibUpdate::ExplainAdvertisedRoute {
                peer,
                prefix,
                rd: None,
                labeled: false,
                source: None,
                reply,
            })
            .await;
            // Refused while the member's advertised state resynchronizes.
            if let Ok(answer) = response.await.unwrap() {
                return (format!("{:?}", answer.decision), format!("{answer:?}"));
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("{peer} did not finish resynchronizing");
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one random history: its events and the check after each step"
)]
async fn run(seed: u64, prefixes: usize) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    // Per-client best is for route-server clients only.
    let (kind, mode) = [
        (Kind::Reflector, Mode::Shared),
        (Kind::RouteServer, Mode::Shared),
        (Kind::RouteServer, Mode::PerClientBest),
        (Kind::Reflector, Mode::AddPath),
    ][usize::try_from(seed % 4).unwrap()];
    let random_address = |rng: &mut Rng| rng.one_in(2).then(|| rng.below(2));
    let sources = [200, 201].map(|host| PeerId::from_ipv4(Ipv4Addr::new(10, 0, 0, host)));
    let mut rule = RULES[rng.below(3)];
    let mut lab = Lab::start(kind, &[], &sources, &rule.chain()).await;
    let mut held = Held::new();
    let mut members = Vec::new();
    let count = 3 + rng.below(3);
    let peers: Vec<_> = (0..count).map(member).collect();
    // Some members join before the routes, the others after them.
    let early = rng.below(count);
    for index in 0..count {
        if index == early {
            for (index, &source) in sources.iter().enumerate() {
                let mut routes = Vec::new();
                for prefix in (0..prefixes).map(v6_prefix) {
                    if rng.below(3) > index {
                        held.entry(prefix).or_default()[index] = true;
                        routes.push(route_from(source, index, prefix));
                    }
                }
                lab.apply(&Op::Routes(Some(source), routes, vec![])).await;
            }
        }
        let address = random_address(&mut rng);
        members.push(lab.member(kind, mode, index, address, rule).await);
    }
    let mut trail = vec![format!(
        "seed {seed} {kind:?} {mode:?} {rule:?} early {early}"
    )];
    for step in 0..12 {
        for _ in 0..step.min(1 + rng.below(3)) {
            let index = rng.below(count);
            match rng.below(5) {
                0 | 1 => {
                    rule = RULES[rng.below(3)];
                    trail.push(format!("{rule:?}"));
                    if rng.one_in(2) {
                        lab.reload_shared(&peers, &rule.chain(), &[], &[]).await;
                    } else {
                        lab.reload_per_client(&peers, &rule.chain()).await;
                    }
                }
                2 => {
                    // What a live `local_ipv6_nexthop` edit does.
                    let address = random_address(&mut rng);
                    trail.push(format!("address of {index} {address:?}"));
                    members[index].address = address;
                    let session = &mut members[index].client.session;
                    session.config.local_ipv6_nexthop = address.map(local_v6);
                    session.publish_export_profile();
                    let (reply, response) = oneshot::channel();
                    lab.send(RibUpdate::RefreshPeerOutbound {
                        peer: peers[index],
                        reply,
                        done: None,
                    })
                    .await;
                    response.await.unwrap().unwrap();
                }
                3 => {
                    let address = random_address(&mut rng);
                    trail.push(format!("reconnect {index} {address:?}"));
                    lab.send(RibUpdate::PeerDown {
                        peer: peers[index],
                        session_id: 0,
                    })
                    .await;
                    members[index] = lab.member(kind, mode, index, address, rule).await;
                }
                _ => {
                    let source = rng.below(2);
                    let prefix = v6_prefix(rng.below(prefixes));
                    let sends = &mut held.entry(prefix).or_default()[source];
                    *sends = !*sends;
                    trail.push(format!("{prefix} from {source} {sends}"));
                    let route = route_from(sources[source], source, prefix);
                    let (announced, withdrawn) = if *sends {
                        (vec![route], vec![])
                    } else {
                        (vec![], vec![prefix])
                    };
                    lab.apply(&Op::Routes(Some(sources[source]), announced, withdrawn))
                        .await;
                }
            }
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        for (index, member) in members.iter_mut().enumerate() {
            let expected = allowed(&held, mode, rule, member.address);
            loop {
                lab.settle().await;
                member.drain(mode).await;
                if member.end_of_rib && member.hops() == expected {
                    break;
                }
                if tokio::time::Instant::now() > deadline {
                    assert_eq!(member.hops(), expected, "member {index}: {trail:?}");
                    panic!("member {index} got no End-of-RIB: {trail:?}");
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
        // The count and the explanation agree with the socket.
        for (index, member) in members.iter().enumerate() {
            assert_eq!(
                lab.advertised(peers[index]).await,
                member.paths.len(),
                "member {index} count: {trail:?}"
            );
            let prefix = v6_prefix(rng.below(prefixes));
            let paths = held
                .get(&prefix)
                .map_or(0, |sources| sources.iter().filter(|&&sends| sends).count());
            // With two paths, explain answers for one of them.
            if mode == Mode::AddPath || paths == 0 {
                continue;
            }
            let (decision, text) = lab.explain(peers[index], prefix).await;
            let sent = member.hops().contains_key(&prefix);
            let expected = if sent { "Advertise" } else { "Deny" };
            assert_eq!(decision, expected, "member {index}: {text} {trail:?}");
            assert_eq!(text.contains("exact_export_rejected"), !sent, "{text}");
        }
    }
    lab.manager.abort();
}

/// `ADDRESS_SEEDS=first:count` widens the search.
#[tokio::test]
async fn next_hop_self_follows_each_members_ipv6_address() {
    let (first, count) = std::env::var("ADDRESS_SEEDS").map_or((0, 24), |range| {
        let (first, count) = range.split_once(':').expect("first:count");
        (first.parse::<u64>().unwrap(), count.parse::<u64>().unwrap())
    });
    for seed in first..first + count {
        // Every mode also runs with a table sent in several parts.
        run(seed, if seed % 8 < 4 { 20 } else { 600 }).await;
    }
}
