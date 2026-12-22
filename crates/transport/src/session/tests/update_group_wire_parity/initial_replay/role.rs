//! A client whose session has a BGP Role gets its first table in pages. Each
//! page must put the same bytes on its socket as the one-turn table does.
use super::*;
use rustbgpd_rib::manager::BenchReplayEvent;

/// The value on routes that reach the RIB with the attribute already set.
const TAGGED: u32 = 65_099;
/// Changed routes: fewer than the replay's repair log holds, and more.
const FEW: u16 = 300;
const OVERFLOW: u16 = 6_000;
/// Routes whose attributes end just below and above the message ceiling.
const LARGE: u16 = 24;

#[derive(Clone, Copy, Debug)]
struct Client {
    role: Option<BgpRole>,
    per_client_best: bool,
    extended: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    None,
    /// Routes change, lose or gain the attribute, and leave behind the page.
    Churn(u16),
    /// The session ends behind its first page and a new one takes over.
    Flap,
}

fn sourced(source: Ipv4Addr, key: Ipv4Prefix, asn: u32, pref: u32, tagged: bool) -> Route {
    let mut route = make_sourced_route(source, key, asn);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(pref));
        if tagged {
            attrs.push(PathAttribute::OnlyToCustomer(TAGGED));
        }
    });
    route
}

fn large(index: u16) -> Ipv4Prefix {
    prefix(ROUTES + 10_000 + index)
}

fn seeds(extended: bool) -> Vec<Route> {
    // One community is four octets, so the attribute's seven octets push
    // some of these over a ceiling that they fit under without it.
    let communities = if extended { 16_355 } else { 1_000 };
    let large = (0..LARGE).map(|i| {
        let mut route = make_sourced_route(A, large(i), 65021);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![
                0xfde8_0001;
                communities + usize::from(i)
            ]));
        });
        route
    });
    (0..ROUTES)
        .map(|i| sourced(A, prefix(i), 65021, 100, i % 2 == 1))
        .chain(
            (0..ROUTES)
                .step_by(3)
                .map(|i| sourced(C, prefix(i), 65031, 50, i % 4 == 0)),
        )
        .chain(large)
        .collect()
}

async fn churn(tx: &mpsc::Sender<RibUpdate>, changed: u16) {
    let mut announced = Vec::new();
    let mut withdrawn = Vec::new();
    let mut own = Vec::new();
    for i in 0..changed {
        let key = prefix(i);
        match i % 4 {
            0 => announced.push(sourced(A, key, 65021, 100, true)),
            1 => announced.push(sourced(A, key, 65021, 100, false)),
            2 => withdrawn.push((Prefix::V4(key), 0)),
            // The client's own route wins, with and without the attribute.
            _ => own.push(sourced(MEMBER, key, 65010, 300, i % 8 == 3)),
        }
    }
    for i in 0..changed / 4 {
        announced.push(sourced(A, prefix(ROUTES + i), 65022, 100, i % 2 == 0));
    }
    update_source(tx, announced, withdrawn).await;
    tx.send(unicast_update(MEMBER, own, vec![])).await.unwrap();
    let key = Prefix::V4(prefix(3));
    let winner = winners(tx, vec![key]).await[0].clone().unwrap();
    assert_eq!(winner.peer, PeerId::from_addr(IpAddr::V4(MEMBER)));
}

const MEMBER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

fn session(tx: &mpsc::Sender<RibUpdate>, client: Client, families: &[(Afi, Safi)]) -> PeerSession {
    session_at(MEMBER, tx, client, families)
}

fn session_at(
    address: Ipv4Addr,
    tx: &mpsc::Sender<RibUpdate>,
    client: Client,
    families: &[(Afi, Safi)],
) -> PeerSession {
    let mut config = initial_dump_config(None);
    config.remote_addr.set_ip(IpAddr::V4(address));
    config.peer.families = families.to_vec();
    config.peer.local_role = client.role;
    config.route_server_client = true;
    config.per_client_best = client.per_client_best;
    let (_, commands) = mpsc::channel(1);
    PeerSession::new(
        config,
        BgpMetrics::new(),
        commands,
        tx.clone(),
        None,
        None,
        None,
        None,
        None,
        false,
    )
}

/// Everything the client's socket carried, and how many envelopes held routes
/// up to its End-of-RIB.
async fn receive(client: Client, paced: bool, event: Event) -> (WireTrace, usize) {
    let (tx, rx) = mpsc::channel(32);
    let (_queries, queries) = mpsc::channel(1);
    let (observe, mut events) = mpsc::unbounded_channel();
    let mut manager = rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new())
        .with_bench_initial_replay_observer(move |_, _, event| observe.send(event).unwrap());
    manager.bench_seed_loc_rib(seeds(client.extended));
    let actor = tokio::spawn(manager.run());
    let mut families = vec![UNICAST];
    if !paced {
        // A mixed-SAFI group retains the synchronous unicast replay.
        families.push((Afi::Ipv4, Safi::MplsVpn));
    }
    let mut member = session(&tx, client, &families);
    let mut wire = open_member(&mut member, &families, client.extended).await;
    if event == Event::Flap {
        let page = member.outbound_rx.recv().await.expect("first page");
        assert!(!page.announce.is_empty());
        churn(&tx, FEW).await;
        tx.send(RibUpdate::PeerDown {
            peer: PeerId::from_addr(IpAddr::V4(MEMBER)),
            session_id: 0,
        })
        .await
        .unwrap();
        drop(page);
        member = session(&tx, client, &families);
        wire = open_member(&mut member, &families, client.extended).await;
    }
    let reader = tokio::spawn(read_until_fence(wire, Vec::new()));
    let (mut pages, mut ends, mut changed) = (0, 0, false);
    while ends < families.len() {
        let update = member.outbound_rx.recv().await.expect("live writer");
        if !update.announce.is_empty() {
            pages += 1;
            if let Event::Churn(count) = event
                && !std::mem::replace(&mut changed, true)
            {
                // The page is still held, so the replay waits behind it.
                churn(&tx, count).await;
            }
        }
        ends += update.end_of_rib.len();
        member.test_drain_outbound(update).await;
    }
    let wire = finish_table(&tx, &mut member, reader).await;
    actor.abort();
    let _ = actor.await;
    let mut rewound = false;
    while let Ok(event) = events.try_recv() {
        assert!(!matches!(event, BenchReplayEvent::Dirty(_)), "{event:?}");
        rewound |= matches!(event, BenchReplayEvent::Reconciled(_));
    }
    assert_eq!(rewound, paced && event == Event::Churn(OVERFLOW));
    (wire, pages)
}

/// Send what is left behind End-of-RIB, then the route that stops `reader`.
async fn finish_table(
    tx: &mpsc::Sender<RibUpdate>,
    member: &mut PeerSession,
    reader: tokio::task::JoinHandle<WireTrace>,
) -> WireTrace {
    let _ = winners(tx, vec![Prefix::V4(prefix(0))]).await;
    while let Ok(update) = member.outbound_rx.try_recv() {
        member.test_drain_outbound(update).await;
    }
    let mut fence = empty_outbound_update();
    fence.exact_export_snapshot = Some(member.publish_export_profile());
    fence.announce = vec![make_sourced_route(
        A,
        Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 128), 25),
        65021,
    )]
    .into();
    fence.next_hop_override = vec![None].into();
    member.test_drain_outbound(fence).await;
    reader.await.unwrap()
}

/// The attribute's value on each route the client holds.
fn marks(wire: &WireTrace) -> BTreeMap<Key, Option<u32>> {
    wire.state
        .iter()
        .map(|(key, attrs)| {
            let mark = rustbgpd_wire::attribute::decode_path_attributes(&attrs.0, true, &[])
                .unwrap()
                .iter()
                .find_map(PathAttribute::only_to_customer);
            (key.clone(), mark)
        })
        .collect()
}

fn large_routes(wire: &WireTrace) -> usize {
    (0..LARGE)
        .filter(|&i| wire.state.contains_key(&wire_key(large(i))))
        .count()
}

async fn check(client: Client, event: Event) -> WireTrace {
    let (reference, turns) = Box::pin(receive(client, false, event)).await;
    let (candidate, pages) = Box::pin(receive(client, true, event)).await;
    let context = format!("{client:?} {event:?}");
    assert_eq!(turns, 1, "{context}: the reference sends its table at once");
    assert!(pages > 1, "{context}: the candidate must send pages");
    assert!(
        candidate.state == reference.state,
        "{context}: routes or attribute bytes differ"
    );
    assert_eq!(candidate.eors[&(1, 1)].len(), 1, "{context}");
    if event == Event::None {
        assert!(candidate.events == reference.events, "{context}");
        assert_terminal_ipv4_eor(&candidate);
    }
    for (key, mark) in marks(&candidate) {
        // Only the routes seeded or changed with the attribute keep its value.
        assert!(
            matches!(mark, Some(TAGGED | LOCAL_ASN)),
            "{context}: {key:?} has {mark:?}"
        );
    }
    candidate
}

const CLIENTS: [(BgpRole, bool); 4] = [
    (BgpRole::RouteServer, false),
    (BgpRole::RouteServer, true),
    (BgpRole::Provider, false),
    (BgpRole::Provider, true),
];

async fn check_all(event: Event) {
    tokio::time::timeout(Duration::from_secs(170), async {
        for (role, per_client_best) in CLIENTS {
            let client = Client {
                role: Some(role),
                per_client_best,
                extended: false,
            };
            let wire = check(client, event).await;
            let marks = marks(&wire);
            for value in [TAGGED, LOCAL_ASN] {
                assert!(marks.values().any(|mark| *mark == Some(value)));
            }
            // The client never hears its own route. Only per-client best
            // offers the path behind it.
            if matches!(event, Event::Churn(_)) {
                let behind = wire_key(prefix(3));
                assert_eq!(wire.state.contains_key(&behind), per_client_best);
            }
        }
    })
    .await
    .expect("every table to finish");
}

#[tokio::test]
async fn a_role_table_in_pages_matches_the_one_turn_table() {
    check_all(Event::None).await;
}

#[tokio::test]
async fn a_role_table_under_churn_matches_the_one_turn_table() {
    check_all(Event::Churn(FEW)).await;
}

#[tokio::test]
async fn a_role_table_that_overflows_its_log_matches_the_one_turn_table() {
    check_all(Event::Churn(OVERFLOW)).await;
}

#[tokio::test]
async fn a_role_client_that_flaps_gets_the_one_turn_table() {
    check_all(Event::Flap).await;
}

// The size check must count the attribute that the session adds. A route that
// fits only without it is withheld, under either message ceiling.
#[tokio::test]
async fn the_added_attribute_counts_toward_the_message_ceiling() {
    tokio::time::timeout(Duration::from_secs(90), async {
        for extended in [false, true] {
            let [plain, role] = [None, Some(BgpRole::RouteServer)].map(|role| Client {
                role,
                per_client_best: false,
                extended,
            });
            let (plain, _) = Box::pin(receive(plain, true, Event::None)).await;
            let role = check(role, Event::None).await;
            let (plain, role) = (large_routes(&plain), large_routes(&role));
            assert!(
                0 < role && role < plain && plain < usize::from(LARGE),
                "extended={extended}: {role} of {plain}"
            );
        }
    })
    .await
    .expect("every table to finish");
}

// Clients of one group share pages and the lengths measured for them. Each
// client's own ceiling still decides which routes it gets.
#[tokio::test]
async fn clients_with_different_ceilings_share_a_role_group() {
    let role = |extended| Client {
        role: Some(BgpRole::RouteServer),
        per_client_best: false,
        extended,
    };
    let clients = Box::pin(async {
        let (reference, _) = Box::pin(receive(role(false), false, Event::None)).await;
        for extended_first in [false, true] {
            let (tx, rx) = mpsc::channel(32);
            let (_queries, queries) = mpsc::channel(1);
            let mut manager =
                rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new());
            manager.bench_seed_loc_rib(seeds(false));
            let actor = tokio::spawn(manager.run());
            let mut joined = Vec::new();
            for (address, extended) in [
                (MEMBER, extended_first),
                (Ipv4Addr::new(10, 0, 0, 4), !extended_first),
            ] {
                let mut member = session_at(address, &tx, role(extended), &[UNICAST]);
                let wire = open_member(&mut member, &[UNICAST], extended).await;
                joined.push((extended, member, wire));
            }
            // Both replays are live before either client takes a page.
            let mut held = Vec::new();
            for (_, member, _) in &mut joined {
                held.push(member.outbound_rx.recv().await.expect("first page"));
            }
            for ((extended, mut member, wire), page) in joined.into_iter().zip(held) {
                assert_eq!(page.end_of_rib, []);
                let reader = tokio::spawn(read_until_fence(wire, Vec::new()));
                member.test_drain_outbound(page).await;
                loop {
                    let update = member.outbound_rx.recv().await.expect("live writer");
                    let ended = !update.end_of_rib.is_empty();
                    member.test_drain_outbound(update).await;
                    if ended {
                        break;
                    }
                }
                let mut wire = finish_table(&tx, &mut member, reader).await;
                assert!(marks(&wire).values().all(Option::is_some));
                if extended {
                    assert_eq!(large_routes(&wire), usize::from(LARGE));
                    let fits = |key: &Key| {
                        (0..LARGE).all(|i| *key != wire_key(large(i)))
                            || reference.state.contains_key(key)
                    };
                    wire.state.retain(|key, _| fits(key));
                }
                assert!(wire.state == reference.state, "extended={extended}");
            }
            actor.abort();
            let _ = actor.await;
        }
    });
    tokio::time::timeout(Duration::from_secs(90), clients)
        .await
        .expect("every table to finish");
}
