//! The offline import check against the session it stands for: the same bytes
//! go to a live session over TCP and to [`OfflineImport`], and the resulting
//! routes, reasons and attributes must be equal.

use super::*;
use crate::{ImportDecisionKey, OfflineImport, OfflineUpdate, RejectedRouteEntry};
use rustbgpd_telemetry::reason_labels::ImportRejectReason;
use rustbgpd_wire::BgpRole;
use std::collections::{BTreeMap, BTreeSet};

const EBGP_PATH: &[u8] = &[0x40, 2, 6, 2, 1, 0, 0, 0xfd, 0xea];
const ORIGIN: &[u8] = &[0x40, 1, 1, 0];
const NEXT_HOP: &[u8] = &[0x40, 3, 4, 10, 0, 0, 2];

/// An UPDATE with these path attributes, announcing 198.51.100.`host`/32.
fn update(attrs: &[&[u8]], host: Option<u8>) -> Vec<u8> {
    let attrs = attrs.concat();
    let nlri = host.map_or(Vec::new(), |host| vec![32, 198, 51, 100, host]);
    let len = u16::try_from(23 + attrs.len() + nlri.len()).unwrap();
    let attr_len = u16::try_from(attrs.len()).unwrap();
    [
        &[0xff; 16][..],
        &len.to_be_bytes(),
        &[2, 0, 0],
        &attr_len.to_be_bytes(),
        &attrs,
        &nlri,
    ]
    .concat()
}

const LARGEST_ROUTES: u32 = 13_097;

/// The largest extended message, 65,535 octets of accepted /32 routes.
fn largest_update() -> Vec<u8> {
    let filler: &[u8] = &[0xc0, 200, 4, 1, 2, 3, 4];
    let mut message = update(&[ORIGIN, EBGP_PATH, NEXT_HOP, filler], None);
    for route in 0..LARGEST_ROUTES {
        message.push(32);
        message.extend((0xac10_0000 + route).to_be_bytes());
    }
    assert_eq!(message.len(), usize::from(u16::MAX));
    message[16..18].copy_from_slice(&u16::MAX.to_be_bytes());
    message
}

fn withdraw(host: u8) -> Vec<u8> {
    let mut message = update(&[], None);
    message[17] = 28;
    message.truncate(19);
    message.extend([0, 5, 32, 198, 51, 100, host, 0, 0]);
    message
}

/// The policy rejects routes tagged 65002:666 and sets a local preference on
/// the rest, so attributes differ from the wire.
fn policy() -> PolicyChain {
    let file = rustbgpd_policy::rpol::RpolFile::parse(
        "policy member-import {
           term drop-tagged { if route.communities has 65002:666 { reject } }
           term rest { set local-pref 150 accept }
         }",
    )
    .expect("clean rpol");
    let mut store = rustbgpd_policy::sets::SetStore::new();
    let compiled = file.compile_policy("member-import", &[], &mut store);
    PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
        "member-import".to_string(),
        Arc::new(compiled.expect("compiled policy")),
    )])
}

/// A route server's member, AS 65002 at 10.0.0.2.
fn member() -> TransportConfig {
    let mut peer = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    peer.local_role = Some(BgpRole::RouteServer);
    let mut config = TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());
    config.next_hop_ownership_strict_peer = true;
    config
}

/// A route reflector's client in AS 65001 at 10.0.0.2.
fn client() -> TransportConfig {
    let mut peer = PeerConfig::new(65001, 65001, Ipv4Addr::new(10, 0, 0, 1));
    peer.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let mut config = TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());
    config.route_reflector_client = true;
    config.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 77));
    config
}

fn member_updates() -> Vec<Vec<u8>> {
    let tagged: &[u8] = &[0xc0, 8, 4, 0xfd, 0xea, 0x02, 0x9a];
    let good = |host| update(&[ORIGIN, EBGP_PATH, NEXT_HOP], Some(host));
    let filtered = |host| update(&[ORIGIN, EBGP_PATH, NEXT_HOP, tagged], Some(host));
    let mut v6 = vec![0x80, 14, 28, 0, 2, 1, 16];
    v6.extend("2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
    v6.extend([0, 48, 0x20, 0x01, 0x0d, 0xb8, 1, 0]);
    v6[2] = u8::try_from(v6.len() - 3).unwrap();
    let looped: &[u8] = &[0x40, 2, 10, 2, 2, 0, 0, 0xfd, 0xea, 0, 0, 0xfd, 0xe9];
    vec![
        good(1),
        filtered(2),
        // AS path loop, foreign next hop, malformed ORIGIN, OTC leak,
        // malformed OTC, unknown transitive attribute, foreign IPv6 next hop.
        update(&[ORIGIN, looped, NEXT_HOP], Some(3)),
        update(&[ORIGIN, EBGP_PATH, &[0x40, 3, 4, 10, 0, 0, 99]], Some(4)),
        update(&[&[0x40, 1, 1, 9], EBGP_PATH, NEXT_HOP], Some(5)),
        update(
            &[
                ORIGIN,
                EBGP_PATH,
                NEXT_HOP,
                &[0xc0, 35, 4, 0, 0, 0xfd, 0xea],
            ],
            Some(6),
        ),
        update(
            &[ORIGIN, EBGP_PATH, NEXT_HOP, &[0xc0, 35, 3, 0, 0, 1]],
            Some(7),
        ),
        update(
            &[ORIGIN, EBGP_PATH, NEXT_HOP, &[0xc0, 200, 2, 0xde, 0xad]],
            Some(8),
        ),
        update(&[ORIGIN, EBGP_PATH, &v6], None),
        // The messages after this one must still be judged.
        largest_update(),
        // Later state wins: replaced both ways, and withdrawn both ways.
        good(9),
        filtered(9),
        filtered(10),
        good(10),
        good(11),
        withdraw(11),
        filtered(12),
        withdraw(12),
    ]
}

fn client_updates() -> Vec<Vec<u8>> {
    let local_pref: &[u8] = &[0x40, 5, 4, 0, 0, 0, 100];
    let originator: &[u8] = &[0x80, 9, 4, 10, 0, 0, 9];
    let route = |cluster: u8, host| {
        update(
            &[
                ORIGIN,
                &[0x40, 2, 0],
                NEXT_HOP,
                local_pref,
                originator,
                &[0x80, 10, 4, 10, 0, 0, cluster],
            ],
            Some(host),
        )
    };
    vec![route(77, 1), route(78, 2)]
}

/// Route identity to verdict: `accept` with the final attributes, or the
/// reason and detail.
type Routes = BTreeMap<String, String>;

fn routes(
    to_rib: impl IntoIterator<Item = RibUpdate>,
    rejections: Vec<(ImportDecisionKey, RejectedRouteEntry)>,
) -> Routes {
    let mut out = Routes::new();
    for update in to_rib {
        let update = match update {
            RibUpdate::SessionRoutes { routes, .. } => *routes,
            other => other,
        };
        if let RibUpdate::RoutesReceived {
            announced,
            withdrawn,
            ..
        } = update
        {
            for (prefix, path_id) in withdrawn {
                out.remove(&format!("{prefix} {path_id}"));
            }
            for route in announced {
                out.insert(
                    format!("{} {}", route.prefix, route.path_id),
                    format!("accept {} {:?}", route.next_hop, route.attributes),
                );
            }
        }
    }
    for (key, mut entry) in rejections {
        let detail = entry.take_rendered_reason_detail();
        let old = out.insert(
            format!("{} {}", key.prefix, key.path_id),
            format!("{} {detail} {:?}", entry.reason.as_str(), entry.next_hop),
        );
        assert_eq!(old, None, "both accepted and rejected");
    }
    out
}

/// The daemon's session on a real connection. `last` must end the session.
async fn live(config: TransportConfig, updates: &[Vec<u8>], last: &[u8]) -> (Routes, String) {
    let remote_asn = config.peer.remote_asn;
    let families = config.peer.families.clone();
    let (commands, commands_rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(1024);
    let mut session = PeerSession::new(
        config,
        BgpMetrics::new(),
        commands_rx,
        rib_tx,
        Some(policy()),
        None,
        None,
        None,
        None,
        false,
    );
    let (ours, mut peer) = connected_stream_pair().await;
    session.test_install_stream(ours);
    session.drive_fsm(Event::ManualStart).await;
    let task = tokio::spawn(async move { session.run().await });
    let mut capabilities: Vec<_> = families
        .into_iter()
        .map(|(afi, safi)| Capability::MultiProtocol { afi, safi })
        .collect();
    capabilities.push(Capability::FourOctetAs { asn: remote_asn });
    let open = Message::Open(rustbgpd_wire::OpenMessage {
        version: 4,
        my_as: u16::try_from(remote_asn).unwrap(),
        hold_time: 90,
        bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
        capabilities,
    });
    let open = rustbgpd_wire::encode_message(&open).unwrap();
    let keepalive = rustbgpd_wire::encode_message(&Message::Keepalive).unwrap();
    peer.write_all(&[&open[..], &keepalive, &updates.concat()].concat())
        .await
        .unwrap();
    loop {
        let (reply, state) = oneshot::channel();
        (commands.send(PeerCommand::QueryState { reply }).await).unwrap();
        if state.await.unwrap().updates_received == updates.len() as u64 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let (reply, rejections) = oneshot::channel();
    commands
        .send(PeerCommand::ListRejectedRoutes {
            after: None,
            page_size: None,
            reply,
        })
        .await
        .unwrap();
    let rejections = rejections.await.unwrap().entries;
    let to_rib = std::iter::from_fn(|| rib_rx.try_recv().ok());
    let routes = routes(to_rib, rejections);

    peer.write_all(last).await.unwrap();
    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).await.unwrap();
    let mut wire = Bytes::from(wire);
    let mut end = String::new();
    while !wire.is_empty() {
        let len = usize::from(u16::from_be_bytes([wire[16], wire[17]]));
        let mut frame = wire.split_to(len);
        if let Message::Notification(sent) =
            rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        {
            end = rustbgpd_wire::notification::description(sent.code, sent.subcode).to_owned();
        }
    }
    task.abort();
    (routes, end)
}

fn harness(config: TransportConfig) -> OfflineImport {
    OfflineImport::new(config, Some(policy()), BgpMetrics::new()).unwrap()
}

async fn offline(config: TransportConfig, updates: &[Vec<u8>], last: &[u8]) -> (Routes, String) {
    let asn = config.peer.remote_asn;
    let mut harness = harness(config);
    for message in updates {
        assert_eq!(
            harness.update(asn, true, false, message).await,
            OfflineUpdate::Processed
        );
    }
    let routes = routes(std::mem::take(&mut harness.to_rib), harness.rejections());
    assert_eq!(routes.len(), harness.accepted() + harness.rejected());
    // Every route is accounted for, whatever the verdict.
    assert_eq!(harness.misplaced_routes() + harness.ignored_routes(), 0);
    let OfflineUpdate::Reset(end) = harness.update(asn, true, false, last).await else {
        panic!("the last UPDATE must end the session");
    };
    assert_eq!((harness.accepted(), harness.rejected()), (0, 0));
    (routes, end)
}

/// Every import verdict, and the end of the session, must agree. A new reason
/// needs a row here, so a new check cannot stay uncompared.
#[tokio::test]
async fn offline_import_judges_every_update_as_a_live_session_does() {
    // MP_REACH_NLRI with a prefix length of 200 resets either session.
    let mut bad = vec![0x80, 14, 24, 0, 2, 1, 16];
    bad.extend("2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
    bad.extend([0, 200, 0x20, 0x01]);
    let last = update(&[&bad, ORIGIN, EBGP_PATH], None);
    let mut reasons = BTreeSet::new();
    let mut accepted = 0;
    for (config, updates) in [(member(), member_updates()), (client(), client_updates())] {
        let (live, live_end) = tokio::time::timeout(
            Duration::from_secs(60),
            live(config.clone(), &updates, &last),
        )
        .await
        .expect("live session finished");
        let (offline, offline_end) = offline(config, &updates, &last).await;
        let differing: Vec<_> = live
            .iter()
            .filter(|(route, verdict)| offline.get(*route) != Some(*verdict))
            .chain(
                offline
                    .iter()
                    .filter(|(route, _)| !live.contains_key(*route)),
            )
            .take(10)
            .collect();
        assert!(differing.is_empty(), "{differing:#?}");
        assert!(!live_end.is_empty() && offline_end.contains(&live_end));
        for verdict in live.values() {
            match verdict.split(' ').next().unwrap() {
                "accept" => accepted += 1,
                reason => {
                    reasons.insert(reason.to_owned());
                }
            }
        }
    }
    // Good, unknown attribute, replaced, reflected.
    assert_eq!(accepted, 4 + LARGEST_ROUTES);
    let all: BTreeSet<_> = ImportRejectReason::ALL
        .iter()
        .map(|reason| reason.as_str().to_owned())
        .collect();
    assert_eq!(reasons, all, "one row per reject reason");
}

/// The daemon keeps the last 1,024 rejections; the check must count them all.
#[tokio::test]
async fn offline_import_keeps_every_rejection_until_the_session_ends() {
    let mut harness = harness(member());
    let foreign: &[u8] = &[0x40, 3, 4, 10, 0, 0, 99];
    for host in 0..3000u16 {
        let mut message = update(&[ORIGIN, EBGP_PATH, foreign], Some(0));
        let at = message.len() - 2;
        message[at..].copy_from_slice(&host.to_be_bytes());
        harness.update(65002, true, false, &message).await;
    }
    assert_eq!((harness.accepted(), harness.rejected()), (0, 3000));
    // No count of rejections may evict one: the caller's limit must see all.
    assert_eq!(harness.reject_capacity(), usize::MAX);
    harness.end_session();
    harness.end_session();
    assert_eq!(harness.session_ends(), 1);
    assert_eq!((harness.accepted(), harness.rejected()), (0, 0));
    let good = update(&[ORIGIN, EBGP_PATH, NEXT_HOP], Some(1));
    harness.update(65002, true, false, &good).await;
    assert_eq!((harness.accepted(), harness.rejected()), (1, 0));
}

/// The message encoding comes from the recording, not from the config.
#[tokio::test]
async fn offline_import_follows_the_recorded_encoding() {
    let mut harness = harness(member());
    // Two paths for one prefix, with path IDs 1 and 2.
    let mut paths = update(&[ORIGIN, EBGP_PATH, NEXT_HOP], None);
    paths.extend([0, 0, 0, 1, 32, 198, 51, 100, 1]);
    paths.extend([0, 0, 0, 2, 32, 198, 51, 100, 1]);
    paths[17] = u8::try_from(paths.len()).unwrap();
    harness.update(65002, true, true, &paths).await;
    assert_eq!((harness.accepted(), harness.rejected()), (2, 0));
    // 2-byte AS numbers can only come from another session.
    let two_byte: &[u8] = &[0x40, 2, 4, 2, 1, 0xfd, 0xea];
    let message = update(&[ORIGIN, two_byte, NEXT_HOP], Some(1));
    harness.update(65002, false, false, &message).await;
    assert_eq!((harness.accepted(), harness.rejected()), (1, 0));
}

#[tokio::test]
async fn offline_import_reports_what_it_cannot_judge() {
    // The session would be refused.
    let good = update(&[ORIGIN, EBGP_PATH, NEXT_HOP], Some(1));
    assert_eq!(
        harness(member()).update(65003, true, false, &good).await,
        OfflineUpdate::Refused("Bad Peer AS".to_owned())
    );
    // The family is not configured.
    let mut config = member();
    config.peer.families = vec![(Afi::Ipv6, Safi::Unicast), (Afi::L2Vpn, Safi::Evpn)];
    config.peer.required_families = vec![(Afi::L2Vpn, Safi::Evpn)];
    let mut harness = harness(config.clone());
    assert_eq!(
        harness.update(65002, true, false, &good).await,
        OfflineUpdate::Processed
    );
    assert_eq!((harness.accepted(), harness.rejected()), (0, 0));
    assert_eq!(
        (harness.ignored_routes(), harness.misplaced_routes()),
        (1, 0)
    );
    // No unicast family at all.
    config.peer.families = vec![(Afi::L2Vpn, Safi::Evpn)];
    assert!(OfflineImport::new(config, None, BgpMetrics::new()).is_none());
}

/// One address with another AS is another session, as in two recordings
/// joined into one file: nothing of the first may stay or be reused.
#[tokio::test]
async fn offline_import_starts_over_when_the_peer_as_changes() {
    let good = update(&[ORIGIN, EBGP_PATH, NEXT_HOP], Some(1));
    let other_path: &[u8] = &[0x40, 2, 6, 2, 1, 0, 0, 0xfd, 0xeb];
    let other = update(&[ORIGIN, other_path, NEXT_HOP], Some(2));

    let mut fixed = harness(member());
    fixed.update(65002, true, false, &good).await;
    assert_eq!(
        fixed.update(65003, true, false, &other).await,
        OfflineUpdate::Refused("Bad Peer AS".to_owned())
    );
    assert_eq!((fixed.accepted(), fixed.rejected()), (0, 0));
    assert_eq!(fixed.session_ends(), 1);

    let mut config = member();
    config.peer.remote_asn_external = true;
    let mut external = harness(config);
    external.update(65002, true, false, &good).await;
    external.update(65003, true, false, &other).await;
    assert_eq!((external.accepted(), external.rejected()), (1, 0));
}

/// The result comes from the recording, not from how fast it is read: a day
/// between any two messages changes nothing, also inside a route refresh.
#[tokio::test(start_paused = true)]
async fn offline_import_does_not_depend_on_playback_speed() {
    let marker = |subtype| [&[0xff; 16][..], &[0, 23, 5, 0, 1, subtype, 1]].concat();
    let good = |host| update(&[ORIGIN, EBGP_PATH, NEXT_HOP], Some(host));
    let foreign = |host| {
        update(
            &[ORIGIN, EBGP_PATH, &[0x40, 3, 4, 10, 0, 0, 99]],
            Some(host),
        )
    };
    let mut outcomes = Vec::new();
    for delay in [Duration::ZERO, Duration::from_hours(24)] {
        let mut harness = harness(member());
        let mut steps = Vec::new();
        for message in [
            good(1),
            foreign(2),
            marker(1),
            good(3),
            foreign(4),
            marker(2),
        ] {
            tokio::time::advance(delay).await;
            let outcome = if message[18] == 5 {
                harness.refresh_marker(65002, &message).await
            } else {
                harness.update(65002, true, false, &message).await
            };
            assert_eq!(outcome, OfflineUpdate::Processed);
            steps.push((
                harness.accepted(),
                harness.rejected(),
                harness.refresh_open(),
            ));
        }
        for message in member_updates() {
            tokio::time::advance(delay).await;
            harness.update(65002, true, false, &message).await;
        }
        let rejections = harness.rejections();
        outcomes.push((
            steps,
            routes(std::mem::take(&mut harness.to_rib), rejections),
        ));
    }
    let [(steps, verdicts), (slow_steps, slow_verdicts)] = outcomes.as_slice() else {
        unreachable!("two delays");
    };
    assert_eq!(steps[4], (2, 2, true), "nothing is removed before the end");
    assert_eq!(steps[5], (1, 1, false));
    assert_eq!(steps, slow_steps);
    assert!(verdicts == slow_verdicts, "a verdict depends on the delay");
}
