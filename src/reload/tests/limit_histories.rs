//! A route arrives or leaves at each step of a reload that changes an outbound
//! maximum, on both reload routes and with every answer of the peer manager.
//! The RIB must end as one that starts with the configuration in force and
//! receives the routes that are left.

use rustbgpd_api::peer_types::{PeerKey, PeerReconcileOutcome};
use rustbgpd_rib::{OutboundPrefixLimitFamilyState, PeerId, RibManager, RibUpdate};

use super::*;

const SOURCE: &str = "10.0.0.2";
const OBSERVER: &str = "10.0.0.3";
const PREFIXES: u16 = 3;
/// Shared, because building a registry takes longer than a history.
static METRICS: std::sync::LazyLock<BgpMetrics> = std::sync::LazyLock::new(BgpMetrics::new);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Manager {
    /// A changed password takes the sequential route.
    Sequential,
    Applied,
    Undone,
}

fn config(password: &str, limit: Option<u32>) -> Config {
    let limit = limit.map_or_else(String::new, |limit| {
        format!("max_prefixes_out_ipv6_unicast = {limit}\n")
    });
    let source = format!(
        "{}\n[[neighbors]]\naddress = \"{OBSERVER}\"\nremote_asn = 65001\n\
         md5_password = \"{password}\"\n{limit}",
        baseline_toml()
    );
    Config::load_toml_with_diagnostics(&source, "test config").unwrap()
}

/// The observer's maximum with its usage, and its advertised routes.
type Observed = (OutboundPrefixLimitFamilyState, usize);
/// What a fresh start ends with, by maximum and routes.
type Fresh = std::collections::HashMap<(Option<u32>, u16), Observed>;

struct Rib {
    tx: mpsc::Sender<RibUpdate>,
    _open: (
        mpsc::Sender<RibUpdate>,
        [mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>; 2],
    ),
}

impl Rib {
    async fn start(config: &Config, prefixes: u16) -> Self {
        let (tx, rx) = mpsc::channel(64);
        let (query_tx, query_rx) = mpsc::channel(1);
        tokio::spawn(RibManager::new(rx, query_rx, None, None, METRICS.clone()).run());
        apply_outbound_prefix_limits(&tx, config).await.unwrap();
        let peer = |address: &str| PeerId::from_addr(address.parse().unwrap());
        let sessions = [
            register_ipv6_rib_peer(&tx, peer(SOURCE), 65002, true).await,
            register_ipv6_rib_peer(&tx, peer(OBSERVER), 65001, false).await,
        ];
        announce_ipv6_blocks(&tx, SOURCE, 1..=prefixes).await;
        Self {
            tx,
            _open: (query_tx, sessions),
        }
    }

    async fn observed(&self) -> Observed {
        // Virtual time: long enough for the recovery an undone limit schedules.
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        let peer = PeerId::from_addr(OBSERVER.parse().unwrap());
        let (reply, state) = oneshot::channel();
        let query = RibUpdate::QueryPeerOutboundState { peer, reply };
        self.tx.send(query).await.unwrap();
        let mut rows = state.await.unwrap().outbound_prefix_limits;
        rows.retain(|row| row.family == "ipv6_unicast");
        let (reply, count) = oneshot::channel();
        let query = RibUpdate::QueryAdvertisedCount { peer, reply };
        self.tx.send(query).await.unwrap();
        (rows.remove(0), count.await.unwrap())
    }
}

/// One more route, or one fewer.
async fn change_routes(rib: &mpsc::Sender<RibUpdate>, arrives: bool) {
    if arrives {
        announce_ipv6_blocks(rib, SOURCE, PREFIXES + 1..=PREFIXES + 1).await;
        return;
    }
    let source: IpAddr = SOURCE.parse().unwrap();
    let last = std::net::Ipv6Addr::new(0x2001, 0xdb8, PREFIXES, 0, 0, 0, 0, 0);
    let prefix = rustbgpd_wire::Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(last, 48));
    rib.send(RibUpdate::RoutesReceived {
        peer: PeerId::from_addr(source),
        session_id: 0,
        announced: Vec::new(),
        withdrawn: vec![(prefix, 0)],
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .await
    .unwrap();
}

/// Forward the reload's commands, with the route change in front of number
/// `cut`. Returns whether that command came.
async fn relay(
    mut commands: mpsc::Receiver<RibUpdate>,
    rib: mpsc::Sender<RibUpdate>,
    cut: usize,
    arrives: bool,
) -> bool {
    let mut seen = 0;
    while let Some(command) = commands.recv().await {
        if seen == cut {
            change_routes(&rib, arrives).await;
        }
        seen += 1;
        rib.send(command).await.unwrap();
    }
    seen > cut
}

async fn accept_sequential(mut commands: mpsc::Receiver<PeerManagerCommand>) {
    while let Some(command) = commands.recv().await {
        match command {
            PeerManagerCommand::ReconcilePeers { changed, reply, .. } => {
                let effects = changed
                    .into_iter()
                    .map(|row| {
                        PeerReconcileEffect::Replaced(PeerKey::new(
                            row.address,
                            row.interface,
                            None,
                        ))
                    })
                    .collect();
                let _ = reply.send(PeerReconcileOutcome {
                    effects,
                    ..PeerReconcileOutcome::default()
                });
            }
            other => panic!("unexpected command {}", cmd_tag(&other)),
        }
    }
}

async fn history(
    manager: Manager,
    limits: (Option<u32>, Option<u32>),
    (old, next): (&Config, &Config),
    (cut, arrives): (usize, bool),
    fresh: &mut Fresh,
) -> bool {
    let case = format!("{manager:?} {limits:?}, route arrives {arrives} at {cut}");
    let sequential = manager == Manager::Sequential;
    let rib = Rib::start(old, PREFIXES).await;
    let (tx, commands) = mpsc::channel(8);
    let relay = tokio::spawn(relay(commands, rib.tx.clone(), cut, arrives));
    let (peers, commands) = mpsc::channel(8);
    tokio::spawn(accept_sequential(commands));
    let answer = match manager {
        Manager::Undone => GenerationReply::FullyCompensated("undone"),
        Manager::Sequential | Manager::Applied => GenerationReply::Applied,
    };
    let (internal, _generation) = spawn_generation_mock(vec![answer], None);
    let outcome = reload_config_with_tcp_ao(
        SighupReloadPlan {
            running_cluster_id: None,
            baseline_runtime: old.clone(),
            desired: AcceptedConfigSnapshot::from_config_for_test(next.clone()),
            honor_redrive: HonorRedrive::default(),
        },
        None,
        None,
        &peers,
        (!sequential).then_some(&internal),
        Some(&tx),
        None,
        None,
        None,
        None,
    )
    .await;
    drop(tx);
    let reached = relay.await.unwrap();
    if !reached {
        change_routes(&rib.tx, arrives).await;
    }

    // The maximum is checked twice, by the first two commands. A lowering
    // below what the observer has at either one is refused.
    let left = if arrives { PREFIXES + 1 } else { PREFIXES - 1 };
    let fits = [0, 1].into_iter().all(|check| {
        let routes = u32::from(if reached && cut <= check {
            left
        } else {
            PREFIXES
        });
        let advertised = limits.0.map_or(routes, |old| routes.min(old));
        limits.1.is_none_or(|next| advertised <= next)
    });
    let applies = fits && matches!(manager, Manager::Sequential | Manager::Applied);
    let (in_force, limit) = if applies {
        (next, limits.1)
    } else {
        (old, limits.0)
    };
    match outcome {
        SighupReloadOutcome::Acknowledged(authority) => {
            let complete = matches!(authority.completion, SighupCompletion::Complete);
            assert_eq!(complete, applies, "{case}");
            assert_eq!(
                authority.runtime.outbound_prefix_limits(),
                in_force.outbound_prefix_limits(),
                "{case}"
            );
        }
        outcome => assert!(
            !applies && matches!(outcome, SighupReloadOutcome::CleanNoEffect(_)),
            "{case}: {outcome:?}"
        ),
    }
    if let std::collections::hash_map::Entry::Vacant(entry) = fresh.entry((limit, left)) {
        entry.insert(Rib::start(in_force, left).await.observed().await);
    }
    assert_eq!(rib.observed().await, fresh[&(limit, left)], "{case}");
    reached
}

#[tokio::test(start_paused = true)]
async fn a_route_change_during_a_limit_reload_ends_like_a_fresh_start() {
    let (mut fresh, mut during) = (Fresh::new(), 0);
    for limits in [
        (None, Some(2)),
        (None, Some(3)),
        (Some(3), Some(5)),
        (Some(4), Some(3)),
    ] {
        let old = config("old", limits.0);
        for (manager, password, commands) in [
            (Manager::Sequential, "next", 2),
            (Manager::Applied, "old", 3),
            (Manager::Undone, "old", 3),
        ] {
            let next = config(password, limits.1);
            // The last cut is after the reload.
            for cut in 0..=commands {
                for arrives in [true, false] {
                    let change = (cut, arrives);
                    let reached = history(manager, limits, (&old, &next), change, &mut fresh);
                    during += usize::from(Box::pin(reached).await);
                }
            }
        }
    }
    assert!(during > 50, "the changes land during a reload: {during}");
}
