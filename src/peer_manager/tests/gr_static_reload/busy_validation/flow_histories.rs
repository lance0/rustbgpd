//! Random orders of reloads, some undone, with route changes, validation
//! changes, injections and reconnects between two `FlowSpec` neighbors. No
//! `FlowSpec` route is kept for a local evaluation, so an import change has to
//! ask the source again and an export change has to go through the table.
//! After every step the received, selected and advertised rules are compared
//! with a model that judges each rule by the policy and the tables in force.
use super::histories::{Say, Speech, peer};
use super::*;
use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::ReloadGenerationOutcome;
use crate::test_support::{ReloadRandom as Random, reload_histories};
use rustbgpd_rib::{FlowSpecKey, FlowSpecRoute};
use rustbgpd_wire::{
    AsPath, AsPathSegment, FlowSpecComponent, FlowSpecPrefix, FlowSpecRule, Ipv6Prefix,
    Ipv6PrefixOffset, MpReachNlri, MpUnreachNlri, NumericMatch, Origin, PathAttribute,
};

const SINK: IpAddr = OBSERVER;
/// The source announces the first five rules; the last one is injected.
const RULES: usize = 6;
const INJECTED: usize = 5;
const CHAINS: [&str; 4] = ["permit", "deny-first", "deny-v6", "rpki"];

/// Four rules match a destination prefix, which policies and validation see.
fn destination(rule: usize) -> Option<Prefix> {
    let octet = u8::try_from(rule).unwrap();
    match rule {
        0 | 1 | INJECTED => Some(Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::new(198, 51, 100 + octet, 0),
            24,
        ))),
        3 => Some(Prefix::V6(Ipv6Prefix::new(
            "2001:db8:3::".parse().unwrap(),
            48,
        ))),
        _ => None,
    }
}

fn afi(rule: usize) -> Afi {
    if matches!(rule, 3 | 4) {
        Afi::Ipv6
    } else {
        Afi::Ipv4
    }
}

fn nlri(rule: usize) -> FlowSpecRule {
    let component = match destination(rule) {
        Some(Prefix::V4(prefix)) => {
            FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(prefix))
        }
        Some(Prefix::V6(prefix)) => {
            FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V6(Ipv6PrefixOffset {
                prefix,
                offset: 0,
            }))
        }
        None => FlowSpecComponent::IpProtocol(vec![NumericMatch {
            end_of_list: true,
            and_bit: false,
            lt: false,
            gt: false,
            eq: true,
            value: 6,
        }]),
    };
    FlowSpecRule {
        components: vec![component],
    }
}

fn update(attributes: &[PathAttribute]) -> Message {
    let mode = Ipv4UnicastMode::Body;
    Message::Update(UpdateMessage::build(
        &[],
        &[],
        attributes,
        true,
        false,
        mode,
    ))
}

fn announce(rule: usize) -> Message {
    update(&[
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![SOURCE_ASN])],
        }),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            safi: Safi::FlowSpec,
            flowspec_announced: vec![nlri(rule)],
            ..MpReachNlri::unicast(afi(rule), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), vec![])
        })),
    ])
}

/// Without a rule this is the End-of-RIB of the family.
fn unreach(afi: Afi, rule: Option<usize>) -> Message {
    update(&[PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
        afi,
        safi: Safi::FlowSpec,
        withdrawn: vec![],
        flowspec_withdrawn: rule.map(nlri).into_iter().collect(),
        evpn_withdrawn: vec![],
        bgpls_withdrawn: vec![],
        vpn_withdrawn: vec![],
        labeled_withdrawn: vec![],
        rtc_withdrawn: vec![],
        vpn_flowspec_withdrawn: vec![],
    }))])
}

const SPEECH: Speech = Speech {
    announce,
    withdraw: |rule| unreach(afi(rule), Some(rule)),
    family: |rule| (afi(rule), Safi::FlowSpec),
    end: || vec![unreach(Afi::Ipv4, None), unreach(Afi::Ipv6, None)],
};

fn open(asn: u32) -> OpenMessage {
    let mut open = graceful_open(asn);
    open.capabilities = [Afi::Ipv4, Afi::Ipv6]
        .map(|afi| Capability::MultiProtocol {
            afi,
            safi: Safi::FlowSpec,
        })
        .to_vec();
    open.capabilities
        .extend([Capability::FourOctetAs { asn }, Capability::RouteRefresh]);
    open
}

/// The import chain of the source and the export chain of the sink.
#[derive(Clone, Copy, Debug)]
struct Chains {
    import: usize,
    export: usize,
}

/// `fails` adds a neighbor whose start is refused.
fn config(chains: Chains, fails: bool) -> Config {
    let added = if fails {
        "[[neighbors]]\naddress = \"127.0.0.90\"\nremote_asn = 65090\n"
    } else {
        ""
    };
    load_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy.definitions.permit]
default_action = "permit"
[policy.definitions.deny-first]
default_action = "permit"
[[policy.definitions.deny-first.statements]]
action = "deny"
prefix = "198.51.100.0/24"
[policy.definitions.deny-v6]
default_action = "permit"
[[policy.definitions.deny-v6.statements]]
action = "deny"
prefix = "2001:db8:3::/48"
[policy.definitions.rpki]
default_action = "permit"
[[policy.definitions.rpki.statements]]
action = "deny"
match_rpki_validation = "invalid"
[peer_groups.edge]
families = ["ipv4_flowspec", "ipv6_flowspec"]
import_policy_chain = ["permit"]
export_policy_chain = ["permit"]
[[neighbors]]
address = "{SOURCE}"
remote_asn = {SOURCE_ASN}
peer_group = "edge"
import_policy_chain = ["{}"]
[[neighbors]]
address = "{SINK}"
remote_asn = {OBSERVER_ASN}
peer_group = "edge"
export_policy_chain = ["{}"]
{added}"#,
        CHAINS[chains.import], CHAINS[chains.export]
    ))
}

/// The rules received from the source, selected, and advertised to the sink.
type Rules = [BTreeSet<usize>; 3];

struct Side {
    mgr: PeerManager,
    rib: mpsc::Sender<RibUpdate>,
    rib_task: tokio::task::JoinHandle<()>,
    tables: tokio::sync::watch::Sender<ValidationSnapshot>,
    source: mpsc::UnboundedSender<Say>,
    _sink: mpsc::UnboundedSender<Say>,
    chains: Chains,
    announced: BTreeSet<usize>,
    injected: bool,
    /// The announced rules whose destination has the wrong origin.
    invalid: BTreeSet<usize>,
}

async fn connect(
    mgr: &mut PeerManager,
    address: IpAddr,
    asn: u32,
    announced: BTreeSet<usize>,
) -> mpsc::UnboundedSender<Say> {
    let (stream, _) = Box::pin(establish_peer_with(mgr, address, open(asn))).await;
    let (say, said) = mpsc::unbounded_channel();
    tokio::spawn(peer(SPEECH, stream, announced, said, Arc::default()));
    say
}

impl Side {
    async fn new(chains: Chains) -> Self {
        let config = config(chains, false);
        let (mut mgr, rib, rib_task) = manager_with_rib_for(config.clone());
        let (tables, validation) = tokio::sync::watch::channel(ValidationSnapshot::default());
        mgr.validation_rx = Some(validation);
        for resolved in config.resolved_neighbors().unwrap() {
            let peer = PeerManager::peer_manager_config_from_resolved(resolved, false);
            Box::pin(mgr.add_peer(peer)).await.unwrap();
        }
        let announced: BTreeSet<usize> = (0..INJECTED).collect();
        let sink = connect(&mut mgr, SINK, OBSERVER_ASN, BTreeSet::new()).await;
        let source = connect(&mut mgr, SOURCE, SOURCE_ASN, announced.clone()).await;
        Self {
            mgr,
            rib,
            rib_task,
            tables,
            source,
            _sink: sink,
            chains,
            announced,
            injected: false,
            invalid: BTreeSet::new(),
        }
    }

    fn expected(&self) -> Rules {
        let allows = |chain: usize, rule: usize| match CHAINS[chain] {
            "deny-first" => rule != 0,
            "deny-v6" => rule != 3,
            "rpki" => !self.invalid.contains(&rule),
            _ => true,
        };
        let import = |rule: &usize| allows(self.chains.import, *rule);
        let received: BTreeSet<_> = self.announced.iter().copied().filter(import).collect();
        let mut selected = received.clone();
        selected.extend(self.injected.then_some(INJECTED));
        let export = |rule: &usize| allows(self.chains.export, *rule);
        let advertised = selected.iter().copied().filter(export).collect();
        [received, selected, advertised]
    }

    async fn ask<T>(&self, query: impl FnOnce(oneshot::Sender<T>) -> RibUpdate) -> T {
        let (reply, answer) = oneshot::channel();
        self.rib.send(query(reply)).await.unwrap();
        answer.await.unwrap()
    }

    async fn rules(&self) -> Rules {
        let peer = self.mgr.rib_peer_of(&key(SOURCE));
        let received = self
            .ask(|reply| RibUpdate::QueryReceivedFlowSpecRoutes {
                peer,
                filter: None,
                reply,
            })
            .await
            .routes;
        let selected = self
            .ask(|reply| RibUpdate::QueryFlowSpecRoutes {
                filter: None,
                reply,
            })
            .await
            .routes;
        let peer = self.mgr.rib_peer_of(&key(SINK));
        let advertised = self
            .ask(|reply| RibUpdate::QueryAdvertisedFlowSpecRoutes {
                peer,
                filter: None,
                reply,
            })
            .await
            .routes;
        let identify = |route: &FlowSpecRoute| {
            (0..RULES)
                .find(|&rule| afi(rule) == route.afi && nlri(rule) == route.rule)
                .unwrap()
        };
        [
            received.iter().map(|row| identify(&row.route)).collect(),
            selected.iter().map(identify).collect(),
            advertised.iter().map(identify).collect(),
        ]
    }

    async fn settles(&self, case: &str) {
        let want = self.expected();
        let mut got = Rules::default();
        let settled = tokio::time::timeout(Duration::from_secs(10), async {
            let mut same = 0;
            while same < 3 {
                got = self.rules().await;
                same = if got == want { same + 1 } else { 0 };
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        assert!(settled.is_ok(), "{case}: got {got:?}, want {want:?}");
    }

    fn toggle_route(&mut self, rule: usize) {
        let said = if self.announced.remove(&rule) {
            Say::Withdraw(rule)
        } else {
            self.announced.insert(rule);
            Say::Announce(rule)
        };
        self.source.send(said).unwrap();
    }

    async fn toggle_injection(&mut self) {
        let (afi, rule) = (afi(INJECTED), nlri(INJECTED));
        let done = if self.injected {
            self.ask(|reply| RibUpdate::WithdrawFlowSpec {
                key: FlowSpecKey {
                    afi,
                    rd: None,
                    rule,
                },
                allow_missing: false,
                owner: String::new(),
                override_owner: false,
                reply,
            })
            .await
            .is_ok()
        } else {
            let route = FlowSpecRoute {
                rule,
                afi,
                rd: None,
                peer: PeerId::LOCAL,
                attributes: rustbgpd_rib::AttrSet::new(vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath { segments: vec![] }),
                ]),
                received_at: std::time::Instant::now(),
                origin_type: rustbgpd_rib::RouteOrigin::Local,
                peer_router_id: Ipv4Addr::UNSPECIFIED,
                is_stale: false,
                is_llgr_stale: false,
                path_id: 0,
                received_as_path: None,
            };
            self.ask(|reply| RibUpdate::InjectFlowSpec { route, reply })
                .await
                .is_ok()
        };
        assert!(done);
        self.injected = !self.injected;
    }

    async fn change_tables(&mut self, random: &mut Random) {
        self.invalid = [0, 1, 3]
            .into_iter()
            .filter(|_| random.chance(50))
            .collect();
        let vrps = self.invalid.iter().map(|&rule| {
            let (prefix, prefix_len) = match destination(rule).unwrap() {
                Prefix::V4(prefix) => (IpAddr::V4(prefix.addr), prefix.len),
                Prefix::V6(prefix) => (IpAddr::V6(prefix.addr), prefix.len),
            };
            VrpEntry {
                prefix,
                prefix_len,
                max_len: prefix_len,
                origin_asn: 65099,
            }
        });
        let vrps = Arc::new(VrpTable::new(vrps.collect()));
        self.tables
            .send_replace(ValidationSnapshot::new(Some(vrps), None));
        self.mgr
            .soft_reset_import_validation_dependents(rustbgpd_transport::ValidationDelta::Rpki(
                None,
            ))
            .await
            .unwrap();
    }

    async fn reconnect(&mut self) {
        let old = self.mgr.peers[&key(SOURCE)].session_id();
        self.source.send(Say::Close).unwrap();
        await_back_to_idle(&mut self.mgr, old).await;
        let announced = self.announced.clone();
        self.source = connect(&mut self.mgr, SOURCE, SOURCE_ASN, announced).await;
    }

    async fn reload(&mut self, chains: Chains, fails: bool) {
        let candidate = config(chains, fails);
        let actions = plan_reload_peer_actions(&self.mgr.current_config, &candidate).unwrap();
        self.mgr.fail_next_peer_start = fails;
        let datasets = PreparedDatasetGeneration::default();
        let outcome =
            Box::pin((self.mgr).apply_reload_generation(candidate, actions, datasets)).await;
        match outcome {
            ReloadGenerationOutcome::Applied(_) if !fails => self.chains = chains,
            ReloadGenerationOutcome::FullyCompensated(_) if fails => {}
            other => panic!("{other:?}"),
        }
    }
}

async fn history(seed: u64) {
    let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let chains = |random: &mut Random| Chains {
        import: random.below(CHAINS.len()),
        export: random.below(CHAINS.len() - 1),
    };
    let mut side = Side::new(chains(&mut random)).await;
    let mut log = vec![format!("starts with {:?}", side.chains)];
    side.settles(&format!("seed {seed} {log:?}")).await;
    for step in 0..8 {
        // Every other step is a reload, with a route change on either side
        // that the source may send while the reload runs.
        log.push(if step % 2 == 0 {
            let (next, fails) = (chains(&mut random), random.chance(40));
            let rules = [(); 2].map(|()| random.chance(50).then(|| random.below(INJECTED)));
            if let Some(rule) = rules[0] {
                side.toggle_route(rule);
            }
            side.reload(next, fails).await;
            if let Some(rule) = rules[1] {
                side.toggle_route(rule);
            }
            format!("reload {next:?} fails {fails} around routes {rules:?}")
        } else {
            match random.below(3) {
                0 => {
                    side.toggle_injection().await;
                    "injection".to_owned()
                }
                1 => {
                    side.change_tables(&mut random).await;
                    format!("invalid {:?}", side.invalid)
                }
                _ => {
                    side.reconnect().await;
                    "reconnect".to_owned()
                }
            }
        });
        side.settles(&format!("seed {seed} {log:#?}")).await;
    }
    side.rib_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_any_time_flowspec_histories() {
    for seed in 1..=reload_histories(6) {
        Box::pin(history(seed)).await;
    }
}
