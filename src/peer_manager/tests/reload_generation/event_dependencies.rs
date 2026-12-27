use super::*;
use crate::peer_manager::policy::definition_work;

const BASE: &str = "[global]\nasn=65001\nrouter_id='10.0.0.1'\nlisten_port=179\n[global.telemetry]\nlog_format='json'\n";

#[tokio::test]
async fn generation_counts_detached_deleted_and_new_dependencies() {
    let config = |old| {
        let (policy, set, action, last) = if old {
            ("retired", "old-set", "permit", 3)
        } else {
            ("new", "new-set", "deny", 4)
        };
        load_test_config(&format!(
            r#"{BASE}
[policy]
import_chain = ["{policy}"]
[policy.neighbor_sets.{set}]
remote_asns = [65002]
[policy.definitions.{policy}]
[[policy.definitions.{policy}.statements]]
action = "deny"
match_neighbor_set = "{set}"
[policy.definitions.shared]
default_action = "{action}"
[policy.definitions.unused]
default_action = "{action}"
[peer_groups.edge]
export_policy_chain = ["shared", "{policy}"]
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "edge"
[[neighbors]]
address = "10.0.0.{last}"
remote_asn = 65002
"#
        ))
    };
    let mut harness = GenerationHarness::new(&config(true));
    let mut events = harness.mgr.policy_events_tx.subscribe();
    let result = harness.apply(&config(false)).await;
    assert!(
        matches!(result, ReloadGenerationOutcome::Applied(_)),
        "{result:?}"
    );
    let mut counts = BTreeMap::new();
    while let Ok(event) = events.try_recv() {
        counts.insert(event.target.clone(), event.affected_peer_count);
    }
    for name in ["retired", "old-set", "new", "new-set"] {
        assert_eq!(counts[name], 2, "{name}: {counts:?}");
    }
    assert_eq!(counts["shared"], 1);
    assert_eq!(counts["unused"], 0);
    harness.shutdown().await;
}

async fn reload_counts(
    harness: &mut GenerationHarness,
    candidate: &Config,
) -> BTreeMap<String, usize> {
    let mut events = harness.mgr.policy_events_tx.subscribe();
    let result = harness.apply(candidate).await;
    assert!(
        matches!(result, ReloadGenerationOutcome::Applied(_)),
        "{result:?}"
    );
    let mut counts = BTreeMap::new();
    while let Ok(event) = events.try_recv() {
        counts.insert(event.target.clone(), event.affected_peer_count);
    }
    counts
}

/// A range member has no neighbor record. One that keeps its session counts
/// through its group in both generations, and one that a new static neighbor
/// replaces still counts for the policy its group gave it.
#[tokio::test]
async fn range_members_count_through_their_accepting_group() {
    let config = |policy: &str, neighbor: &str| {
        load_test_config(&format!(
            "{BASE}[policy.definitions.{policy}]\ndefault_action='permit'\n\
             [peer_groups.edge]\nexport_policy_chain=['{policy}']\n\
             [[dynamic_neighbors]]\nprefix='10.9.0.0/24'\npeer_group='edge'\nremote_asn=65030\n\
             {neighbor}"
        ))
    };
    let mut harness = GenerationHarness::new(&config("retired", ""));
    for address in ["10.9.0.2", "10.9.0.3"] {
        harness.add_dynamic(address, "edge", true);
    }
    let candidate = config(
        "new",
        "[[neighbors]]\naddress='10.9.0.3'\nremote_asn=65030\nimport_policy_chain=['new']\n",
    );
    let counts = reload_counts(&mut harness, &candidate).await;
    assert_eq!(counts["retired"], 2, "{counts:?}");
    assert_eq!(counts["new"], 2, "{counts:?}");
    harness.shutdown().await;
}

/// The session of a deleted interface-only neighbor ends after the commit,
/// but the neighbor is removed all the same.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_deleted_ports_bound_neighbor_counts_as_removed() {
    let config = |port: &str| {
        load_test_config(&format!(
            "{BASE}{port}[[neighbors]]\naddress='10.0.0.2'\nremote_asn=65002\n"
        ))
    };
    let prior = config(
        "[policy]\nimport_chain=['every']\n\
         [policy.definitions.every]\ndefault_action='permit'\n\
         [policy.definitions.port]\ndefault_action='permit'\n\
         [[neighbors]]\ninterface='swp1'\nremote_asn=65003\nexport_policy_chain=['port']\n",
    );
    let GenerationHarness { mgr, counters, rib } = GenerationHarness::new(&prior);
    let (mgr, _channels) = Box::pin(super::super::unnumbered::attach_bound_port(mgr)).await;
    let mut harness = GenerationHarness { mgr, counters, rib };
    harness.add_bound_interface_only("swp1", "fe80::2", 7);
    let next = config("[policy.definitions.every]\ndefault_action='deny'\n");
    let counts = reload_counts(&mut harness, &next).await;
    assert_eq!(counts["every"], 2, "{counts:?}");
    assert_eq!(counts["port"], 1, "{counts:?}");
    assert_eq!(counts["global"], 1, "{counts:?}");
    harness.shutdown().await;
}

fn roster(size: u32) -> (PeerManager, BTreeSet<PeerKey>) {
    let mut mgr = test_peer_manager();
    let mut peers = BTreeSet::new();
    for i in 1..=size {
        let addr = IpAddr::V4(Ipv4Addr::from(0x0a01_0000 + i));
        insert_test_managed_peer(&mut mgr, addr, closed_peer_handle(), false);
        peers.insert(key(addr));
    }
    (mgr, peers)
}

fn policy_events(config: &Config) -> Vec<ConfigEvent> {
    config
        .policy
        .definitions
        .keys()
        .map(|name| ConfigEvent::SetPolicy {
            name: name.clone(),
            definition: crate::policy_admin::named_policy_from_config(config, name).unwrap(),
            ack: None,
        })
        .collect()
}

#[tokio::test]
async fn shared_chain_work_tracks_inputs_not_the_neighbor_policy_product() {
    let (mut mgr, peers) = roster(1000);
    let mut next = load_test_config(&format!(
        "{BASE}[policy.definitions.p0]\ndefault_action='permit'\n[peer_groups.edge]\n"
    ));
    let definition = next.policy.definitions["p0"].clone();
    for i in 0..1000 {
        next.policy
            .definitions
            .insert(format!("p{i}"), definition.clone());
    }
    next.policy.import_chain = next.policy.definitions.keys().cloned().collect();
    next.peer_groups
        .get_mut("edge")
        .unwrap()
        .export_policy_chain = next.policy.import_chain.clone();
    for peer in &peers {
        let mut n = config_neighbor(peer.address, 65002);
        n.peer_group = Some("edge".into());
        next.neighbors.push(n);
    }
    let mut prior = next.clone();
    for p in prior.policy.definitions.values_mut() {
        p.default_action = "deny".into();
    }
    let events = policy_events(&next);
    mgr.current_config = next;
    definition_work::begin();
    let counts =
        mgr.reload_event_counts(&prior, &events, &peers, &BTreeSet::new(), &BTreeMap::new());
    let work = definition_work::take();
    assert_eq!(counts, vec![1000; 1000]);
    // 1k targets, 4k index inserts/lookups and 4k chain entries. Marking an
    // event for a neighbor is one array write and is not counted.
    assert!(work <= 9_000, "{work} dependency visits");
    eprintln!("1000 peers x 1000 policies: {work} dependency visits");
}

struct Draw(u64);

impl Draw {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap() % n
    }

    fn chain(&mut self) -> Vec<String> {
        (0..self.below(4))
            .map(|_| format!("p{}", self.below(6)))
            .collect()
    }

    fn config(&mut self, base: &Config, peers: &BTreeSet<PeerKey>) -> Config {
        let mut c = base.clone();
        c.policy.import_chain = self.chain();
        c.policy.export_chain = self.chain();
        for i in 0..6 {
            let mut p = base.policy.definitions["p0"].clone();
            p.statements[0].match_neighbor_set = Some(format!("s{}", self.below(2)));
            c.policy.definitions.insert(format!("p{i}"), p);
        }
        for g in ["left", "right"] {
            let group = c.peer_groups.entry(g.into()).or_default();
            group.import_policy_chain = self.chain();
            group.export_policy_chain = self.chain();
        }
        for peer in peers {
            let mut n = config_neighbor(peer.address, 65002);
            n.peer_group = [None, Some("left".into()), Some("right".into())][self.below(3)].clone();
            if self.below(5) == 0 {
                n.import_policy
                    .clone_from(&c.policy.definitions["p0"].statements);
            } else if self.below(2) == 0 {
                n.import_policy_chain = self.chain();
            }
            if self.below(2) == 0 {
                n.export_policy_chain = self.chain();
            }
            c.neighbors.push(n);
        }
        c
    }
}

#[tokio::test]
async fn reload_dependencies_match_resolved_chains_across_random_configs() {
    let base = load_test_config(&format!(
        "{BASE}
[policy.neighbor_sets.s0]
remote_asns=[65010]
[policy.neighbor_sets.s1]
remote_asns=[65011]
[policy.definitions.p0]
[[policy.definitions.p0.statements]]
action='deny'
match_neighbor_set='s0'
"
    ));
    let (mut mgr, peers) = roster(12);
    let mut draw = Draw(1729);
    for case in 0..400 {
        let prior = draw.config(&base, &peers);
        let next = draw.config(&base, &peers);
        // Independent oracle: fully resolve each direction. The two sets
        // have distinct ASN contents, so no source lookup is necessary.
        let mut users = BTreeMap::<String, BTreeSet<String>>::new();
        for config in [&prior, &next] {
            for n in &config.neighbors {
                let chains = config.effective_policy_for_neighbor(n, true).unwrap();
                for chain in [chains.import, chains.export].into_iter().flatten() {
                    for member in chain.policies {
                        if let Some(name) = member.name {
                            users.entry(name).or_default().insert(n.address.clone());
                        }
                        for entry in member.policy.entries {
                            if let Some(set) = entry.match_neighbor_set {
                                let name = format!("s{}", set.remote_asns[0] - 65010);
                                users.entry(name).or_default().insert(n.address.clone());
                            }
                        }
                    }
                }
            }
        }
        let mut events = policy_events(&next);
        events.extend(
            next.policy
                .neighbor_sets
                .keys()
                .map(|name| ConfigEvent::SetNeighborSet {
                    name: name.clone(),
                    definition: crate::policy_admin::named_neighbor_set_from_config(&next, name)
                        .unwrap(),
                    ack: None,
                }),
        );
        mgr.current_config = next;
        let counts =
            mgr.reload_event_counts(&prior, &events, &peers, &BTreeSet::new(), &BTreeMap::new());
        for (event, count) in events.iter().zip(counts) {
            let (ConfigEvent::SetPolicy { name, .. } | ConfigEvent::SetNeighborSet { name, .. }) =
                event
            else {
                unreachable!()
            };
            assert_eq!(
                count,
                users.get(name).map_or(0, BTreeSet::len),
                "case {case}: {name}"
            );
        }
    }
}
