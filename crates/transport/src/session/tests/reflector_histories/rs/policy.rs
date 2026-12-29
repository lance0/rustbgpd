//! Real import/export policy, dataset, and peer-group changes for member 4.
use super::*;
use crate::{CommandTicket, ImportPolicyInstall, PeerCommand};
use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
use rustbgpd_policy::rpol::RpolFile;
use rustbgpd_policy::sets::{AsnSet, PrefixSet, PrefixSetEntry, SetStore};
use rustbgpd_policy::{
    AsPathRegex, NamedPolicy, NeighborSetMatch, Policy, PolicyAction, PolicyChain, PolicyStatement,
};
use std::collections::{BTreeMap, BTreeSet};

/// Model-visible route policy: prerecorded import denials and per-member
/// export denials from the policy stage.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct State {
    rejected: BTreeSet<(u8, u8)>,
    export_source_denied: BTreeSet<(u8, u8)>,
    export_prefix_denied: BTreeMap<u8, BTreeSet<u8>>,
    export_asn_denied: BTreeMap<u8, BTreeSet<u8>>,
    export_group_denied: BTreeSet<(u8, u8)>,
}

impl State {
    /// Whether import policy accepts the route from `source` for `slot`.
    #[must_use]
    pub(super) fn accepts(&self, source: u8, slot: u8) -> bool {
        !self.rejected.contains(&(source, slot))
    }

    /// Whether member `id` may receive the route from `source` for `slot`.
    #[must_use]
    pub(super) fn allows(&self, source: u8, slot: u8, id: u8) -> bool {
        self.accepts(source, slot)
            && !self.export_source_denied.contains(&(source, id))
            && !self
                .export_prefix_denied
                .get(&id)
                .is_some_and(|slots| slots.contains(&slot))
            && !self
                .export_asn_denied
                .get(&id)
                .is_some_and(|sources| sources.contains(&source))
            && !self.export_group_denied.contains(&(source, id))
    }
}

fn statement(action: PolicyAction) -> PolicyStatement {
    retention_statement(None, action)
}

fn source1_regex() -> AsPathRegex {
    AsPathRegex::new(&format!("^{}", asn(1))).expect("source 1 AS path regex")
}

fn deny_prefix_chain(prefix: Prefix) -> PolicyChain {
    let mut entry = statement(PolicyAction::Deny);
    entry.prefix = Some(prefix);
    PolicyChain::new(vec![Policy {
        entries: vec![entry],
        default_action: PolicyAction::Permit,
    }])
}

fn deny_source1_chain() -> PolicyChain {
    let mut entry = statement(PolicyAction::Deny);
    entry.match_as_path = Some(source1_regex());
    PolicyChain::new(vec![Policy {
        entries: vec![entry],
        default_action: PolicyAction::Permit,
    }])
}

fn deny_source1_in_group_chain(group: &str) -> PolicyChain {
    let mut entry = statement(PolicyAction::Deny);
    entry.match_as_path = Some(source1_regex());
    entry.match_neighbor_set = Some(
        NeighborSetMatch {
            addresses: Vec::new(),
            remote_asns: Vec::new(),
            peer_groups: vec![group.to_string()],
        }
        .into(),
    );
    PolicyChain::new(vec![Policy {
        entries: vec![entry],
        default_action: PolicyAction::Permit,
    }])
}

fn prefix_data(slots: &[u8]) -> DatasetData {
    DatasetData::Prefix(PrefixSet::new(
        slots
            .iter()
            .map(|&slot| PrefixSetEntry::exact(prefix(slot))),
    ))
}

fn asn_data(sources: &[u8]) -> DatasetData {
    DatasetData::Asn(AsnSet::new(sources.iter().map(|&source| asn(source))))
}

fn dataset_export_chain(
    prefix_handle: &Arc<DatasetHandle>,
    asn_handle: &Arc<DatasetHandle>,
) -> PolicyChain {
    const SOURCE: &str = "\
dataset prefix-set hidden_prefixes
dataset asn-set hidden_asns
policy member_out {
    term hidden_prefix {
        if route.prefix in hidden_prefixes { reject }
    }
    term hidden_asn {
        if route.as-path.first in hidden_asns { reject }
    }
    term other { accept }
}";
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(prefix_handle));
    bindings.insert(Arc::clone(asn_handle));
    let compiled = RpolFile::parse(SOURCE)
        .expect("dataset policy parses")
        .compile_policy_bound("member_out", &[], &mut SetStore::new(), &bindings)
        .expect("dataset policy compiles")
        .expect("datasets bound");
    PolicyChain::from_named(vec![NamedPolicy::from_rpol(
        "member_out".into(),
        Arc::new(compiled),
    )])
}

impl Day {
    pub(super) async fn policies(&mut self) {
        let initial_import = self.w.peers[&1].session.import_policy.clone();
        let initial_import2 = self.w.peers[&2].session.import_policy.clone();
        let initial_export = self.w.peers[&4].session.export_policy.clone();
        let initial_group = self.w.peers[&4].session.config.peer_group.clone();
        self.input.policy = State::default();

        // Both sources negotiated basic refresh. Removing the winner first
        // also makes the second source's rejection visible on the wire.
        self.set_import_policy(1, Some(deny_prefix_chain(prefix(0))))
            .await;
        self.input.policy.rejected.insert((1, 0));
        self.resend_source(1).await;
        self.check("policy import source 1 reload").await;

        self.set_import_policy(2, Some(deny_prefix_chain(prefix(0))))
            .await;
        self.input.policy.rejected.insert((2, 0));
        self.resend_source(2).await;
        self.check("policy import forward reload").await;

        self.set_import_policy(2, initial_import2).await;
        self.input.policy.rejected.remove(&(2, 0));
        self.resend_source(2).await;
        self.check("policy import source 2 restore").await;

        self.set_import_policy(1, initial_import).await;
        self.input.policy.rejected.remove(&(1, 0));
        self.resend_source(1).await;
        self.check("policy import restore").await;

        // Real export policy reload: source 1 is hidden from member 4 only.
        self.set_export_policy(4, Some(deny_source1_chain())).await;
        self.input.policy.export_source_denied.insert((1, 4));
        self.check("policy export reload").await;

        self.set_export_policy(4, initial_export.clone()).await;
        self.input.policy.export_source_denied.clear();
        self.check("policy export restore").await;

        // Datasets: a prefix list and an AS set used by member 4's export
        // policy, refreshed in place through the live handle.
        let prefix_handle = Arc::new(DatasetHandle::new(
            "hidden_prefixes",
            DatasetKind::Prefix,
            prefix_data(&[0]),
        ));
        let asn_handle = Arc::new(DatasetHandle::new(
            "hidden_asns",
            DatasetKind::Asn,
            asn_data(&[1]),
        ));
        self.set_export_policy(4, Some(dataset_export_chain(&prefix_handle, &asn_handle)))
            .await;
        self.input
            .policy
            .export_prefix_denied
            .insert(4, BTreeSet::from([0_u8]));
        self.input
            .policy
            .export_asn_denied
            .insert(4, BTreeSet::from([1_u8]));
        self.check("policy datasets load").await;

        self.refresh_export_dataset(4, &prefix_handle, prefix_data(&[10]))
            .await;
        self.input
            .policy
            .export_prefix_denied
            .insert(4, BTreeSet::from([10_u8]));
        self.check("policy prefix dataset change").await;

        self.refresh_export_dataset(4, &asn_handle, asn_data(&[2]))
            .await;
        self.input
            .policy
            .export_asn_denied
            .insert(4, BTreeSet::from([2_u8]));
        self.check("policy asn dataset change").await;

        self.refresh_export_dataset(4, &asn_handle, asn_data(&[]))
            .await;
        self.input
            .policy
            .export_asn_denied
            .insert(4, BTreeSet::new());
        self.check("policy asn dataset clear").await;

        self.refresh_export_dataset(4, &prefix_handle, prefix_data(&[]))
            .await;
        self.input
            .policy
            .export_prefix_denied
            .insert(4, BTreeSet::new());
        self.check("policy prefix dataset clear").await;

        self.set_export_policy(4, initial_export.clone()).await;
        self.input.policy = State::default();
        self.check("policy datasets restore").await;

        // A live peer-group change moves member 4 into the group whose
        // policy statement hides source 1.
        self.set_member_group(4, Some("blocked".to_string())).await;
        self.set_export_policy(4, Some(deny_source1_in_group_chain("blocked")))
            .await;
        self.input.policy.export_group_denied.insert((1, 4));
        self.check("policy peer group hide").await;

        self.set_export_policy(4, initial_export).await;
        self.input.policy.export_group_denied.clear();
        self.set_member_group(4, initial_group).await;
        self.check("policy peer group restore").await;

        self.input.policy = State::default();
        self.check("policy restore").await;
    }

    pub(super) async fn set_export_policy(&mut self, id: u8, chain: Option<PolicyChain>) {
        let peer = {
            let session = &mut self.w.peers.get_mut(&id).unwrap().session;
            let (reply, accepted) = oneshot::channel();
            let _ = session
                .handle_command(PeerCommand::UpdateExportPolicy {
                    policy: chain.clone().map(Box::new),
                    ticket: CommandTicket::default(),
                    reply,
                })
                .await;
            accepted.await.unwrap().unwrap();
            session.flush_rib_backlog().await;
            session.rib_peer()
        };
        let (reply, done) = oneshot::channel();
        self.w
            .tx
            .send(RibUpdate::ReplacePeerExportPolicy {
                expected_registration: None,
                peer,
                export_policy: chain,
                reply,
            })
            .await
            .unwrap();
        done.await.unwrap().unwrap();
    }

    async fn set_import_policy(&mut self, id: u8, chain: Option<PolicyChain>) {
        let session = &mut self.w.peers.get_mut(&id).unwrap().session;
        let (reply, accepted) = oneshot::channel();
        let _ = session
            .handle_command(PeerCommand::UpdateImportPolicy {
                limits: None,
                policy: chain.map(Box::new),
                install: ImportPolicyInstall::Change,
                ticket: CommandTicket::default(),
                reply,
            })
            .await;
        accepted.await.unwrap().unwrap();
        session.flush_rib_backlog().await;
    }

    async fn refresh_export_dataset(
        &mut self,
        id: u8,
        handle: &Arc<DatasetHandle>,
        data: DatasetData,
    ) {
        let prior = handle.pin();
        assert!(
            handle.refresh(data).is_some(),
            "dataset refresh must change content"
        );
        let peer = self.w.peers[&id].session.rib_peer();
        let (reply, done) = oneshot::channel();
        self.w
            .tx
            .send(RibUpdate::ReevaluatePeerExportPolicies {
                peers: vec![peer],
                swaps: Some(vec![rustbgpd_rib::DatasetSwap {
                    handle: Arc::clone(handle),
                    prior,
                }]),
                reply,
            })
            .await
            .unwrap();
        done.await.unwrap().unwrap();
    }

    async fn set_member_group(&mut self, id: u8, group: Option<String>) {
        let (peer, session_id) = {
            let session = &mut self.w.peers.get_mut(&id).unwrap().session;
            session.config.peer_group.clone_from(&group);
            (session.rib_peer(), session.session_identity.id)
        };
        self.w
            .tx
            .send(RibUpdate::SetPeerPolicyContext {
                peer,
                session_id,
                peer_group: group,
            })
            .await
            .unwrap();
    }

    async fn resend_source(&mut self, source: u8) {
        let paths: Vec<(u8, u8)> = self
            .input
            .paths
            .iter()
            .filter(|((path_source, _), _)| *path_source == source)
            .map(|((_, slot), &version)| (*slot, version))
            .collect();
        for (slot, version) in paths {
            self.put(source, slot, version).await;
        }
    }
}
