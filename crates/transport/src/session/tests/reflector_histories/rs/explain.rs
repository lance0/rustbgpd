//! Compare the advertised-route explain query with a sample of the wire
//! received by each established member.
use super::super::ledger::{Key, Row};
use super::*;
use rustbgpd_rib::update::{ExplainAdvertisedRoute, ExplainDecision, RouteSourceIdentity};
use rustbgpd_wire::{AsPath, ExtendedCommunity, LargeCommunity, PathAttribute, Prefix};

impl Day {
    pub(super) async fn explain(&self, stage: &str) {
        for (&id, peer) in &self.w.peers {
            let ledger = &self.w.seen[&id];
            let mut v4 = Vec::new();
            let mut v6 = Vec::new();
            for (key, row) in &ledger.rows {
                let Key::Unicast(prefix, path_id) = key else {
                    continue;
                };
                match prefix {
                    Prefix::V4(_) => v4.push((*prefix, *path_id, row)),
                    Prefix::V6(_) => v6.push((*prefix, *path_id, row)),
                }
            }
            v4.sort_by_key(|&(prefix, path_id, _)| (prefix, path_id));
            v6.sort_by_key(|&(prefix, path_id, _)| (prefix, path_id));
            let target = peer.session.rib_peer();
            // When a control or export policy hides the best, check the
            // negative answer as well as the paths we actually received.
            if id == 4
                && self.input.paths.contains_key(&(1, 0))
                && self.input.policy.accepts(1, 0)
                && !ledger.rows.contains_key(&Key::Unicast(prefix(0), 0))
            {
                let answer = self
                    .explain_advertised(stage, id, target, prefix(0), None)
                    .await;
                assert_ne!(
                    answer.decision,
                    ExplainDecision::Advertise,
                    "{stage}: {answer:?}"
                );
                assert!(!answer.already_advertised, "{stage}: {answer:?}");
            }
            for (salt, rows) in [(0_u8, &v4), (1_u8, &v6)] {
                let Some(index) = sample_index(stage, id, salt, rows.len()) else {
                    continue;
                };
                let prefix = rows[index].0;
                for &(row_prefix, path_id, row) in rows {
                    if row_prefix != prefix {
                        continue;
                    }
                    self.check_advertised(stage, id, target, row_prefix, path_id, row)
                        .await;
                }
            }
        }
    }

    async fn check_advertised(
        &self,
        stage: &str,
        id: u8,
        target: PeerId,
        prefix: Prefix,
        path_id: u32,
        row: &Row,
    ) {
        let path = wire_as_path(&row.attrs).unwrap_or_else(|| {
            panic!("stage {stage} peer {id} {prefix:?} path {path_id}: wire route has no AS_PATH")
        });
        let first = path.asns().next().unwrap_or_else(|| {
            panic!("stage {stage} peer {id} {prefix:?} path {path_id}: wire AS_PATH is empty")
        });
        let source_id = (1..=9)
            .find(|&source| asn(source) == first)
            .unwrap_or_else(|| {
                panic!(
                    "stage {stage} peer {id} {prefix:?} path {path_id}: \
                     first ASN {first} names no member"
                )
            });
        let source_peer = self.member_peer(source_id);
        let source = (path_id != 0).then_some(RouteSourceIdentity {
            peer: source_peer,
            path_id: 0,
        });
        let explain = self
            .explain_advertised(stage, id, target, prefix, source)
            .await;
        assert_eq!(
            explain.decision,
            ExplainDecision::Advertise,
            "stage {stage} peer {id} {prefix:?} path {path_id}: {explain:?}"
        );
        assert_eq!(explain.peer, target, "stage {stage} peer {id}");
        assert_eq!(explain.prefix, prefix, "stage {stage} peer {id}");
        assert_eq!(
            explain.path_id, path_id,
            "stage {stage} peer {id} {prefix:?}: path ID differs from wire"
        );
        assert_eq!(
            explain.route_peer,
            Some(source_peer),
            "stage {stage} peer {id} {prefix:?} path {path_id}: explained source differs from wire AS_PATH"
        );
        assert_eq!(
            explain.next_hop,
            Some(row.mp.next_hop),
            "stage {stage} peer {id} {prefix:?} path {path_id}: next hop differs from wire"
        );
        assert!(
            explain.already_advertised,
            "stage {stage} peer {id} {prefix:?} path {path_id}: wire route is not reported in sync: {explain:?}"
        );
        check_modifications(stage, id, prefix, path_id, row, &explain);
    }

    async fn explain_advertised(
        &self,
        stage: &str,
        id: u8,
        target: PeerId,
        prefix: Prefix,
        source: Option<RouteSourceIdentity>,
    ) -> ExplainAdvertisedRoute {
        let (reply, answer) = oneshot::channel();
        self.w
            .tx
            .send(RibUpdate::ExplainAdvertisedRoute {
                peer: target,
                prefix,
                rd: None,
                labeled: false,
                source,
                reply,
            })
            .await
            .expect("RIB query channel closed during explain");
        answer
            .await
            .expect("RIB dropped explain reply")
            .unwrap_or_else(|error| {
                panic!(
                    "stage {stage} peer {id} {prefix:?} source {source:?}: explain failed: {error}"
                )
            })
    }

    fn member_peer(&self, id: u8) -> PeerId {
        self.w.peers.get(&id).map_or_else(
            || PeerId::from_ipv4(super::super::addr(id)),
            |peer| peer.session.rib_peer(),
        )
    }
}

fn sample_index(stage: &str, id: u8, salt: u8, len: usize) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let mut mixed = usize::from(id)
        .wrapping_mul(31)
        .wrapping_add(usize::from(salt).wrapping_mul(131));
    for byte in stage.bytes() {
        mixed = mixed.wrapping_mul(131).wrapping_add(usize::from(byte));
    }
    Some(mixed % len)
}

fn check_modifications(
    stage: &str,
    id: u8,
    prefix: Prefix,
    path_id: u32,
    row: &Row,
    explain: &ExplainAdvertisedRoute,
) {
    let where_ = format!("stage {stage} peer {id} {prefix:?} path {path_id}");
    let mods = &explain.modifications;
    let communities = wire_communities(&row.attrs);
    for &community in &mods.communities_add {
        assert!(
            communities.contains(&community),
            "{where_}: explain adds community {community:#010x} absent from wire {communities:?}"
        );
    }
    for &community in &mods.communities_remove {
        assert!(
            !communities.contains(&community),
            "{where_}: explain removes community {community:#010x} still on wire {communities:?}"
        );
    }
    let large = wire_large_communities(&row.attrs);
    for &community in &mods.large_communities_add {
        assert!(
            large.contains(&community),
            "{where_}: explain adds large community {community:?} absent from wire {large:?}"
        );
    }
    for &community in &mods.large_communities_remove {
        assert!(
            !large.contains(&community),
            "{where_}: explain removes large community {community:?} still on wire {large:?}"
        );
    }
    let extended = wire_extended_communities(&row.attrs);
    for &community in &mods.extended_communities_add {
        assert!(
            extended.contains(&community),
            "{where_}: explain adds extended community {community:?} absent from wire {extended:?}"
        );
    }
    for &community in &mods.extended_communities_remove {
        assert!(
            !extended.contains(&community),
            "{where_}: explain removes extended community {community:?} still on wire {extended:?}"
        );
    }
    if let Some(med) = mods.set_med {
        let wire_med = row.attrs.iter().find_map(|attr| match attr {
            PathAttribute::Med(value) => Some(*value),
            _ => None,
        });
        assert_eq!(
            wire_med,
            Some(med),
            "{where_}: explain sets MED {med}, wire carries {wire_med:?}"
        );
    }
    let path = wire_as_path(&row.attrs).expect("wire route has an AS_PATH");
    let prepended = mods.prepended_asns();
    let control = explain
        .gates
        .iter()
        .find(|step| step.code == "rs_control_prepend");
    if let Some(step) = control {
        let (_, expected) = step.detail.split_once("AS_PATH: ").unwrap_or_else(|| {
            panic!(
                "{where_}: rs_control_prepend detail has no AS_PATH: {}",
                step.detail
            )
        });
        assert_eq!(
            path.to_aspath_string(),
            expected,
            "{where_}: route-server control path differs from wire"
        );
    } else if !prepended.is_empty() {
        let actual: Vec<u32> = path.asns().take(prepended.len()).collect();
        assert_eq!(
            actual, prepended,
            "{where_}: export policy prepends differ from wire"
        );
    }
}

fn wire_as_path(attrs: &[PathAttribute]) -> Option<&AsPath> {
    attrs.iter().find_map(|attr| match attr {
        PathAttribute::AsPath(path) => Some(path),
        _ => None,
    })
}

fn wire_communities(attrs: &[PathAttribute]) -> Vec<u32> {
    let mut values = Vec::new();
    for attr in attrs {
        match attr {
            PathAttribute::Communities(list) | PathAttribute::CommunitiesPartial(list) => {
                values.extend_from_slice(list);
            }
            _ => {}
        }
    }
    values
}

fn wire_large_communities(attrs: &[PathAttribute]) -> Vec<LargeCommunity> {
    let mut values = Vec::new();
    for attr in attrs {
        match attr {
            PathAttribute::LargeCommunities(list)
            | PathAttribute::LargeCommunitiesPartial(list) => {
                values.extend_from_slice(list);
            }
            _ => {}
        }
    }
    values
}

fn wire_extended_communities(attrs: &[PathAttribute]) -> Vec<ExtendedCommunity> {
    let mut values = Vec::new();
    for attr in attrs {
        match attr {
            PathAttribute::ExtendedCommunities(list)
            | PathAttribute::ExtendedCommunitiesPartial(list) => {
                values.extend_from_slice(list);
            }
            _ => {}
        }
    }
    values
}
