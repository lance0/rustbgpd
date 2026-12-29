//! Recompute from the last input per speaker. No RIB routes, selection,
//! grouping, policy evaluators, or advertised-table helpers in this model.
use super::*;
use ledger::{Table, canonical, insert};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct Input {
    // (route kind, RD slot, speaker) -> version (also the target number).
    pub paths: BTreeMap<(u8, u8, u8), u8>,
    pub interest: BTreeSet<(u8, u8)>,
    pub import: bool,
    pub export: bool,
    pub draining: bool,
    pub long_stale: Option<u8>,
    pub ranking: ValidationRanking,
}

fn attributes(source: u8, id: u8, stale: bool, mut tags: Vec<u32>) -> Vec<PathAttribute> {
    let legacy = stale && matches!(id, 5 | 6);
    if stale {
        tags.push(rustbgpd_wire::COMMUNITY_LLGR_STALE);
    }
    if legacy {
        tags.push(rustbgpd_wire::COMMUNITY_NO_EXPORT);
    }
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(if legacy { 0 } else { 100 }),
    ];
    if !tags.is_empty() {
        attrs.push(PathAttribute::Communities(tags));
    }
    if source != 0 {
        // RFC 4456 sections 8 and 9: do not replace a carried originator.
        let mut clusters = vec![CLUSTER];
        if source == 7 {
            clusters.push(addr(90));
        }
        attrs.push(PathAttribute::OriginatorId(if source == 7 {
            addr(91)
        } else {
            addr(source)
        }));
        attrs.push(PathAttribute::ClusterList(clusters));
    }
    attrs
}

impl Input {
    pub fn expected(&self, id: u8) -> Table {
        let mut rows = Table::new();
        if id == 9 {
            insert(
                &mut rows,
                backbone(),
                &canonical(attributes(8, id, false, vec![0xfc00_0001])),
            );
        }
        if (3..=5).contains(&id) {
            // RFC 4684: local /0 wins over any learned /0. Interest is
            // per adjacency, not derived from the selected membership.
            let mut default = fixtures::membership(0);
            default.next_hop = CLUSTER.into();
            insert(
                &mut rows,
                default,
                &canonical(attributes(0, id, false, vec![])),
            );
            for &(source, target) in &self.interest {
                if target == 0
                    || source == id
                    || self
                        .interest
                        .range(..(source, 0))
                        .any(|&(_, t)| t == target)
                {
                    continue;
                }
                let mut mp = fixtures::membership(target);
                let origin = if mp.rtc_announced[0].origin_as == 65001 {
                    mp.next_hop = CLUSTER.into();
                    0
                } else {
                    source
                };
                let mut attrs = attributes(source, id, false, vec![]);
                if origin == 0 {
                    attrs.retain(|a| !matches!(a, PathAttribute::OriginatorId(_)));
                    attrs.push(PathAttribute::OriginatorId(CLUSTER));
                }
                insert(&mut rows, mp, &canonical(attrs));
            }
        }
        // Ordinary GR does not change rank. RFC 9494 puts long-lived stale
        // paths behind every fresh one. For unicast, RPKI precedes LOCAL_PREF
        // only with ranking on; LOCAL_PREF always counts.
        let mut winners = BTreeMap::new();
        for (&(kind, rd, source), &version) in &self.paths {
            let stale = self.long_stale == Some(source);
            let (rpki, rest) = if kind == validation::KIND {
                validation::preference(rd, source, version, self.ranking)
            } else {
                (0, 0)
            };
            let candidate = (stale, rpki, rest, source, version);
            let best = winners.entry((kind, rd)).or_insert(candidate);
            *best = (*best).min(candidate);
        }
        for ((kind, rd), (stale, _, _, source, version)) in winners {
            if source == id || (id == 3 && kind == validation::KIND) {
                continue;
            }
            let mp = fixtures::reach(kind, rd, source, version);
            let family = (mp.afi, mp.safi);
            if !families(id).contains(&family) {
                continue;
            }
            let targeted = matches!(mp.safi, Safi::MplsVpn | Safi::Evpn);
            if targeted
                && (3..=5).contains(&id)
                && !self.interest.contains(&(id, 0))
                && !self.interest.contains(&(id, version))
            {
                continue;
            }
            let mut tags = vec![0xfc00_0000 + u32::from(version)];
            if self.import && source == 2 {
                tags.push(0xfde8_0002);
            }
            if self.export && id == 6 {
                tags.push(0xfde8_0001);
            }
            if self.draining && id == 6 {
                tags.push(rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN);
            }
            let mut attrs = if kind == validation::KIND {
                validation::attributes(source, id, stale, tags, version)
            } else {
                attributes(source, id, stale, tags)
            };
            if targeted {
                attrs.push(PathAttribute::ExtendedCommunities(vec![
                    ExtendedCommunity::new(0x0002_fde8_0000_0000 | u64::from(version)),
                ]));
            }
            insert(&mut rows, mp, &canonical(attrs));
        }
        rows
    }
}
