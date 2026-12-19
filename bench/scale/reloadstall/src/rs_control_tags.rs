//! `RELOADSTALL_RS_CONTROL_TAG_SHARE`: RFC 7947 route-server control
//! communities on a seeded share of the IPv4 base routes.
//!
//! A tagged route names one to three target member ASNs, drawn Zipf-weighted
//! over a seeded member ranking so a few heavy members collect most targets.
//! About 5% of tagged routes are "announce only to" (`RS:0:0` plus `RS:1:T`
//! per target); the rest are "do not announce to", each route either standard
//! (`0:T`) or large (`RS:0:T`). The generated route-server neighbors leave
//! `rs_control_communities` at its default (on for route-server clients), so
//! the daemon honors and scrubs these. Every choice is a pure function of the
//! seed and the base index, so a Route Refresh replay re-sends the same
//! attributes.

use super::*;
use rustbgpd_wire::LargeCommunity;
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

/// The daemon's ASN; MUST match `GLOBAL_ASN`/`RS_ASN` in the native, BIRD,
/// OpenBGPD, and IRR scenario generators.
const RS_ASN: u32 = 4_200_000_000;
/// Zipf exponent over the member ranking: at 700 members the five heaviest
/// ranks draw about two thirds of all targets.
const ZIPF_S: f64 = 1.5;
/// "Announce only to" routes per thousand tagged routes.
const ANNOUNCE_ONLY_PER_MILLE: u64 = 50;
const HEAVY_REPORTED: usize = 5;
const UNTAGGED: u32 = u32::MAX;

/// Set once in `main` before any announcement is built.
pub(super) static TAGS: OnceLock<Tags> = OnceLock::new();

type ControlSet = (Vec<u32>, Vec<LargeCommunity>);

pub(super) struct Tags {
    /// Per IPv4 base index: its interned control set, or `UNTAGGED`.
    route_set: Vec<u32>,
    sets: Vec<ControlSet>,
    /// Per member: sorted base indices the daemon must never announce to it
    /// (its own slice excluded).
    pub(super) suppressed: Vec<Vec<u32>>,
    /// The `rs_control_tags_summary` JSON object.
    pub(super) summary: String,
}

fn next(state: &mut u64) -> u64 {
    // splitmix64
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn unit(state: &mut u64) -> f64 {
    (next(state) >> 11) as f64 / (1u64 << 53) as f64
}

pub(super) fn build(share: f64, seed: u64, total: u32, n_peers: u32) -> Tags {
    let mut state = seed;
    // Seeded Fisher-Yates ranking: rank 0 is the heaviest target.
    let mut ranked: Vec<u32> = (0..n_peers).collect();
    for k in (1..ranked.len()).rev() {
        ranked.swap(k, (next(&mut state) % (k as u64 + 1)) as usize);
    }
    let mut weight = 0.0;
    let cumulative: Vec<f64> = (1..=n_peers)
        .map(|rank| {
            weight += f64::from(rank).powf(-ZIPF_S);
            weight
        })
        .collect();
    let mut route_set = vec![UNTAGGED; total as usize];
    let mut interned: HashMap<ControlSet, u32> = HashMap::new();
    let mut sets = Vec::new();
    let mut suppressed = vec![Vec::new(); n_peers as usize];
    let (mut announce_only, mut large_routes) = (0u64, 0u64);
    for owner in 0..n_peers {
        let (lo, len) = member_slice(total, n_peers, owner);
        for idx in lo..lo + len {
            let mut rng = seed ^ u64::from(idx + 1).wrapping_mul(0xD1B5_4A32_D192_ED03);
            if unit(&mut rng) >= share {
                continue;
            }
            let want = (1 + next(&mut rng) % 3).min(u64::from(n_peers - 1)) as usize;
            let mut targets: Vec<u32> = Vec::with_capacity(want);
            // Bounded redraws on a repeat or the owner; a rare miss tags fewer.
            for _ in 0..64 {
                if targets.len() == want {
                    break;
                }
                let draw = unit(&mut rng) * weight;
                let rank = cumulative
                    .partition_point(|&c| c < draw)
                    .min(ranked.len() - 1);
                let target = ranked[rank];
                if target != owner && !targets.contains(&target) {
                    targets.push(target);
                }
            }
            targets.sort_unstable();
            let only = next(&mut rng) % 1000 < ANNOUNCE_ONLY_PER_MILLE;
            let large =
                only || next(&mut rng) % 2 == 1 || targets.iter().any(|&t| stub_asn(t) > 0xFFFF);
            let set: ControlSet = if only {
                let mut large = vec![LargeCommunity::new(RS_ASN, 0, 0)];
                large.extend(
                    targets
                        .iter()
                        .map(|&t| LargeCommunity::new(RS_ASN, 1, stub_asn(t))),
                );
                for member in (0..n_peers).filter(|m| *m != owner && !targets.contains(m)) {
                    suppressed[member as usize].push(idx);
                }
                (Vec::new(), large)
            } else {
                for &t in &targets {
                    suppressed[t as usize].push(idx);
                }
                if large {
                    (
                        Vec::new(),
                        targets
                            .iter()
                            .map(|&t| LargeCommunity::new(RS_ASN, 0, stub_asn(t)))
                            .collect(),
                    )
                } else {
                    (targets.iter().map(|&t| stub_asn(t)).collect(), Vec::new())
                }
            };
            announce_only += u64::from(only);
            large_routes += u64::from(large);
            let next_id = sets.len() as u32;
            let id = *interned.entry(set.clone()).or_insert(next_id);
            if id == next_id {
                sets.push(set);
            }
            route_set[idx as usize] = id;
        }
    }
    let tagged = route_set.iter().filter(|&&s| s != UNTAGGED).count() as u64;
    let heavy: Vec<String> = ranked
        .iter()
        .take(HEAVY_REPORTED)
        .map(|&m| stub_asn(m).to_string())
        .collect();
    let summary = format!(
        "{{\"share\":{share},\"seed\":{seed},\"routes\":{total},\"tagged\":{tagged},\
         \"tagged_share\":{:.4},\"distinct_control_sets\":{},\"announce_only\":{announce_only},\
         \"standard\":{},\"large\":{large_routes},\"zipf_s\":{ZIPF_S},\"heavy_target_asns\":[{}],\
         \"suppressed_pairs\":{}}}",
        tagged as f64 / f64::from(total.max(1)),
        sets.len(),
        tagged - large_routes,
        heavy.join(","),
        suppressed.iter().map(Vec::len).sum::<usize>(),
    );
    Tags {
        route_set,
        sets,
        suppressed,
        summary,
    }
}

impl Tags {
    /// Stub `i`'s base-slice announcements with NLRI counts: each packing
    /// chunk is split into one UPDATE per control set (untagged last).
    pub(super) fn announcements(&self, ctx: &Ctx, i: u32) -> Vec<(Message, u32)> {
        let (lo, len) = member_slice(ctx.totals[0], ctx.n_peers, i);
        let (per_msg, distinct_med) = nlri_packing(i);
        let indices: Vec<u32> = (lo..lo + len).collect();
        let mut messages = Vec::new();
        for (chunk_index, chunk) in indices.chunks(per_msg).enumerate() {
            let mut groups: BTreeMap<u32, Vec<Ipv4Prefix>> = BTreeMap::new();
            for &idx in chunk {
                groups
                    .entry(self.route_set[idx as usize])
                    .or_default()
                    .push(base_prefix(idx));
            }
            for (set, prefixes) in groups {
                let mut attrs = base_attrs(i);
                if distinct_med {
                    attrs.push(PathAttribute::Med(u32::try_from(chunk_index).unwrap()));
                }
                if let Some((communities, large)) = self.sets.get(set as usize) {
                    if !communities.is_empty() {
                        attrs.push(PathAttribute::Communities(communities.clone()));
                    }
                    if !large.is_empty() {
                        attrs.push(PathAttribute::LargeCommunities(large.clone()));
                    }
                }
                let count = prefixes.len();
                messages.extend(
                    announce_msgs_packed(&attrs, &prefixes, count, false)
                        .into_iter()
                        .map(|message| (message, count as u32)),
                );
            }
        }
        messages
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_targets_and_suppression_are_deterministic_and_consistent() {
        let (total, peers) = (20_000, 40);
        let tags = build(0.7, 7, total, peers);
        assert_eq!(tags.summary, build(0.7, 7, total, peers).summary);
        let tagged = tags.route_set.iter().filter(|&&s| s != UNTAGGED).count();
        assert!((13_600..14_400).contains(&tagged), "tagged {tagged}");
        assert_eq!(
            build(0.0, 7, total, peers).route_set,
            vec![UNTAGGED; total as usize]
        );
        for owner in 0..peers {
            let (lo, len) = member_slice(total, peers, owner);
            for idx in lo..lo + len {
                let Some((communities, large)) =
                    tags.sets.get(tags.route_set[idx as usize] as usize)
                else {
                    continue;
                };
                // Mirror the daemon's ladder (rs_control.rs) per member.
                for member in 0..peers {
                    let asn = stub_asn(member);
                    let deny = communities.contains(&asn)
                        || large.contains(&LargeCommunity::new(RS_ASN, 0, asn));
                    let only = large.contains(&LargeCommunity::new(RS_ASN, 0, 0))
                        && !large.contains(&LargeCommunity::new(RS_ASN, 1, asn));
                    let listed = tags.suppressed[member as usize].binary_search(&idx).is_ok();
                    assert_eq!(
                        listed,
                        member != owner && (deny || only),
                        "idx {idx} member {member}"
                    );
                }
                assert!(!communities.is_empty() || !large.is_empty());
            }
        }
        assert!(tags.suppressed.iter().all(|list| list.is_sorted()));
    }
}
