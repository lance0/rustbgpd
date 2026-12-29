//! RPKI and ASPA table load, change, expiry, and the export policy using them.
//!
//! Only member 4 receives the validation export policy; every other member
//! keeps the explicit permit chain that RFC 8212 requires. The reference judge
//! reads the plain table description and the route's fixed
//! `[asn(source); source] ++ [65099]` path (version 21 ends in 65096), never
//! the daemon's tables.

use super::super::ledger::{Event, Key};
use super::*;
use rustbgpd_policy::{Policy, PolicyAction, PolicyChain, PolicyStatement};
use rustbgpd_rib::RibUpdate;
use rustbgpd_rpki::{
    AspaRecord, AspaTable, AspaTableUpdate, RpkiTableUpdate, ValidationTableUpdate, VrpEntry,
    VrpTable,
};
use rustbgpd_wire::{AspaValidation, Prefix, RpkiValidation};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::Semaphore;

const TARGET_MEMBER: u8 = 4;
const SUFFIX_ASN: u32 = 65099;
const WRONG_ORIGIN: u32 = 65098;
const OTHER_WRONG_ORIGIN: u32 = 65097;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum PolicyKind {
    #[default]
    Permit,
    DenyInvalid,
    PermitEitherValid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Vrp {
    prefix: Prefix,
    max_len: u8,
    origin_asn: u32,
}

impl Vrp {
    fn entry(self) -> VrpEntry {
        let (prefix, prefix_len) = match self.prefix {
            Prefix::V4(v4) => (IpAddr::V4(v4.addr), v4.len),
            Prefix::V6(v6) => (IpAddr::V6(v6.addr), v6.len),
        };
        VrpEntry {
            prefix,
            prefix_len,
            max_len: self.max_len,
            origin_asn: self.origin_asn,
        }
    }
}

/// The reference model of the tables and export policy in force.
#[derive(Default)]
pub(super) struct State {
    vrps: Vec<Vrp>,
    /// Customer ASN to authorized providers.
    aspas: BTreeMap<u32, Vec<u32>>,
    policy: PolicyKind,
    target: Option<u8>,
}

impl State {
    /// Whether the export policy in force permits `(source, slot, version)` toward `id`.
    #[must_use]
    pub(super) fn allows(&self, source: u8, slot: u8, version: u8, id: u8) -> bool {
        if self.policy == PolicyKind::Permit || self.target != Some(id) {
            return true;
        }
        let rpki = self.rpki(slot, version);
        let aspa = self.aspa(source, version);
        match self.policy {
            PolicyKind::Permit => true,
            PolicyKind::DenyInvalid => {
                rpki != RpkiValidation::Invalid && aspa != AspaValidation::Invalid
            }
            PolicyKind::PermitEitherValid => {
                rpki == RpkiValidation::Valid || aspa == AspaValidation::Valid
            }
        }
    }

    /// RPKI and ASPA ranks of a history path when ranking is on; otherwise
    /// both tie and the ordinary BGP order decides.
    pub(super) fn preference(
        &self,
        source: u8,
        slot: u8,
        version: u8,
        ranking: ValidationRanking,
    ) -> (u8, u8) {
        if ranking != ValidationRanking::On {
            return (0, 0);
        }
        let rpki = match self.rpki(slot, version) {
            RpkiValidation::Valid => 0,
            RpkiValidation::NotFound => 1,
            RpkiValidation::Invalid => 2,
        };
        let aspa = u8::from(self.aspa(source, version) == AspaValidation::Invalid);
        (rpki, aspa)
    }

    /// RFC 6811 origin validation for the path's origin ASN.
    fn rpki(&self, slot: u8, version: u8) -> RpkiValidation {
        let route = prefix(slot);
        let route_len = route.prefix_len();
        let origin = if version == 21 {
            UNLISTED_ORIGIN
        } else {
            SUFFIX_ASN
        };
        let mut covered = false;
        for vrp in &self.vrps {
            if !vrp_covers(vrp.prefix, route) {
                continue;
            }
            covered = true;
            if vrp.origin_asn == origin && route_len <= vrp.max_len {
                return RpkiValidation::Valid;
            }
        }
        if covered {
            RpkiValidation::Invalid
        } else {
            RpkiValidation::NotFound
        }
    }

    /// Upstream ASPA for the compressed path `[asn(source), origin]`.
    pub(super) fn aspa(&self, source: u8, version: u8) -> AspaValidation {
        if version == 21 {
            // No ASPA record covers UNLISTED_ORIGIN, so the pair has no
            // attestation rather than a proven non-provider.
            return AspaValidation::Unknown;
        }
        let Some(providers) = self.aspas.get(&SUFFIX_ASN) else {
            return AspaValidation::Unknown;
        };
        if providers.contains(&asn(source)) {
            AspaValidation::Valid
        } else {
            AspaValidation::Invalid
        }
    }
}

fn vrp_covers(vrp: Prefix, route: Prefix) -> bool {
    match (vrp, route) {
        (Prefix::V4(vrp), Prefix::V4(route)) => {
            if vrp.len > route.len {
                return false;
            }
            let bits = u32::from(vrp.len);
            bits == 0
                || (u32::from(vrp.addr) >> (32 - bits)) == (u32::from(route.addr) >> (32 - bits))
        }
        (Prefix::V6(vrp), Prefix::V6(route)) => {
            if vrp.len > route.len {
                return false;
            }
            let bits = u32::from(vrp.len);
            bits == 0
                || (u128::from(vrp.addr) >> (128 - bits))
                    == (u128::from(route.addr) >> (128 - bits))
        }
        _ => false,
    }
}

/// Source ASNs on one parity side hold as authorized providers of 65099.
fn providers(parity: u8) -> Vec<u32> {
    let mut asns: Vec<u32> = (1_u8..=9)
        .filter(|&source| source % 2 == parity)
        .map(asn)
        .collect();
    asns.sort_unstable();
    asns
}

/// VRP set A leaves member 4's slot 0 inside `max_len` and its /25 outside;
/// set B widens `max_len` and flips the slot 2, 3, 4, 10, and 11 verdicts.
fn table_vrps(second: bool) -> Vec<Vrp> {
    let len0 = prefix(0).prefix_len();
    let entries = if second {
        [
            (0, len0.saturating_add(1), SUFFIX_ASN),
            (2, prefix(2).prefix_len(), WRONG_ORIGIN),
            (4, prefix(4).prefix_len(), SUFFIX_ASN),
            (10, prefix(10).prefix_len(), WRONG_ORIGIN),
            (11, prefix(11).prefix_len(), SUFFIX_ASN),
        ]
    } else {
        [
            (0, len0, SUFFIX_ASN),
            (2, prefix(2).prefix_len(), SUFFIX_ASN),
            (3, prefix(3).prefix_len(), WRONG_ORIGIN),
            (10, prefix(10).prefix_len(), SUFFIX_ASN),
            (11, prefix(11).prefix_len(), OTHER_WRONG_ORIGIN),
        ]
    };
    entries
        .into_iter()
        .map(|(slot, max_len, origin_asn)| Vrp {
            prefix: prefix(slot),
            max_len,
            origin_asn,
        })
        .collect()
}

fn vrp_delta(from: &[Vrp], to: &[Vrp]) -> Vec<VrpEntry> {
    let from_entries: Vec<VrpEntry> = from.iter().copied().map(Vrp::entry).collect();
    let to_entries: Vec<VrpEntry> = to.iter().copied().map(Vrp::entry).collect();
    let gone = from_entries
        .iter()
        .filter(|entry| !to_entries.contains(entry))
        .cloned();
    let added = to_entries
        .iter()
        .filter(|entry| !from_entries.contains(entry))
        .cloned();
    gone.chain(added).collect()
}

fn changed_customers(from: &BTreeMap<u32, Vec<u32>>, to: &BTreeMap<u32, Vec<u32>>) -> HashSet<u32> {
    from.keys()
        .chain(to.keys())
        .copied()
        .filter(|customer| from.get(customer) != to.get(customer))
        .collect()
}

fn statement(action: PolicyAction) -> PolicyStatement {
    retention_statement(None, action)
}

/// RFC 8212 explicit permit chain, matching the member's starting policy.
fn explicit_permit() -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![statement(PolicyAction::Permit)],
        default_action: PolicyAction::Permit,
    }])
}

fn policy_chain(kind: PolicyKind) -> PolicyChain {
    match kind {
        PolicyKind::Permit => explicit_permit(),
        PolicyKind::DenyInvalid => {
            let mut deny_rpki = statement(PolicyAction::Deny);
            deny_rpki.match_rpki_validation = Some(RpkiValidation::Invalid);
            let mut deny_aspa = statement(PolicyAction::Deny);
            deny_aspa.match_aspa_validation = Some(AspaValidation::Invalid);
            PolicyChain::new(vec![Policy {
                entries: vec![deny_rpki, deny_aspa],
                default_action: PolicyAction::Permit,
            }])
        }
        PolicyKind::PermitEitherValid => {
            let mut permit_rpki = statement(PolicyAction::Permit);
            permit_rpki.match_rpki_validation = Some(RpkiValidation::Valid);
            let mut permit_aspa = statement(PolicyAction::Permit);
            permit_aspa.match_aspa_validation = Some(AspaValidation::Valid);
            PolicyChain::new(vec![Policy {
                entries: vec![permit_rpki, permit_aspa],
                default_action: PolicyAction::Deny,
            }])
        }
    }
}

async fn publish_tables(
    day: &mut Day,
    vrps: &[Vrp],
    aspas: &BTreeMap<u32, Vec<u32>>,
    vrp_delta: Option<Vec<VrpEntry>>,
    aspa_changed: Option<HashSet<u32>>,
) {
    let vrp_table = Arc::new(VrpTable::new(
        vrps.iter().copied().map(Vrp::entry).collect(),
    ));
    let aspa_table = Arc::new(AspaTable::new(
        aspas
            .iter()
            .map(|(&customer_asn, providers)| AspaRecord {
                customer_asn,
                provider_asns: providers.clone(),
            })
            .collect(),
    ));
    let update = ValidationTableUpdate::new(
        Some(RpkiTableUpdate::new(vrp_table, vrp_delta)),
        Some(AspaTableUpdate::new(aspa_table, aspa_changed)),
    );
    let admission = Arc::new(Semaphore::new(1));
    let permit = admission
        .clone()
        .try_acquire_owned()
        .expect("fresh admission permit");
    day.w
        .tx
        .send(RibUpdate::ValidationTables {
            update,
            admission: Some(permit),
        })
        .await
        .expect("RIB manager accepts validation tables");
    let _finished = admission
        .acquire()
        .await
        .expect("admission semaphore stays open until the walk ends");
}

impl Day {
    async fn validate_max_len(
        &mut self,
        first: PolicyKind,
        parity: u8,
        vrps_a: &[Vrp],
        aspas_a: &BTreeMap<u32, Vec<u32>>,
    ) {
        // Slot 1 is the /25 under slot 0's /24 VRP. Pick an origin whose ASPA
        // verdict leaves RPKI validity as the deciding export input, so only
        // the max_len boundary can move the route on the wire.
        let max_len_source = match (first, parity) {
            (PolicyKind::DenyInvalid, 1) | (PolicyKind::PermitEitherValid, 0) => 1,
            _ => 2,
        };
        let mut widened_vrps = vrps_a.to_vec();
        widened_vrps[0].max_len = prefix(1).prefix_len();
        self.put(max_len_source, 1, 1).await;
        self.check("validation max_len covered").await;

        let widen = vrp_delta(vrps_a, &widened_vrps);
        publish_tables(
            self,
            &widened_vrps,
            aspas_a,
            Some(widen),
            Some(HashSet::new()),
        )
        .await;
        self.input.validation.vrps = widened_vrps.clone();
        self.w.seen.get_mut(&TARGET_MEMBER).unwrap().clear_trace();
        self.check("validation max_len widen").await;
        assert_eq!(self.w.seen[&TARGET_MEMBER].trace, [Event::Announce(V4)]);
        assert!(
            self.w.seen[&TARGET_MEMBER]
                .rows
                .keys()
                .any(|key| matches!(key, Key::Unicast(p, _) if *p == prefix(1))),
            "widened max_len must announce slot 1 /25 to member {TARGET_MEMBER}"
        );

        let tighten = vrp_delta(&widened_vrps, vrps_a);
        publish_tables(self, vrps_a, aspas_a, Some(tighten), Some(HashSet::new())).await;
        self.input.validation.vrps = vrps_a.to_vec();
        self.w.seen.get_mut(&TARGET_MEMBER).unwrap().clear_trace();
        self.check("validation max_len tighten").await;
        assert_eq!(self.w.seen[&TARGET_MEMBER].trace, [Event::Withdraw(V4)]);
        assert!(
            !self.w.seen[&TARGET_MEMBER]
                .rows
                .keys()
                .any(|key| matches!(key, Key::Unicast(p, _) if *p == prefix(1))),
            "tightened max_len must withdraw slot 1 /25 from member {TARGET_MEMBER}"
        );

        let reannounce = vrp_delta(vrps_a, &widened_vrps);
        publish_tables(
            self,
            &widened_vrps,
            aspas_a,
            Some(reannounce),
            Some(HashSet::new()),
        )
        .await;
        self.input.validation.vrps = widened_vrps.clone();
        self.w.seen.get_mut(&TARGET_MEMBER).unwrap().clear_trace();
        self.check("validation max_len reannounce").await;
        assert_eq!(self.w.seen[&TARGET_MEMBER].trace, [Event::Announce(V4)]);

        self.erase(max_len_source, 1).await;
        let clear_max_len = vrp_delta(&widened_vrps, vrps_a);
        publish_tables(
            self,
            vrps_a,
            aspas_a,
            Some(clear_max_len),
            Some(HashSet::new()),
        )
        .await;
        self.input.validation.vrps = vrps_a.to_vec();
        self.check("validation max_len cleanup").await;
    }

    pub(super) async fn validate_tables(&mut self) {
        let seed = self.w.seed;
        let first = if seed & 2 == 0 {
            PolicyKind::DenyInvalid
        } else {
            PolicyKind::PermitEitherValid
        };
        let second = match first {
            PolicyKind::DenyInvalid => PolicyKind::PermitEitherValid,
            PolicyKind::PermitEitherValid => PolicyKind::DenyInvalid,
            PolicyKind::Permit => unreachable!("first is never a plain permit"),
        };
        let parity = u8::from(seed & 4 == 0);
        let vrps_a = table_vrps(false);
        let vrps_b = table_vrps(true);
        let aspas_a = BTreeMap::from([(SUFFIX_ASN, providers(parity))]);
        let aspas_b = BTreeMap::from([(SUFFIX_ASN, providers(1 - parity))]);
        let original = self.input.paths.get(&(1, 0)).copied().unwrap_or(1);
        // Version 21 ends in UNLISTED_ORIGIN: RPKI Invalid under every
        // covering VRP here, and ASPA Unknown. It is otherwise source 1's
        // best path (shorter AS path than source 2), so the two settings
        // choose different paths while the tables are present.
        self.put(1, 0, 21).await;

        self.set_export_policy(4, Some(policy_chain(first))).await;
        self.input.validation = State {
            vrps: Vec::new(),
            aspas: BTreeMap::new(),
            policy: first,
            target: Some(TARGET_MEMBER),
        };
        self.check("validation policy without tables").await;

        publish_tables(self, &vrps_a, &aspas_a, None, None).await;
        self.input.validation = State {
            vrps: vrps_a.clone(),
            aspas: aspas_a.clone(),
            policy: first,
            target: Some(TARGET_MEMBER),
        };
        self.check("validation load").await;

        self.validate_max_len(first, parity, &vrps_a, &aspas_a)
            .await;

        let vrp_change = vrp_delta(&vrps_a, &vrps_b);
        let aspa_change = changed_customers(&aspas_a, &aspas_b);
        publish_tables(self, &vrps_b, &aspas_b, Some(vrp_change), Some(aspa_change)).await;
        self.input.validation = State {
            vrps: vrps_b.clone(),
            aspas: aspas_b.clone(),
            policy: first,
            target: Some(TARGET_MEMBER),
        };
        self.check("validation change").await;

        self.set_export_policy(4, Some(policy_chain(second))).await;
        self.input.validation.policy = second;
        self.check("validation policy reload").await;

        let empty_vrps = Vec::new();
        let empty_aspas = BTreeMap::new();
        let expire_vrp = vrp_delta(&vrps_b, &empty_vrps);
        let expire_aspa = changed_customers(&aspas_b, &empty_aspas);
        publish_tables(
            self,
            &empty_vrps,
            &empty_aspas,
            Some(expire_vrp),
            Some(expire_aspa),
        )
        .await;
        self.input.validation = State {
            vrps: empty_vrps,
            aspas: empty_aspas,
            policy: second,
            target: Some(TARGET_MEMBER),
        };
        self.check("validation expire").await;

        self.set_export_policy(4, Some(explicit_permit())).await;
        self.input.validation = State::default();
        self.put(1, 0, original).await;
        self.check("validation restored").await;
    }
}
