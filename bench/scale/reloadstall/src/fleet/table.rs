//! Wire inventory for the many-neighbors fleet shapes: per-receiver table
//! validation and the source announcements each role sends.
//!
//! The route totals are fixed: 50k IPv4 + 50k IPv6 for the reflector, 150k
//! IPv4 for the route server, and 2k IPv4 FlowSpec rules for the controller.

use super::*;
use rustbgpd_wire::flowspec::{FlowSpecAction, FlowSpecComponent, FlowSpecPrefix, FlowSpecRule};

const RR_ROUTES: u32 = 50_000;
const RS_ROUTES: u32 = 150_000;
const FLOW_RULES: u32 = 2_000;
const RR_LEN: usize = RR_ROUTES as usize;
const RS_LEN: usize = RS_ROUTES as usize;
const FLOW_LEN: usize = FLOW_RULES as usize;

/// Common export toggle community: present on every route iff the toggle is on.
const TAG_COMMUNITY: u32 = (64_513 << 16) | 1;
/// RS member import community prefix; the low 16 bits are `1 + member`.
const MEMBER_COMMUNITY: u32 = 64_512 << 16;

const PRESENT: u8 = 1;
const TAGGED: u8 = 2;
const BAD: u8 = 4;

#[derive(Default)]
pub(super) struct Table {
    // One slot per distinct key. IPv6 follows the IPv4 half in the RR shape.
    rows: Vec<u8>,
    present: usize,
    tagged: usize,
    bad: usize,
    invalid: bool,
}

/// Contiguous RS slice `[150000*id//n, 150000*(id+1)//n)` for session `id`.
fn rs_slice(n: u32, id: u32) -> (u32, u32) {
    if n == 0 {
        return (0, 0);
    }
    let bound =
        |k: u64| u32::try_from(u64::from(RS_ROUTES) * k / u64::from(n)).expect("RS slice bounds");
    (bound(u64::from(id)), bound(u64::from(id) + 1))
}

/// The session owning RS route `idx`.
fn rs_owner(n: u32, idx: u32) -> u32 {
    debug_assert!(n > 0 && idx < RS_ROUTES);
    let numerator = u64::from(n) * (u64::from(idx) + 1) - 1;
    let owner = numerator / u64::from(RS_ROUTES);
    u32::try_from(owner.min(u64::from(n.saturating_sub(1)))).expect("RS owner")
}

fn rs_expected_community(n: u32, idx: u32) -> Option<u32> {
    if n == 0 || idx >= RS_ROUTES {
        return None;
    }
    let member = rs_owner(n, idx) / 2;
    Some(MEMBER_COMMUNITY | (1 + member))
}

fn has_discard(attributes: &[PathAttribute]) -> bool {
    attributes
        .iter()
        .filter_map(PathAttribute::extended_communities)
        .flatten()
        .any(|community| match community.as_flowspec_action() {
            Some(
                FlowSpecAction::TrafficRateBytes { rate, .. }
                | FlowSpecAction::TrafficRatePackets { rate, .. },
            ) => rate == 0.0,
            _ => false,
        })
}

fn flow_key(rule: &FlowSpecRule) -> Option<u32> {
    match rule.components.as_slice() {
        [FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(prefix))] => {
            base_prefix_index(*prefix, FLOW_RULES)
                .map(|idx| u32::try_from(idx).expect("FlowSpec key"))
        }
        _ => None,
    }
}

impl Table {
    pub(super) fn count(&self) -> usize {
        self.present
    }

    pub(super) fn exact(&self, spec: Spec, tag: bool) -> bool {
        if self.invalid {
            return false;
        }
        let expected = match spec.role {
            Role::Rr => {
                if spec.id == spec.n + 200 || spec.id == spec.n + 201 {
                    0
                } else {
                    2 * RR_LEN
                }
            }
            Role::Rs => {
                if spec.n == 0 {
                    return false;
                }
                if spec.id < spec.n {
                    let (lo, hi) = rs_slice(spec.n, spec.id);
                    RS_LEN - usize::try_from(hi - lo).expect("RS slice")
                } else {
                    RS_LEN
                }
            }
            Role::Flow => FLOW_LEN,
        };
        let tag_ok = if tag {
            self.tagged == self.present
        } else {
            self.tagged == 0
        };
        self.present == expected && self.bad == 0 && tag_ok
    }

    pub(super) fn update(&mut self, spec: Spec, u: &UpdateMessage) {
        let parsed = match u.parse(true, false, &[]) {
            Ok(parsed) => parsed,
            Err(_) => {
                self.invalid = true;
                return;
            }
        };
        if parsed.end_of_rib_family().is_some() {
            return;
        }
        let communities = observed_communities(&parsed.attributes);
        let tag = communities.contains(&TAG_COMMUNITY);
        let discard = has_discard(&parsed.attributes);

        // Withdrawals precede announcements within the same UPDATE, also
        // across MP_UNREACH and MP_REACH regardless of attribute order.
        for entry in &parsed.withdrawn {
            self.unicast(spec, Prefix::V4(entry.prefix), None);
        }
        for entry in &parsed.announced {
            self.unicast(spec, Prefix::V4(entry.prefix), Some((tag, communities)));
        }
        for attribute in &parsed.attributes {
            if let PathAttribute::MpUnreachNlri(mp) = attribute {
                if !spec.families().contains(&(mp.afi, mp.safi)) {
                    self.invalid = true;
                }
                for entry in &mp.withdrawn {
                    self.unicast(spec, entry.prefix, None);
                }
                for rule in &mp.flowspec_withdrawn {
                    self.row(flow_key(rule).map(|i| i as usize), None);
                }
            }
        }
        for attribute in &parsed.attributes {
            if let PathAttribute::MpReachNlri(mp) = attribute {
                if !spec.families().contains(&(mp.afi, mp.safi)) {
                    self.invalid = true;
                }
                for entry in &mp.announced {
                    self.unicast(spec, entry.prefix, Some((tag, communities)));
                }
                for rule in &mp.flowspec_announced {
                    self.row(flow_key(rule).map(|i| i as usize), Some((tag, !discard)));
                }
            }
        }
    }

    fn unicast(&mut self, spec: Spec, prefix: Prefix, announcement: Option<(bool, &[u32])>) {
        let key = match (spec.role, prefix) {
            (Role::Rr, Prefix::V4(p)) => base_prefix_index(p, RR_ROUTES),
            (Role::Rr, Prefix::V6(p)) => base_prefix6_index(p, RR_ROUTES).map(|i| RR_LEN + i),
            (Role::Rs, Prefix::V4(p)) => base_prefix_index(p, RS_ROUTES),
            _ => None,
        };
        let flags = announcement.map(|(tag, communities)| {
            let wrong_member = spec.role == Role::Rs
                && key.is_some_and(|i| {
                    let idx = u32::try_from(i).unwrap();
                    rs_owner(spec.n, idx) == spec.id
                        || !rs_expected_community(spec.n, idx)
                            .is_some_and(|want| communities.contains(&want))
                });
            (tag, wrong_member)
        });
        self.row(key, flags);
    }

    fn row(&mut self, key: Option<usize>, announcement: Option<(bool, bool)>) {
        let Some(i) = key else {
            self.invalid = true;
            return;
        };
        if self.rows.len() <= i {
            self.rows.resize(i + 1, 0);
        }
        let next = announcement.map_or(0, |(tag, bad)| {
            PRESENT | (u8::from(tag) * TAGGED) | (u8::from(bad) * BAD)
        });
        let old = std::mem::replace(&mut self.rows[i], next);
        for (count, mask) in [
            (&mut self.present, PRESENT),
            (&mut self.tagged, TAGGED),
            (&mut self.bad, BAD),
        ] {
            *count = *count - usize::from(old & mask != 0) + usize::from(next & mask != 0);
        }
    }
}

fn source_attrs(spec: Spec) -> Vec<PathAttribute> {
    let next_hop = PathAttribute::NextHop(Ipv4Addr::new(
        10,
        9,
        u8::try_from(spec.id / 200).expect("next-hop octet"),
        u8::try_from(spec.id % 200 + 1).expect("next-hop octet"),
    ));
    match spec.role {
        Role::Rr => vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            next_hop,
            PathAttribute::LocalPref(100),
        ],
        Role::Rs => vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![spec.asn()])],
            }),
            next_hop,
        ],
        Role::Flow => Vec::new(),
    }
}

fn push_message(out: &mut Vec<u8>, message: Message) {
    let encoded = encode_message(&message).expect("encode fleet message");
    out.extend_from_slice(&encoded);
}

fn push_v4(out: &mut Vec<u8>, spec: Spec, lo: u32, hi: u32) {
    let attrs = source_attrs(spec);
    let chunk = u32::try_from(NLRI_PER_MSG).expect("packing");
    let mut start = lo;
    while start < hi {
        let end = start.saturating_add(chunk).min(hi);
        let entries: Vec<Ipv4NlriEntry> = (start..end)
            .map(|index| Ipv4NlriEntry {
                path_id: 0,
                prefix: base_prefix(index),
            })
            .collect();
        let message = Message::Update(UpdateMessage::build(
            &entries,
            &[],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        ));
        push_message(out, message);
        start = end;
    }
}

fn push_v6(out: &mut Vec<u8>, spec: Spec) {
    let mut attrs = source_attrs(spec);
    attrs.retain(|attribute| !matches!(attribute, PathAttribute::NextHop(_)));
    let next_hop = IpAddr::V6(stub_next_hop6(spec.id));
    let chunk = u32::try_from(NLRI6_PER_MSG).expect("packing");
    let mut start = 0;
    while start < RR_ROUTES {
        let end = start.saturating_add(chunk).min(RR_ROUTES);
        let entries: Vec<NlriEntry> = (start..end)
            .map(|index| NlriEntry {
                path_id: 0,
                prefix: Prefix::V6(base_prefix6(index)),
            })
            .collect();
        let mut attrs = attrs.clone();
        attrs.push(PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
            Afi::Ipv6,
            next_hop,
            entries,
        ))));
        let message = Message::Update(UpdateMessage::build(
            &[],
            &[],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        ));
        push_message(out, message);
        start = end;
    }
}

fn eor_message(afi: Afi, safi: Safi) -> Message {
    if matches!((afi, safi), (Afi::Ipv4, Safi::Unicast)) {
        return Message::Update(UpdateMessage::build(
            &[],
            &[],
            &[],
            true,
            false,
            Ipv4UnicastMode::Body,
        ));
    }
    let mut unreach = MpUnreachNlri::unicast(afi, Vec::new());
    unreach.safi = safi;
    Message::Update(UpdateMessage::build(
        &[],
        &[],
        &[PathAttribute::MpUnreachNlri(Box::new(unreach))],
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

/// Encoded source announcements followed by an EOR for every negotiated
/// family. Receivers (and FlowSpec sessions) send only the EORs.
pub(super) fn feed(spec: Spec) -> Vec<u8> {
    let mut out = Vec::new();
    match spec.role {
        Role::Rr => {
            if spec.id == spec.n + 200 {
                push_v4(&mut out, spec, 0, RR_ROUTES);
            } else if spec.id == spec.n + 201 {
                push_v6(&mut out, spec);
            }
        }
        Role::Rs if spec.id < spec.n => {
            let (lo, hi) = rs_slice(spec.n, spec.id);
            push_v4(&mut out, spec, lo, hi);
        }
        Role::Rs | Role::Flow => {}
    }
    for &(afi, safi) in spec.families() {
        push_message(&mut out, eor_message(afi, safi));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbgpd_wire::ExtendedCommunity;

    fn decode_all(bytes: Vec<u8>) -> Vec<Message> {
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&bytes);
        let mut messages = Vec::new();
        while !buf.is_empty() {
            let total = usize::from(
                peek_message_length(&buf, MAX_MESSAGE_LEN)
                    .expect("header")
                    .expect("complete header"),
            );
            let mut frame = buf.split_to(total).freeze();
            messages.push(decode_message(&mut frame, MAX_MESSAGE_LEN).expect("decode"));
        }
        messages
    }

    fn apply(table: &mut Table, receiver: Spec, bytes: Vec<u8>) {
        for message in decode_all(bytes) {
            match message {
                Message::Update(update) => table.update(receiver, &update),
                other => panic!("unexpected message {other:?}"),
            }
        }
    }

    fn v4_attrs(communities: Vec<u32>) -> Vec<PathAttribute> {
        let mut attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 9, 0, 1)),
        ];
        if !communities.is_empty() {
            attrs.push(PathAttribute::Communities(communities));
        }
        attrs
    }

    fn announce_v4(index: u32, communities: Vec<u32>) -> UpdateMessage {
        let entry = Ipv4NlriEntry {
            path_id: 0,
            prefix: base_prefix(index),
        };
        UpdateMessage::build(
            &[entry],
            &[],
            &v4_attrs(communities),
            true,
            false,
            Ipv4UnicastMode::Body,
        )
    }

    fn withdraw_v4(index: u32) -> UpdateMessage {
        let entry = Ipv4NlriEntry {
            path_id: 0,
            prefix: base_prefix(index),
        };
        UpdateMessage::build(&[], &[entry], &[], true, false, Ipv4UnicastMode::Body)
    }

    fn flow_rule(index: u32) -> FlowSpecRule {
        FlowSpecRule {
            components: vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(
                base_prefix(index),
            ))],
        }
    }

    fn flow_message(indices: &[u32], tag: bool, discard: bool) -> UpdateMessage {
        let rules: Vec<FlowSpecRule> = indices.iter().copied().map(flow_rule).collect();
        let mut mp = MpReachNlri::unicast(Afi::Ipv4, IpAddr::V4(Ipv4Addr::UNSPECIFIED), Vec::new());
        mp.safi = Safi::FlowSpec;
        mp.flowspec_announced = rules;
        let mut attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
        ];
        if tag {
            attrs.push(PathAttribute::Communities(vec![TAG_COMMUNITY]));
        }
        if discard {
            let community =
                ExtendedCommunity::from_flowspec_action(&FlowSpecAction::TrafficRateBytes {
                    asn: 0,
                    rate: 0.0,
                });
            attrs.push(PathAttribute::ExtendedCommunities(vec![community]));
        }
        attrs.push(PathAttribute::MpReachNlri(Box::new(mp)));
        UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body)
    }

    fn flow_withdraw(index: u32) -> UpdateMessage {
        let mut mp = MpUnreachNlri::unicast(Afi::Ipv4, Vec::new());
        mp.safi = Safi::FlowSpec;
        mp.flowspec_withdrawn = vec![flow_rule(index)];
        UpdateMessage::build(
            &[],
            &[],
            &[PathAttribute::MpUnreachNlri(Box::new(mp))],
            true,
            false,
            Ipv4UnicastMode::Body,
        )
    }

    #[test]
    fn rr_feed_exact_duplicate_and_withdrawal() {
        let receiver = Spec {
            role: Role::Rr,
            id: 0,
            n: 4,
        };
        let first = Spec {
            role: Role::Rr,
            id: receiver.n + 200,
            n: receiver.n,
        };
        let second = Spec {
            role: Role::Rr,
            id: receiver.n + 201,
            n: receiver.n,
        };
        let mut table = Table::default();
        assert!(!table.exact(receiver, false));
        apply(&mut table, receiver, feed(first));
        assert_eq!(table.count(), RR_LEN);
        assert!(!table.exact(receiver, false));
        apply(&mut table, receiver, feed(second));
        assert_eq!(table.count(), 2 * RR_LEN);
        assert!(table.exact(receiver, false));
        assert!(!table.exact(receiver, true));

        // Duplicate with the toggle community changes no count, but breaks untagged exactness.
        table.update(receiver, &announce_v4(0, vec![TAG_COMMUNITY]));
        assert_eq!(table.count(), 2 * RR_LEN);
        assert!(!table.exact(receiver, false));
        table.update(receiver, &announce_v4(0, Vec::new()));
        assert!(table.exact(receiver, false));

        // Missing key, duplicate withdrawal, then restore.
        table.update(receiver, &withdraw_v4(0));
        assert_eq!(table.count(), 2 * RR_LEN - 1);
        assert!(!table.exact(receiver, false));
        table.update(receiver, &withdraw_v4(0));
        assert_eq!(table.count(), 2 * RR_LEN - 1);
        table.update(receiver, &announce_v4(0, Vec::new()));
        assert_eq!(table.count(), 2 * RR_LEN);
        assert!(table.exact(receiver, false));

        // Out-of-range key is rejected and poisons exactness.
        table.update(receiver, &announce_v4(RR_ROUTES, Vec::new()));
        assert_eq!(table.count(), 2 * RR_LEN);
        assert!(!table.exact(receiver, false));
    }

    fn ordered_mp_update(
        reach: PathAttribute,
        unreach: PathAttribute,
        reach_first: bool,
    ) -> UpdateMessage {
        let mut attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
        ];
        if reach_first {
            attrs.extend([reach, unreach]);
        } else {
            attrs.extend([unreach, reach]);
        }
        UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body)
    }

    fn reach_and_unreach(indices: &[u32], reach_first: bool) -> UpdateMessage {
        let mut reach =
            MpReachNlri::unicast(Afi::Ipv4, IpAddr::V4(Ipv4Addr::UNSPECIFIED), Vec::new());
        reach.safi = Safi::FlowSpec;
        reach.flowspec_announced = indices.iter().copied().map(flow_rule).collect();
        let mut unreach = MpUnreachNlri::unicast(Afi::Ipv4, Vec::new());
        unreach.safi = Safi::FlowSpec;
        unreach.flowspec_withdrawn = indices.iter().copied().map(flow_rule).collect();
        ordered_mp_update(
            PathAttribute::MpReachNlri(Box::new(reach)),
            PathAttribute::MpUnreachNlri(Box::new(unreach)),
            reach_first,
        )
    }

    fn reach_and_unreach_v6(index: u32, reach_first: bool) -> UpdateMessage {
        let entry = NlriEntry {
            path_id: 0,
            prefix: Prefix::V6(base_prefix6(index)),
        };
        let reach = MpReachNlri::unicast(Afi::Ipv6, IpAddr::V6(stub_next_hop6(0)), vec![entry]);
        let unreach = MpUnreachNlri::unicast(Afi::Ipv6, vec![entry]);
        ordered_mp_update(
            PathAttribute::MpReachNlri(Box::new(reach)),
            PathAttribute::MpUnreachNlri(Box::new(unreach)),
            reach_first,
        )
    }

    #[test]
    fn mp_unreach_precedes_mp_reach_in_both_attribute_orders() {
        let flow_receiver = Spec {
            role: Role::Flow,
            id: 0,
            n: 10,
        };
        let rr_receiver = Spec {
            role: Role::Rr,
            id: 0,
            n: 10,
        };
        for reach_first in [true, false] {
            let mut table = Table::default();
            table.update(flow_receiver, &reach_and_unreach(&[7], reach_first));
            assert_eq!(table.count(), 1, "flow reach_first={reach_first}");
            assert_eq!(
                table.rows[7] & PRESENT,
                PRESENT,
                "flow reach_first={reach_first}"
            );

            let mut table = Table::default();
            table.update(rr_receiver, &reach_and_unreach_v6(7, reach_first));
            assert_eq!(table.count(), 1, "v6 reach_first={reach_first}");
            assert_eq!(
                table.rows[RR_LEN + 7] & PRESENT,
                PRESENT,
                "v6 reach_first={reach_first}"
            );
        }
    }

    #[test]
    fn flow_table_requires_discard_and_exact_tag() {
        let receiver = Spec {
            role: Role::Flow,
            id: 0,
            n: 10,
        };
        let mut table = Table::default();
        assert!(!table.exact(receiver, true));
        for start in (0..FLOW_RULES).step_by(200) {
            let indices: Vec<u32> = (start..(start + 200).min(FLOW_RULES)).collect();
            table.update(receiver, &flow_message(&indices, true, true));
        }
        assert_eq!(table.count(), FLOW_LEN);
        assert!(table.exact(receiver, true));
        assert!(!table.exact(receiver, false));

        // Wrong tag on one key: neither expected tag value is exact.
        table.update(receiver, &flow_message(&[0], false, true));
        assert_eq!(table.count(), FLOW_LEN);
        assert!(!table.exact(receiver, true));
        assert!(!table.exact(receiver, false));
        table.update(receiver, &flow_message(&[0], true, true));
        assert!(table.exact(receiver, true));

        // Missing discard action.
        table.update(receiver, &flow_message(&[1], true, false));
        assert!(!table.exact(receiver, true));
        table.update(receiver, &flow_message(&[1], true, true));
        assert!(table.exact(receiver, true));

        // Withdrawal, duplicate withdrawal, restore.
        table.update(receiver, &flow_withdraw(1));
        assert_eq!(table.count(), FLOW_LEN - 1);
        assert!(!table.exact(receiver, true));
        table.update(receiver, &flow_withdraw(1));
        assert_eq!(table.count(), FLOW_LEN - 1);
        table.update(receiver, &flow_message(&[1], true, true));
        assert_eq!(table.count(), FLOW_LEN);
        assert!(table.exact(receiver, true));

        // Out-of-range rule is rejected.
        table.update(receiver, &flow_message(&[FLOW_RULES], true, true));
        assert_eq!(table.count(), FLOW_LEN);
        assert!(!table.exact(receiver, true));
    }

    #[test]
    fn rs_slices_owner_and_member_communities() {
        for n in [1u32, 2, 3, 7, 1800] {
            for session in 0..n {
                let (lo, hi) = rs_slice(n, session);
                if lo < hi {
                    assert_eq!(rs_owner(n, lo), session, "n={n} session={session}");
                    assert_eq!(rs_owner(n, hi - 1), session, "n={n} session={session}");
                }
            }
            assert_eq!(rs_slice(n, n - 1).1, RS_ROUTES);
        }
        // Source session 2 (member 1) owns 75000..112499 at n=4.
        assert_eq!(rs_owner(4, 75_000), 2);
        assert_eq!(rs_expected_community(4, 75_000), Some(MEMBER_COMMUNITY | 2));

        let receiver = Spec {
            role: Role::Rs,
            id: 0,
            n: 4,
        };
        let mut table = Table::default();
        let good = rs_expected_community(4, 75_000).unwrap();
        table.update(receiver, &announce_v4(75_000, vec![good]));
        assert_eq!(table.count(), 1);
        assert_eq!(table.rows[75_000] & BAD, 0);
        table.update(receiver, &announce_v4(75_000, vec![MEMBER_COMMUNITY | 1]));
        assert_eq!(table.count(), 1);
        assert_ne!(table.rows[75_000] & BAD, 0);
        table.update(receiver, &announce_v4(75_000, vec![good]));
        assert_eq!(table.rows[75_000] & BAD, 0);
    }

    #[test]
    fn rs_own_session_is_suppressed_by_exact() {
        let receiver = Spec {
            role: Role::Rs,
            id: 0,
            n: 1,
        };
        let mut table = Table::default();
        assert!(table.exact(receiver, false));
        let own = rs_expected_community(1, 0).unwrap();
        table.update(receiver, &announce_v4(0, vec![own]));
        assert_eq!(table.count(), 1);
        assert!(!table.exact(receiver, false));
        table.update(receiver, &withdraw_v4(0));
        assert_eq!(table.count(), 0);
        assert!(table.exact(receiver, false));
    }
}
