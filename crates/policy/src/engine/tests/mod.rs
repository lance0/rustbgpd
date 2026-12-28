use std::net::Ipv4Addr;

use rustbgpd_wire::Ipv4Prefix;

use super::*;

mod as_path_length;
mod aspath_regex;
mod chain;
mod community;
mod evaluation_boundaries;
mod evpn_route_type;
mod guard_render;
mod hit_counters;
mod ir_parity;
mod large_community;
mod modifications;
mod neighbor_set;
mod next_hop_reach;
mod peer_context;
mod prefix;
mod rpki;
mod short_circuit;
mod statement_trace;
mod warm_checkpoint;

fn v4_prefix(addr: [u8; 4], len: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(
        Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]),
        len,
    ))
}

fn v4_entry(addr: [u8; 4], len: u8) -> Prefix {
    v4_prefix(addr, len)
}

fn ctx<'a>(
    prefix: Prefix,
    extended_communities: &'a [ExtendedCommunity],
    communities: &'a [u32],
    large_communities: &'a [LargeCommunity],
    as_path_str: &'a str,
    as_path_len: usize,
    validation_state: RpkiValidation,
) -> RouteContext<'a> {
    RouteContext {
        prefix: Some(prefix),
        next_hop: None,
        extended_communities,
        communities,
        large_communities,
        as_path_str,
        as_path: None,
        as_path_len,
        origin_asn: None,
        validation_state,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        peer_address: None,
        peer_asn: None,
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: None,
        med: None,
    }
}

/// Evaluate `policy` the way the daemon does: as a one-policy
/// [`PolicyChain`] through the compiled IR.
fn eval(policy: &Policy, ctx: &RouteContext<'_>) -> PolicyResult {
    PolicyChain::new(vec![policy.clone()]).evaluate(ctx)
}

/// [`eval`] for an optional policy over a route built from these
/// dimensions; `None` permits, like an absent chain.
#[expect(
    clippy::too_many_arguments,
    reason = "test helper exposes the RouteContext dimensions each case varies"
)]
fn evaluate_policy(
    policy: Option<&Policy>,
    prefix: Prefix,
    extended_communities: &[ExtendedCommunity],
    communities: &[u32],
    large_communities: &[LargeCommunity],
    as_path_str: &str,
    as_path_len: usize,
    validation_state: RpkiValidation,
) -> PolicyResult {
    let chain = policy.map(|policy| PolicyChain::new(vec![policy.clone()]));
    super::evaluate_chain(
        chain.as_ref(),
        &ctx(
            prefix,
            extended_communities,
            communities,
            large_communities,
            as_path_str,
            as_path_len,
            validation_state,
        ),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "test helper exposes the RouteContext dimensions each case varies"
)]
fn evaluate_chain(
    chain: Option<&PolicyChain>,
    prefix: Prefix,
    extended_communities: &[ExtendedCommunity],
    communities: &[u32],
    large_communities: &[LargeCommunity],
    as_path_str: &str,
    as_path_len: usize,
    validation_state: RpkiValidation,
) -> PolicyResult {
    super::evaluate_chain(
        chain,
        &ctx(
            prefix,
            extended_communities,
            communities,
            large_communities,
            as_path_str,
            as_path_len,
            validation_state,
        ),
    )
}

fn stmt(
    prefix: Option<Prefix>,
    action: PolicyAction,
    community: Vec<CommunityMatch>,
) -> PolicyStatement {
    PolicyStatement {
        prefix,
        ge: None,
        le: None,
        action,
        match_community: community,
        match_as_path: None,
        match_neighbor_set: None,
        match_route_type: None,
        match_evpn_route_type: None,
        match_rpki_validation: None,
        match_aspa_validation: None,
        match_as_path_length_ge: None,
        match_as_path_length_le: None,
        match_local_pref_ge: None,
        match_local_pref_le: None,
        match_med_ge: None,
        match_med_le: None,
        match_next_hop: None,
        modifications: RouteModifications::default(),
    }
}

fn make_rt(asn: u16, value: u32) -> ExtendedCommunity {
    let mut b = [0u8; 8];
    b[0] = 0x00;
    b[1] = 0x02;
    b[2..4].copy_from_slice(&asn.to_be_bytes());
    b[4..8].copy_from_slice(&value.to_be_bytes());
    ExtendedCommunity::new(u64::from_be_bytes(b))
}

fn make_ro(asn: u16, value: u32) -> ExtendedCommunity {
    let mut b = [0u8; 8];
    b[0] = 0x00;
    b[1] = 0x03;
    b[2..4].copy_from_slice(&asn.to_be_bytes());
    b[4..8].copy_from_slice(&value.to_be_bytes());
    ExtendedCommunity::new(u64::from_be_bytes(b))
}

fn make_rt_as4(asn: u32, value: u16) -> ExtendedCommunity {
    let mut b = [0u8; 8];
    b[0] = 0x02;
    b[1] = 0x02;
    b[2..6].copy_from_slice(&asn.to_be_bytes());
    b[6..8].copy_from_slice(&value.to_be_bytes());
    ExtendedCommunity::new(u64::from_be_bytes(b))
}
