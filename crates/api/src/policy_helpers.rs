//! Shared helpers for policy proto ↔ domain conversion.
//!
//! Used by both `PolicyService` and `PeerGroupService` to avoid
//! duplicating statement validation and conversion logic.

use tonic::Status;

use crate::peer_types::{PolicyAsPathPrependConfig, PolicyStatementDefinition};
use crate::proto;

pub(crate) fn validate_policy_action(action: &str) -> Result<(), Status> {
    match action {
        "permit" | "deny" => Ok(()),
        other => Err(Status::invalid_argument(format!(
            "invalid policy action {other:?}, expected \"permit\" or \"deny\""
        ))),
    }
}

pub(crate) fn proto_statement_to_input(
    statement: proto::PolicyStatement,
) -> Result<PolicyStatementDefinition, Status> {
    validate_policy_action(&statement.action)?;
    let ge = statement
        .ge
        .map(u8::try_from)
        .transpose()
        .map_err(|_| Status::invalid_argument("ge exceeds u8 range"))?;
    let le = statement
        .le
        .map(u8::try_from)
        .transpose()
        .map_err(|_| Status::invalid_argument("le exceeds u8 range"))?;
    let set_as_path_prepend = statement
        .set_as_path_prepend
        .map(|prepend| {
            u8::try_from(prepend.count)
                .map(|count| PolicyAsPathPrependConfig {
                    asn: prepend.asn,
                    count,
                })
                .map_err(|_| Status::invalid_argument("set_as_path_prepend.count exceeds u8 range"))
        })
        .transpose()?;

    // Supported EVPN route types are 1..=6 (RFC 7432 §7 / RFC 9136 /
    // RFC 9251). The field has presence, so an explicit 0 is
    // distinguishable from unset and is rejected like any other
    // out-of-range value rather than silently matching nothing.
    if let Some(value) = statement.match_evpn_route_type
        && !(1..=6).contains(&value)
    {
        return Err(Status::invalid_argument(format!(
            "match_evpn_route_type {value} is outside the supported range 1-6"
        )));
    }
    let match_evpn_route_type = statement
        .match_evpn_route_type
        .map(u8::try_from)
        .transpose()
        .map_err(|_| Status::invalid_argument("match_evpn_route_type exceeds u8 range"))?;

    Ok(PolicyStatementDefinition {
        action: statement.action,
        prefix: statement.prefix,
        ge,
        le,
        match_community: statement.match_community,
        match_as_path: statement.match_as_path,
        match_neighbor_set: statement.match_neighbor_set,
        match_route_type: statement.match_route_type,
        match_evpn_route_type,
        match_as_path_length_ge: statement.match_as_path_length_ge,
        match_as_path_length_le: statement.match_as_path_length_le,
        match_local_pref_ge: statement.match_local_pref_ge,
        match_local_pref_le: statement.match_local_pref_le,
        match_med_ge: statement.match_med_ge,
        match_med_le: statement.match_med_le,
        match_next_hop: statement.match_next_hop,
        match_rpki_validation: statement.match_rpki_validation,
        match_aspa_validation: statement.match_aspa_validation,
        set_local_pref: statement.set_local_pref,
        set_med: statement.set_med,
        set_next_hop: statement.set_next_hop,
        set_community_add: statement.set_community_add,
        set_community_remove: statement.set_community_remove,
        set_as_path_prepend,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_conversion_rejects_field_overflows() {
        for (statement, expected) in [
            (
                proto::PolicyStatement {
                    action: "permit".into(),
                    ge: Some(256),
                    ..Default::default()
                },
                "ge exceeds u8 range",
            ),
            (
                proto::PolicyStatement {
                    action: "permit".into(),
                    le: Some(256),
                    ..Default::default()
                },
                "le exceeds u8 range",
            ),
            (
                proto::PolicyStatement {
                    action: "permit".into(),
                    set_as_path_prepend: Some(proto::AsPathPrepend {
                        asn: 64512,
                        count: 256,
                    }),
                    ..Default::default()
                },
                "set_as_path_prepend.count exceeds u8 range",
            ),
        ] {
            let error = proto_statement_to_input(statement).unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert_eq!(error.message(), expected);
        }
    }

    #[test]
    fn statement_conversion_accepts_supported_evpn_route_types() {
        for route_type in 1..=6u32 {
            let input = proto_statement_to_input(proto::PolicyStatement {
                action: "permit".into(),
                match_evpn_route_type: Some(route_type),
                ..Default::default()
            })
            .unwrap();
            assert_eq!(
                input.match_evpn_route_type,
                Some(u8::try_from(route_type).unwrap())
            );
        }
        for invalid in [0, 7] {
            let error = proto_statement_to_input(proto::PolicyStatement {
                action: "permit".into(),
                match_evpn_route_type: Some(invalid),
                ..Default::default()
            })
            .unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
        }
    }
}
