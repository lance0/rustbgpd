//! OPEN message validation and capability negotiation (RFC 4271 §4.2, §6.2).

use std::collections::HashMap;

use bytes::Bytes;

use rustbgpd_wire::constants::capability_code;
use rustbgpd_wire::notification::{NotificationCode, open_subcode};
use rustbgpd_wire::{
    AddPathFamily, AddPathMode, Afi, BgpRole, Capability, ExtendedNextHopFamily,
    NotificationMessage, OpenMessage, OrfCapEntry, OrfType, Safi,
};

use crate::action::NegotiatedSession;
use crate::config::{PeerConfig, graceful_restart_preserves_family};

/// Validate a received OPEN message against our configuration and negotiate
/// session parameters.
///
/// On success, returns the [`NegotiatedSession`] to be used once the
/// handshake completes.  On failure, returns a [`NotificationMessage`] that
/// should be sent to the peer before tearing down the connection.
///
/// # Errors
///
/// Returns a [`NotificationMessage`] when the OPEN fails validation:
/// unsupported version, unacceptable hold time, bad BGP identifier,
/// bad peer AS (including AS 0), malformed capability value (subcode 0), or
/// role mismatch (subcode 11). Missing required families or no common family
/// produce Unsupported Capability (subcode 7), with the missing required
/// families or the locally offered families encoded as multiprotocol
/// capabilities in the data field.
#[expect(
    clippy::too_many_lines,
    reason = "OPEN validation keeps negotiation logic together for protocol correctness"
)]
pub fn validate_open(
    open: &OpenMessage,
    config: &PeerConfig,
) -> Result<NegotiatedSession, NotificationMessage> {
    // RFC 4271 §6.2 — version must be 4
    if open.version != 4 {
        return Err(NotificationMessage::new(
            NotificationCode::OpenMessage,
            open_subcode::UNSUPPORTED_VERSION,
            // Data: two octets of the highest supported version
            Bytes::from_static(&[0, 4]),
        ));
    }

    // RFC 4271 §6.2 — hold time: 0 or >= 3
    if open.hold_time != 0 && open.hold_time < 3 {
        return Err(NotificationMessage::new(
            NotificationCode::OpenMessage,
            open_subcode::UNACCEPTABLE_HOLD_TIME,
            Bytes::new(),
        ));
    }

    // RFC 4271 §6.2 permits rejecting a locally unacceptable proposed
    // Hold Time with OPEN Message Error / Unacceptable Hold Time.
    if config
        .min_hold_time
        .is_some_and(|minimum| open.hold_time < minimum)
    {
        return Err(NotificationMessage::new(
            NotificationCode::OpenMessage,
            open_subcode::UNACCEPTABLE_HOLD_TIME,
            Bytes::new(),
        ));
    }

    // RFC 4271 §6.2 — BGP Identifier must not be zero
    if open.bgp_identifier == std::net::Ipv4Addr::UNSPECIFIED {
        return Err(NotificationMessage::new(
            NotificationCode::OpenMessage,
            open_subcode::BAD_BGP_IDENTIFIER,
            Bytes::new(),
        ));
    }
    // Determine peer's true ASN: prefer 4-octet capability, fall back to my_as.
    let peer_asn = open.four_byte_as();

    // RFC 7607 section 2: AS 0 is never a valid peer identity. Check both
    // OPEN representations before the dynamic-neighbor wildcard below.
    if open.my_as == 0 || peer_asn == 0 {
        return Err(NotificationMessage::new(
            NotificationCode::OpenMessage,
            open_subcode::BAD_PEER_AS,
            Bytes::new(),
        ));
    }

    // Verify peer ASN matches our configuration. `remote_asn = "external"`
    // accepts any ASN except our own; otherwise remote_asn == 0 is the
    // dynamic-neighbor sentinel and accepts any ASN from OPEN.
    let asn_mismatch = if config.remote_asn_external {
        peer_asn == config.local_asn || (config.global_asn != 0 && peer_asn == config.global_asn)
    } else {
        config.remote_asn != 0 && peer_asn != config.remote_asn
    };
    if asn_mismatch {
        return Err(NotificationMessage::new(
            NotificationCode::OpenMessage,
            open_subcode::BAD_PEER_AS,
            Bytes::new(),
        ));
    }

    // RFC 6286 section 2.2: equal identifiers are invalid only for iBGP.
    if peer_asn == config.local_asn && open.bgp_identifier == config.local_router_id {
        return Err(NotificationMessage::new(
            NotificationCode::OpenMessage,
            open_subcode::BAD_BGP_IDENTIFIER,
            Bytes::new(),
        ));
    }

    // RFC 4271 §6.2: a recognized optional parameter that is malformed gets
    // OPEN Message Error / Unspecific (0), as FRR and BIRD send.
    if malformed_per_family_capability(open) {
        return Err(NotificationMessage::new(
            NotificationCode::OpenMessage,
            0,
            Bytes::new(),
        ));
    }

    let remote_role = validate_role_capability(open, config)?;

    // Negotiate hold time
    let hold_time = negotiate_hold_time(config.hold_time, open.hold_time);
    let keepalive_interval = if hold_time == 0 { 0 } else { hold_time / 3 };

    // Detect whether both sides support 4-octet AS
    let peer_has_four_octet = open
        .capabilities
        .iter()
        .any(|c| matches!(c, Capability::FourOctetAs { .. }));
    let four_octet_as = peer_has_four_octet; // we always advertise it

    // Intersect address families: only families both sides advertise
    let negotiated_families = intersect_families(config, &open.capabilities);

    // RFC 5492 §3: a speaker may reject an OPEN when a capability it needs
    // was not advertised. Compare against the final negotiated set so the
    // RFC 4760 §8 capability-less IPv4 compatibility rule is honored.
    let missing_required: Vec<_> = config
        .required_families
        .iter()
        .copied()
        .filter(|family| !negotiated_families.contains(family))
        .collect();
    if !missing_required.is_empty() {
        let mut data = bytes::BytesMut::new();
        for (afi, safi) in missing_required {
            let _ = (Capability::MultiProtocol { afi, safi }).encode(&mut data);
        }
        return Err(NotificationMessage::new(
            NotificationCode::OpenMessage,
            open_subcode::UNSUPPORTED_CAPABILITY,
            data.freeze(),
        ));
    }

    // No common address family: nothing could ever be exchanged on this
    // session. Reject with OPEN error / Unsupported Capability, matching
    // FRR's "Configured AFI/SAFIs do not overlap with received MP
    // capabilities" behavior. Per RFC 5492 §5 the Data field lists the
    // Multiprotocol capabilities this speaker required and the peer did
    // not offer.
    if negotiated_families.is_empty() {
        let mut data = bytes::BytesMut::new();
        for (afi, safi) in config.effective_families() {
            // Encoding a MultiProtocol capability into a fresh buffer
            // cannot fail; skip rather than mask the NOTIFICATION if it
            // ever does.
            let _ = (Capability::MultiProtocol { afi, safi }).encode(&mut data);
        }
        return Err(NotificationMessage::new(
            NotificationCode::OpenMessage,
            open_subcode::UNSUPPORTED_CAPABILITY,
            data.freeze(),
        ));
    }

    // Extract Graceful Restart capability from peer
    let (
        mut peer_gr_capable,
        peer_restart_state,
        peer_notification,
        peer_restart_time,
        peer_gr_families,
    ) = open
        .capabilities
        .iter()
        // RFC 4724 section 3 requires duplicate instances to be ignored
        // except for the last one carried in the OPEN.
        .rev()
        .find_map(|c| match c {
            Capability::GracefulRestart {
                restart_state,
                notification,
                restart_time,
                families,
            } => Some((
                true,
                *restart_state,
                *notification,
                *restart_time,
                families.clone(),
            )),
            _ => None,
        })
        .unwrap_or_default();
    let peer_gr_families: Vec<_> = peer_gr_families
        .into_iter()
        .filter(|family| {
            let key = (family.afi, family.safi);
            negotiated_families.contains(&key) && graceful_restart_preserves_family(key)
        })
        .collect();
    // RFC 9494 §4.1/§4.5: LLGR is disregarded only when the GR capability
    // is absent. A GR capability that lists no usable family still carries
    // LLGR: §4.1 names "omitting all AFIs/SAFIs from the GR Capability" as
    // the way to skip the GR phase, and §4.2 deems the Restart Time zero for
    // every unlisted family.
    let peer_advertised_gr = peer_gr_capable;
    peer_gr_capable = peer_gr_capable && !peer_gr_families.is_empty();

    // Extract Long-Lived Graceful Restart capability (RFC 9494). It does not
    // say which of several instances counts; take the last, as above.
    let (peer_llgr_capable, peer_llgr_families) = if peer_advertised_gr {
        open.capabilities
            .iter()
            .rev()
            .find_map(|c| match c {
                Capability::LongLivedGracefulRestart(families) => Some((true, families.clone())),
                _ => None,
            })
            .unwrap_or((false, Vec::new()))
    } else {
        (false, Vec::new())
    };
    let peer_llgr_families: Vec<_> = peer_llgr_families
        .into_iter()
        .filter(|family| {
            let key = (family.afi, family.safi);
            negotiated_families.contains(&key) && graceful_restart_preserves_family(key)
        })
        .collect();
    // Without a GR-listed family, retaining this peer's routes requires
    // a positive LLST (§4.2). Keep zero-time tuples for re-establishment.
    let peer_llgr_capable = peer_llgr_capable
        && !peer_llgr_families.is_empty()
        && (peer_gr_capable || peer_llgr_families.iter().any(|f| f.stale_time > 0));

    let peer_route_refresh = open
        .capabilities
        .iter()
        .any(|c| matches!(c, Capability::RouteRefresh));

    let peer_enhanced_route_refresh = open
        .capabilities
        .iter()
        .any(|c| matches!(c, Capability::EnhancedRouteRefresh));

    let peer_extended_message = open
        .capabilities
        .iter()
        .any(|c| matches!(c, Capability::ExtendedMessage));

    let our_extended_nexthop_caps = config.extended_nexthop_capabilities();
    let peer_extended_nexthop_caps: Vec<ExtendedNextHopFamily> = open
        .capabilities
        .iter()
        .filter_map(|c| match c {
            Capability::ExtendedNextHop(families) => Some(families.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect();
    // RFC 8950 applies per negotiated NLRI AFI/SAFI: keep only families both
    // sides advertised in MultiProtocol, as the GR and LLGR filters above do.
    let extended_nexthop_families: HashMap<(Afi, Safi), Afi> =
        negotiate_extended_nexthop(&our_extended_nexthop_caps, &peer_extended_nexthop_caps)
            .into_iter()
            .filter(|(family, _)| negotiated_families.contains(family))
            .collect();

    // Negotiate Add-Path (RFC 7911)
    let our_add_path_caps = config.add_path_capabilities();
    let peer_add_path_caps: Vec<AddPathFamily> = open
        .capabilities
        .iter()
        .filter_map(|c| match c {
            Capability::AddPath(families) => Some(families.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect();
    // RFC 7911 applies per negotiated AFI/SAFI: keep only families both sides
    // advertised in MultiProtocol, as the GR and LLGR filters above do.
    let add_path_families: HashMap<(Afi, Safi), AddPathMode> =
        negotiate_add_path(&our_add_path_caps, &peer_add_path_caps)
            .into_iter()
            .filter(|(family, _)| negotiated_families.contains(family))
            .collect();
    let peer_paths_limits: HashMap<(Afi, Safi), u16> = open
        .capabilities
        .iter()
        .filter_map(|cap| match cap {
            Capability::PathsLimit(families) => Some(families.as_slice()),
            _ => None,
        })
        .flatten()
        .filter(|entry| entry.receive_limit != 0)
        .fold(HashMap::new(), |mut limits, entry| {
            limits
                .entry((entry.afi, entry.safi))
                .or_insert(entry.receive_limit);
            limits
        });
    let configured_send_max = if config.add_path_send_max == 0 {
        u32::MAX
    } else {
        config.add_path_send_max
    };
    let effective_add_path_send_limits = add_path_families
        .iter()
        .filter(|(_, mode)| matches!(mode, AddPathMode::Send | AddPathMode::Both))
        .map(|(family, _)| {
            let effective = peer_paths_limits
                .get(family)
                .map_or(configured_send_max, |limit| {
                    configured_send_max.min(u32::from(*limit))
                });
            (*family, effective)
        })
        .collect();

    // Negotiate Outbound Route Filtering receive (RFC 5291). We advertise the
    // Receive role for Address-Prefix ORF (type 64); ORF-receive is active for
    // a family only if the peer advertised the Send (or Both) role for it.
    let our_orf_caps = config.orf_capabilities();
    let peer_orf_caps: Vec<OrfCapEntry> = open
        .capabilities
        .iter()
        .filter_map(|c| match c {
            Capability::OutboundRouteFilter(entries) => Some(entries.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    // ORF entries arrive only in ROUTE-REFRESH (RFC 5291 §4), which is
    // ignored for a family outside the MultiProtocol intersection (RFC 2918
    // §4): keep only negotiated families, as the filters above do.
    let negotiated_orf_recv: Vec<(Afi, Safi)> =
        negotiate_orf_receive(&our_orf_caps, &peer_orf_caps)
            .into_iter()
            .filter(|family| negotiated_families.contains(family))
            .collect();

    Ok(NegotiatedSession {
        peer_asn,
        peer_router_id: open.bgp_identifier,
        hold_time,
        keepalive_interval,
        peer_capabilities: open.capabilities.clone(),
        local_role: config.local_role,
        remote_role,
        role_negotiated: config.local_role.is_some() && remote_role.is_some(),
        four_octet_as,
        negotiated_families,
        peer_gr_capable,
        peer_restart_state,
        peer_restart_time,
        peer_gr_families,
        // RFC 8538 negotiates Notification GR through the two advertised
        // N bits, independently of which peer families we can retain. A
        // helper-only peer can retain our routes despite an empty GR list.
        peer_notification_gr: peer_notification
            && config.local_capabilities().iter().any(|capability| {
                matches!(
                    capability,
                    Capability::GracefulRestart {
                        notification: true,
                        ..
                    }
                )
            }),
        peer_llgr_capable,
        peer_llgr_families,
        peer_route_refresh,
        peer_enhanced_route_refresh,
        peer_extended_message,
        link_local_next_hop: config.link_local_next_hop
            && open
                .capabilities
                .iter()
                .any(|c| matches!(c, Capability::LinkLocalNextHop)),
        extended_nexthop_families,
        add_path_families,
        peer_paths_limits,
        effective_add_path_send_limits,
        negotiated_orf_recv,
    })
}

/// Compute the (AFI,SAFI) families where rustbgpd will receive Address-Prefix
/// ORF entries from the peer (RFC 5291 §6 capability intersection): we
/// advertised the Receive role for ORF-Type 64 and the peer advertised the
/// Send (or Both) role for the same family. Only the standard type 64 is
/// considered — rustbgpd never advertises the legacy type 128.
fn negotiate_orf_receive(ours: &[OrfCapEntry], peer: &[OrfCapEntry]) -> Vec<(Afi, Safi)> {
    ours.iter()
        .filter(|our| {
            our.orf_types
                .iter()
                .any(|t| t.orf_type == OrfType::AddressPrefix && t.send_receive.can_receive())
        })
        .filter(|our| {
            peer.iter().any(|p| {
                p.afi == our.afi
                    && p.safi == our.safi
                    && p.orf_types
                        .iter()
                        .any(|t| t.orf_type == OrfType::AddressPrefix && t.send_receive.can_send())
            })
        })
        .map(|e| (e.afi, e.safi))
        .collect()
}

fn validate_role_capability(
    open: &OpenMessage,
    config: &PeerConfig,
) -> Result<Option<BgpRole>, NotificationMessage> {
    // RFC 9234 section 4.2: every received code-9 capability counts. The
    // wire decoder keeps an unassigned value (5-255) or a length other than 1
    // as `Unknown { code: 9 }`; its raw bytes take part in the "not all the
    // same value" check and never match a Table 2 pair.
    let mut received: Option<Vec<u8>> = None;
    for capability in &open.capabilities {
        let value = match capability {
            Capability::Role { role } => vec![role.to_u8()],
            Capability::Unknown {
                code: capability_code::BGP_ROLE,
                data,
            } => data.to_vec(),
            _ => continue,
        };
        if received.as_ref().is_some_and(|existing| *existing != value) {
            return Err(role_mismatch_notification());
        }
        received = Some(value);
    }
    let remote_role = match received.as_deref() {
        Some(&[value]) => BgpRole::from_u8(value),
        _ => None,
    };

    let Some(local_role) = config.local_role else {
        return Ok(remote_role);
    };

    if received.is_none() {
        if config.strict_role {
            return Err(role_mismatch_notification());
        }
        return Ok(None);
    }

    match remote_role {
        Some(remote_role) if roles_compatible(local_role, remote_role) => Ok(Some(remote_role)),
        _ => Err(role_mismatch_notification()),
    }
}

const fn roles_compatible(local: BgpRole, remote: BgpRole) -> bool {
    matches!(
        (local, remote),
        (BgpRole::Provider, BgpRole::Customer)
            | (BgpRole::Customer, BgpRole::Provider)
            | (BgpRole::RouteServer, BgpRole::RouteServerClient)
            | (BgpRole::RouteServerClient, BgpRole::RouteServer)
            | (BgpRole::Peer, BgpRole::Peer)
    )
}

fn role_mismatch_notification() -> NotificationMessage {
    NotificationMessage::new(
        NotificationCode::OpenMessage,
        open_subcode::ROLE_MISMATCH,
        Bytes::new(),
    )
}

/// Whether a recognized capability carries a value of the wrong size: not a
/// whole number of its per-family tuples, a structurally malformed ORF value
/// (RFC 5291 §5), a non-zero value where the capability defines a zero-length
/// one (Route Refresh, Enhanced Route Refresh, Extended Messages,
/// Link-Local Next Hop), or for Four-Octet AS not exactly four octets. The
/// wire decoder keeps such a value as `Capability::Unknown` under its own
/// code, so the capability is silently lost while the peer believes it was
/// sent: for Add-Path, the peer would then send path IDs that we read as
/// prefixes; for Four-Octet AS it would encode four-octet `AS_PATH` segments
/// we parse as two-octet; a malformed ORF would make an ORF ROUTE-REFRESH
/// fall back to an unfiltered table. A well-sized value naming only
/// unmodeled families is not malformed.
fn malformed_per_family_capability(open: &OpenMessage) -> bool {
    open.capabilities.iter().any(|capability| {
        let Capability::Unknown { code, data } = capability else {
            return false;
        };
        let len = data.len();
        match *code {
            capability_code::MULTI_PROTOCOL | capability_code::FOUR_OCTET_AS => len != 4,
            capability_code::ADD_PATH => len == 0 || !len.is_multiple_of(4),
            capability_code::GRACEFUL_RESTART => len < 2 || !(len - 2).is_multiple_of(4),
            capability_code::LONG_LIVED_GRACEFUL_RESTART => !len.is_multiple_of(7),
            capability_code::EXTENDED_NEXT_HOP => !len.is_multiple_of(6),
            capability_code::PATHS_LIMIT => !len.is_multiple_of(5),
            // RFC 5291 §5: the value is per-family ORF-Type/role blocks;
            // only a structural error (empty, short block header, or a
            // count overrunning the value) leaves it undecoded. A
            // well-formed value naming no modeled family re-encodes as
            // Unknown too (RFC 5492 §4) and stays accepted.
            capability_code::OUTBOUND_ROUTE_FILTERING => {
                rustbgpd_wire::orf::decode_capability_value(data).is_none()
            }
            // RFC 2918 §2 (Route Refresh), RFC 7313 §2 (Enhanced Route
            // Refresh), RFC 8654 §3 (Extended Messages) and
            // draft-ietf-idr-linklocal-capability-06 §2 (Link-Local Next
            // Hop, IANA capability code 77) all define a zero-length
            // value: a non-zero one is silently not negotiated otherwise,
            // which inverts the peer's belief about what it sent.
            capability_code::ROUTE_REFRESH
            | capability_code::ENHANCED_ROUTE_REFRESH
            | capability_code::EXTENDED_MESSAGE
            | capability_code::LINK_LOCAL_NEXT_HOP => len != 0,
            _ => false,
        }
    })
}

/// RFC 4271 §4.2 — negotiated hold time is the minimum of the two
/// proposals.  If either side proposes 0 (no keepalives), the result is 0.
#[must_use]
fn negotiate_hold_time(local: u16, peer: u16) -> u16 {
    if local == 0 || peer == 0 {
        0
    } else {
        local.min(peer)
    }
}

/// Compute the intersection of address families between our config and the
/// peer's advertised capabilities. Only families both sides support are
/// negotiated.
///
/// RFC 4760 §8 backward compatibility: IPv4 unicast is implicit only for a
/// peer that advertised no Multiprotocol capability at all, and only
/// when the local family set includes IPv4 unicast. A peer that advertised
/// any MP family, supported or not, explicitly stated its family list.
///
/// **IPv6-only peering:** when the peer is configured with
/// `disable_ipv4_unicast`, the implicit IPv4 fallback is suppressed and
/// IPv4 unicast is excluded from the local family set entirely — only
/// explicitly negotiated non-IPv4-unicast families survive. The caller
/// rejects an empty intersection with OPEN error / Unsupported Capability.
#[must_use]
fn intersect_families(config: &PeerConfig, peer_caps: &[Capability]) -> Vec<(Afi, Safi)> {
    let local_families = config.effective_families();
    let mut result: Vec<(Afi, Safi)> = local_families
        .iter()
        .filter(|(afi, safi)| {
            peer_caps.iter().any(|c| {
                matches!(c, Capability::MultiProtocol { afi: a, safi: s } if *a == *afi && *s == *safi)
            })
        })
        .copied()
        .collect();

    // IPv6-only peering: never treat IPv4 unicast as implicitly available
    // for this peer (the operator asserted the session must not carry it).
    if config.disable_ipv4_unicast {
        return result;
    }

    // RFC 4760 §8's implicit-IPv4 rule is backward compatibility for
    // capability-less legacy speakers, NOT a floor under explicit MP
    // negotiation. A peer that advertised ANY MultiProtocol capability has
    // stated its complete family set — adding IPv4 unicast behind its back
    // leaks classic-NLRI UPDATEs onto (e.g.) a linkstate-only or VPN-only
    // session, which compliant peers treat as a fatal
    // family-not-negotiated error (GoBGP hard-resets in a permanent flap
    // loop; found live by the M76 lab). Likewise, never add a family the
    // LOCAL config excludes: we must not send what we never advertised in
    // our own OPEN. GoBGP/FRR/BIRD all implement these semantics.
    let ipv4_unicast = (Afi::Ipv4, Safi::Unicast);
    if !result.contains(&ipv4_unicast) {
        // A valid but unmodeled family is decoded as `Unknown` with code 1.
        // `validate_open` has already rejected malformed MP lengths.
        let peer_advertised_any_mp = peer_caps
            .iter()
            .any(|c| c.code() == capability_code::MULTI_PROTOCOL);
        let local_advertises_mp_ipv4 = local_families.contains(&ipv4_unicast);

        if !peer_advertised_any_mp && local_advertises_mp_ipv4 {
            result.push(ipv4_unicast);
        }
    }

    result
}

/// Negotiate Add-Path capabilities between our local capabilities and the
/// peer's advertised capabilities (RFC 7911 §4).
///
/// The result indicates what *we* can do for each (AFI, SAFI):
/// - `Receive`: we can receive Add-Path from the peer (we want to receive, peer wants to send)
/// - `Send`: we can send Add-Path to the peer (we want to send, peer wants to receive)
/// - `Both`: we can both send and receive Add-Path
///
/// Only families where at least one direction matches are included.
#[must_use]
fn negotiate_add_path(
    our_caps: &[AddPathFamily],
    peer_caps: &[AddPathFamily],
) -> HashMap<(Afi, Safi), AddPathMode> {
    let mut result = HashMap::new();

    for ours in our_caps {
        let family = (ours.afi, ours.safi);
        if let Some(peer) = peer_caps
            .iter()
            .find(|p| p.afi == ours.afi && p.safi == ours.safi)
        {
            // "We Receive" requires "Peer Send"
            let we_receive = matches!(ours.send_receive, AddPathMode::Receive | AddPathMode::Both)
                && matches!(peer.send_receive, AddPathMode::Send | AddPathMode::Both);

            // "We Send" requires "Peer Receive"
            let we_send = matches!(ours.send_receive, AddPathMode::Send | AddPathMode::Both)
                && matches!(peer.send_receive, AddPathMode::Receive | AddPathMode::Both);

            let mode = match (we_send, we_receive) {
                (true, true) => Some(AddPathMode::Both),
                (true, false) => Some(AddPathMode::Send),
                (false, true) => Some(AddPathMode::Receive),
                (false, false) => None,
            };

            if let Some(m) = mode {
                result.insert(family, m);
            }
        }
    }

    result
}

/// Negotiate Extended Next Hop Encoding tuples (RFC 8950).
///
/// The result maps NLRI family to the negotiated next-hop AFI. Only exact
/// tuple matches between our local capability and the peer's capability are
/// retained.
#[must_use]
fn negotiate_extended_nexthop(
    our_caps: &[ExtendedNextHopFamily],
    peer_caps: &[ExtendedNextHopFamily],
) -> HashMap<(Afi, Safi), Afi> {
    let mut result = HashMap::new();

    for ours in our_caps {
        if peer_caps.iter().any(|peer| peer == ours) {
            result.insert((ours.nlri_afi, ours.nlri_safi), ours.next_hop_afi);
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use rustbgpd_wire::{Afi, GracefulRestartFamily, LlgrFamily, Safi};

    use super::*;
    use crate::config::test_support::test_config;

    fn peer_open() -> OpenMessage {
        OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 180,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                Capability::FourOctetAs { asn: 65002 },
            ],
        }
    }

    #[test]
    fn valid_open_negotiates_session() {
        let cfg = test_config();
        let open = peer_open();
        let neg = validate_open(&open, &cfg).unwrap();

        assert_eq!(neg.peer_asn, 65002);
        assert_eq!(neg.peer_router_id, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(neg.hold_time, 90); // min(90, 180)
        assert_eq!(neg.keepalive_interval, 30);
        assert!(neg.four_octet_as);
    }

    #[test]
    fn reject_bad_version() {
        let cfg = test_config();
        let mut open = peer_open();
        open.version = 3;
        let err = validate_open(&open, &cfg).unwrap_err();
        assert_eq!(err.code, NotificationCode::OpenMessage);
        assert_eq!(err.subcode, open_subcode::UNSUPPORTED_VERSION);
    }

    #[test]
    fn reject_hold_time_one() {
        let cfg = test_config();
        let mut open = peer_open();
        open.hold_time = 1;
        let err = validate_open(&open, &cfg).unwrap_err();
        assert_eq!(err.subcode, open_subcode::UNACCEPTABLE_HOLD_TIME);
    }

    #[test]
    fn reject_hold_time_two() {
        let cfg = test_config();
        let mut open = peer_open();
        open.hold_time = 2;
        let err = validate_open(&open, &cfg).unwrap_err();
        assert_eq!(err.subcode, open_subcode::UNACCEPTABLE_HOLD_TIME);
    }

    #[test]
    fn accept_hold_time_zero() {
        let cfg = test_config();
        let mut open = peer_open();
        open.hold_time = 0;
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.hold_time, 0);
        assert_eq!(neg.keepalive_interval, 0);
    }

    #[test]
    fn configured_minimum_hold_time_enforces_zero_and_boundary() {
        // Mutation-red: deleting validate_open's floor comparison makes the
        // 0 and 29 proposals succeed instead of returning OPEN 2/6.
        let mut cfg = test_config();
        cfg.min_hold_time = Some(30);

        for proposed in [0, 29] {
            let mut open = peer_open();
            open.hold_time = proposed;
            let err = validate_open(&open, &cfg).unwrap_err();
            assert_eq!(err.code, NotificationCode::OpenMessage);
            assert_eq!(err.subcode, open_subcode::UNACCEPTABLE_HOLD_TIME);
        }

        let mut open = peer_open();
        open.hold_time = 30;
        assert_eq!(validate_open(&open, &cfg).unwrap().hold_time, 30);

        // Unset preserves the RFC 4271 zero-hold compatibility behavior.
        cfg.min_hold_time = None;
        open.hold_time = 0;
        assert_eq!(validate_open(&open, &cfg).unwrap().hold_time, 0);
    }

    #[test]
    fn reject_zero_bgp_identifier() {
        let cfg = test_config();
        let mut open = peer_open();
        open.bgp_identifier = Ipv4Addr::UNSPECIFIED;
        let err = validate_open(&open, &cfg).unwrap_err();
        assert_eq!(err.subcode, open_subcode::BAD_BGP_IDENTIFIER);
    }

    #[test]
    fn reject_wrong_peer_asn() {
        let cfg = test_config();
        let mut open = peer_open();
        open.my_as = 65099;
        open.capabilities = vec![Capability::FourOctetAs { asn: 65099 }];
        let err = validate_open(&open, &cfg).unwrap_err();
        assert_eq!(err.subcode, open_subcode::BAD_PEER_AS);
    }

    #[test]
    fn reject_zero_peer_asn_before_dynamic_neighbor_wildcard() {
        // Mutation-red: removing the AS 0 guard lets every case negotiate.
        let mut cfg = test_config();
        cfg.remote_asn = 0;

        let mut legacy = peer_open();
        legacy.my_as = 0;
        legacy.capabilities.clear();

        let mut four_octet = peer_open();
        four_octet.my_as = rustbgpd_wire::constants::AS_TRANS;
        four_octet.capabilities = vec![Capability::FourOctetAs { asn: 0 }];

        let mut inconsistent = peer_open();
        inconsistent.my_as = 0;

        for open in [legacy, four_octet, inconsistent] {
            let err = validate_open(&open, &cfg).unwrap_err();
            assert_eq!(err.code, NotificationCode::OpenMessage);
            assert_eq!(err.subcode, open_subcode::BAD_PEER_AS);
        }
    }

    #[test]
    fn remote_asn_zero_accepts_any_peer_asn() {
        let mut cfg = test_config();
        cfg.remote_asn = 0; // dynamic-neighbor sentinel
        let mut open = peer_open();
        open.my_as = 65099;
        open.capabilities = vec![Capability::FourOctetAs { asn: 65099 }];
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.peer_asn, 65099);
    }

    #[test]
    fn external_mode_accepts_any_other_asn_and_refuses_the_local_asn() {
        // Mutation-red: dropping the external branch (falling back to the
        // `0` wildcard) negotiates the iBGP OPEN below.
        let mut cfg = test_config();
        cfg.remote_asn = 0;
        cfg.remote_asn_external = true;
        let mut open = peer_open();
        open.my_as = 65099;
        open.capabilities = vec![Capability::FourOctetAs { asn: 65099 }];
        assert_eq!(validate_open(&open, &cfg).unwrap().peer_asn, 65099);

        open.my_as = u16::try_from(cfg.local_asn).unwrap();
        open.capabilities = vec![Capability::FourOctetAs { asn: cfg.local_asn }];
        let err = validate_open(&open, &cfg).unwrap_err();
        assert_eq!(err.code, NotificationCode::OpenMessage);
        assert_eq!(err.subcode, open_subcode::BAD_PEER_AS);
    }

    #[test]
    fn reject_ibgp_peer_with_local_bgp_identifier() {
        // Mutation-red: removing the iBGP duplicate-ID guard negotiates this OPEN.
        let mut cfg = test_config();
        cfg.remote_asn = cfg.local_asn;
        let mut open = peer_open();
        open.my_as = u16::try_from(cfg.local_asn).unwrap();
        open.capabilities = vec![Capability::FourOctetAs { asn: cfg.local_asn }];
        open.bgp_identifier = cfg.local_router_id;

        let err = validate_open(&open, &cfg).unwrap_err();
        assert_eq!(err.code, NotificationCode::OpenMessage);
        assert_eq!(err.subcode, open_subcode::BAD_BGP_IDENTIFIER);
    }

    #[test]
    fn ebgp_peer_may_share_local_bgp_identifier() {
        // Mutation-red: making the duplicate-ID guard unconditional rejects this OPEN.
        let cfg = test_config();
        let mut open = peer_open();
        open.bgp_identifier = cfg.local_router_id;

        let negotiated = validate_open(&open, &cfg).unwrap();
        assert_eq!(negotiated.peer_router_id, cfg.local_router_id);
    }

    #[test]
    fn unusual_nonzero_bgp_identifiers_are_accepted() {
        // Mutation-red: imposing IPv4 address-shape rules rejects at least one value.
        let cfg = test_config();
        for identifier in [
            Ipv4Addr::new(0, 0, 0, 1),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::BROADCAST,
        ] {
            let mut open = peer_open();
            open.bgp_identifier = identifier;
            let negotiated = validate_open(&open, &cfg).unwrap();
            assert_eq!(negotiated.peer_router_id, identifier);
        }
    }

    #[test]
    fn role_capability_negotiates_compatible_pair() {
        let mut cfg = test_config();
        cfg.local_role = Some(BgpRole::Provider);
        let mut open = peer_open();
        open.capabilities.push(Capability::Role {
            role: BgpRole::Customer,
        });

        let neg = validate_open(&open, &cfg).unwrap();

        assert_eq!(neg.local_role, Some(BgpRole::Provider));
        assert_eq!(neg.remote_role, Some(BgpRole::Customer));
        assert!(neg.role_negotiated);
    }

    #[test]
    fn role_capability_missing_remote_is_allowed_when_not_strict() {
        let mut cfg = test_config();
        cfg.local_role = Some(BgpRole::Provider);
        cfg.strict_role = false;

        let neg = validate_open(&peer_open(), &cfg).unwrap();

        assert_eq!(neg.local_role, Some(BgpRole::Provider));
        assert_eq!(neg.remote_role, None);
        assert!(!neg.role_negotiated);
    }

    #[test]
    fn role_capability_missing_remote_rejected_when_strict() {
        let mut cfg = test_config();
        cfg.local_role = Some(BgpRole::Provider);
        cfg.strict_role = true;

        let err = validate_open(&peer_open(), &cfg).unwrap_err();

        assert_eq!(err.code, NotificationCode::OpenMessage);
        assert_eq!(err.subcode, open_subcode::ROLE_MISMATCH);
    }

    #[test]
    fn role_capability_mismatch_rejected() {
        let mut cfg = test_config();
        cfg.local_role = Some(BgpRole::Provider);
        let mut open = peer_open();
        open.capabilities.push(Capability::Role {
            role: BgpRole::Peer,
        });

        let err = validate_open(&open, &cfg).unwrap_err();

        assert_eq!(err.code, NotificationCode::OpenMessage);
        assert_eq!(err.subcode, open_subcode::ROLE_MISMATCH);
    }

    #[test]
    fn role_capability_duplicate_identical_coalesces() {
        let mut cfg = test_config();
        cfg.local_role = Some(BgpRole::RouteServer);
        let mut open = peer_open();
        open.capabilities.push(Capability::Role {
            role: BgpRole::RouteServerClient,
        });
        open.capabilities.push(Capability::Role {
            role: BgpRole::RouteServerClient,
        });

        let neg = validate_open(&open, &cfg).unwrap();

        assert_eq!(neg.remote_role, Some(BgpRole::RouteServerClient));
        assert!(neg.role_negotiated);
    }

    #[test]
    fn role_capability_duplicate_conflicting_rejected() {
        let mut cfg = test_config();
        cfg.local_role = Some(BgpRole::Provider);
        let mut open = peer_open();
        open.capabilities.push(Capability::Role {
            role: BgpRole::Customer,
        });
        open.capabilities.push(Capability::Role {
            role: BgpRole::Peer,
        });

        let err = validate_open(&open, &cfg).unwrap_err();

        assert_eq!(err.code, NotificationCode::OpenMessage);
        assert_eq!(err.subcode, open_subcode::ROLE_MISMATCH);
    }

    const ALL_ROLES: [BgpRole; 5] = [
        BgpRole::Provider,
        BgpRole::RouteServer,
        BgpRole::RouteServerClient,
        BgpRole::Customer,
        BgpRole::Peer,
    ];

    /// A code-9 capability as the wire decoder yields it for an unassigned
    /// value or a wrong length.
    fn raw_role_capability(data: &[u8]) -> Capability {
        Capability::Unknown {
            code: 9,
            data: Bytes::copy_from_slice(data),
        }
    }

    fn role_open(capabilities: Vec<Capability>) -> OpenMessage {
        let mut open = peer_open();
        open.capabilities.extend(capabilities);
        open
    }

    fn assert_role_mismatch(result: Result<NegotiatedSession, NotificationMessage>, case: &str) {
        let err = result.expect_err(case);
        assert_eq!(
            (err.code, err.subcode),
            (NotificationCode::OpenMessage, open_subcode::ROLE_MISMATCH),
            "{case}"
        );
    }

    #[test]
    fn role_capability_table2_matrix_accepts_exactly_five_pairs() {
        // RFC 9234 section 4.2, Table 2, written out rather than reusing
        // `roles_compatible`.
        let allowed = [
            (BgpRole::Provider, BgpRole::Customer),
            (BgpRole::Customer, BgpRole::Provider),
            (BgpRole::RouteServer, BgpRole::RouteServerClient),
            (BgpRole::RouteServerClient, BgpRole::RouteServer),
            (BgpRole::Peer, BgpRole::Peer),
        ];
        let mut accepted = 0;
        for local in ALL_ROLES {
            for remote in ALL_ROLES {
                for strict in [false, true] {
                    let mut cfg = test_config();
                    cfg.local_role = Some(local);
                    cfg.strict_role = strict;
                    let open = role_open(vec![Capability::Role { role: remote }]);
                    let result = validate_open(&open, &cfg);
                    let case = format!("local {local:?}, remote {remote:?}, strict {strict}");
                    if allowed.contains(&(local, remote)) {
                        let neg = result.expect(&case);
                        assert_eq!(neg.remote_role, Some(remote), "{case}");
                        assert!(neg.role_negotiated, "{case}");
                        accepted += 1;
                    } else {
                        assert_role_mismatch(result, &case);
                    }
                }
            }
        }
        assert_eq!(accepted, 10, "five pairs, each with strict off and on");
    }

    #[test]
    fn role_capability_missing_remote_follows_strict_for_every_local_role() {
        for local in ALL_ROLES {
            for strict in [false, true] {
                let mut cfg = test_config();
                cfg.local_role = Some(local);
                cfg.strict_role = strict;
                let open = peer_open();
                let case = format!("local {local:?}, strict {strict}");
                let result = validate_open(&open, &cfg);
                if strict {
                    assert_role_mismatch(result, &case);
                } else {
                    let neg = result.expect(&case);
                    assert_eq!(neg.remote_role, None, "{case}");
                    assert!(!neg.role_negotiated, "{case}");
                }
            }
        }
    }

    #[test]
    fn role_capability_unassigned_value_is_a_role_mismatch() {
        // Mutation-red: ignoring `Unknown { code: 9 }` treats these OPENs as
        // carrying no Role, so the non-strict cases establish.
        for local in ALL_ROLES {
            for value in [5u8, 7, 128, 254, 255] {
                for strict in [false, true] {
                    let mut cfg = test_config();
                    cfg.local_role = Some(local);
                    cfg.strict_role = strict;
                    let open = role_open(vec![raw_role_capability(&[value])]);
                    assert_role_mismatch(
                        validate_open(&open, &cfg),
                        &format!("local {local:?}, value {value}, strict {strict}"),
                    );
                }
            }
        }
    }

    #[test]
    fn role_capability_value_boundary_four_accepted_five_rejected() {
        let mut cfg = test_config();
        cfg.local_role = Some(BgpRole::Peer);

        // Decode the wire bytes so the boundary is exercised end to end.
        let decode = |value: u8| {
            let mut buf = Bytes::copy_from_slice(&[9, 1, value]);
            Capability::decode(&mut buf).unwrap()
        };

        let neg = validate_open(&role_open(vec![decode(4)]), &cfg).unwrap();
        assert_eq!(neg.remote_role, Some(BgpRole::Peer));
        assert!(neg.role_negotiated);

        assert_role_mismatch(
            validate_open(&role_open(vec![decode(5)]), &cfg),
            "value 5 with local Peer",
        );
    }

    #[test]
    fn role_capability_assigned_and_unassigned_duplicates_rejected() {
        // RFC 9234 section 4.2: multiple Role capabilities that are not all
        // the same value are rejected. That rule does not depend on a local
        // Role, matching the existing handling of two assigned values.
        for local_role in [Some(BgpRole::Provider), None] {
            for capabilities in [
                vec![
                    Capability::Role {
                        role: BgpRole::Customer,
                    },
                    raw_role_capability(&[7]),
                ],
                vec![
                    raw_role_capability(&[7]),
                    Capability::Role {
                        role: BgpRole::Customer,
                    },
                ],
                vec![raw_role_capability(&[7]), raw_role_capability(&[8])],
            ] {
                let mut cfg = test_config();
                cfg.local_role = local_role;
                let case = format!("local {local_role:?}, {capabilities:?}");
                assert_role_mismatch(validate_open(&role_open(capabilities), &cfg), &case);
            }
        }
    }

    #[test]
    fn role_capability_identical_unassigned_duplicates_are_one_mismatch() {
        let mut cfg = test_config();
        cfg.local_role = Some(BgpRole::Provider);
        let open = role_open(vec![raw_role_capability(&[7]), raw_role_capability(&[7])]);
        assert_role_mismatch(validate_open(&open, &cfg), "two copies of value 7");
    }

    #[test]
    fn role_capability_wrong_length_is_a_role_mismatch_when_role_configured() {
        // Local decision (no RFC 9234 MUST): a code-9 capability whose length
        // is not 1 carries no Table 2 value, so it cannot correspond.
        for data in [&[][..], &[3, 3][..], &[0, 0, 3][..]] {
            let mut cfg = test_config();
            cfg.local_role = Some(BgpRole::Provider);
            assert_role_mismatch(
                validate_open(&role_open(vec![raw_role_capability(data)]), &cfg),
                &format!("wrong-length payload {data:?}"),
            );

            cfg.local_role = None;
            let neg = validate_open(&role_open(vec![raw_role_capability(data)]), &cfg)
                .expect("without a local Role the capability is not checked");
            assert_eq!(neg.remote_role, None);
            assert!(!neg.role_negotiated);
        }
    }

    #[test]
    fn role_capability_unassigned_value_without_local_role_is_accepted() {
        // Section 4.2 applies Table 2 only "if the BGP Role Capability is
        // advertised"; without a local Role there is nothing to compare.
        for strict in [false, true] {
            let mut cfg = test_config();
            cfg.local_role = None;
            cfg.strict_role = strict;
            let neg = validate_open(&role_open(vec![raw_role_capability(&[7])]), &cfg).unwrap();
            assert_eq!(neg.local_role, None);
            assert_eq!(neg.remote_role, None);
            assert!(!neg.role_negotiated);
        }
    }

    #[test]
    fn four_octet_as_false_when_peer_lacks_cap() {
        let cfg = test_config();
        let mut open = peer_open();
        open.capabilities = vec![Capability::MultiProtocol {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        }];
        // my_as must match remote_asn since there's no FourOctetAs cap
        open.my_as = 65002;
        let neg = validate_open(&open, &cfg).unwrap();
        assert!(!neg.four_octet_as);
    }

    #[test]
    fn negotiate_hold_time_takes_minimum() {
        assert_eq!(negotiate_hold_time(90, 180), 90);
        assert_eq!(negotiate_hold_time(180, 90), 90);
        assert_eq!(negotiate_hold_time(90, 90), 90);
    }

    #[test]
    fn negotiate_hold_time_zero_if_either_zero() {
        assert_eq!(negotiate_hold_time(0, 90), 0);
        assert_eq!(negotiate_hold_time(90, 0), 0);
        assert_eq!(negotiate_hold_time(0, 0), 0);
    }

    #[test]
    fn no_implicit_ipv4_when_peer_advertises_explicit_mp_set() {
        // M76 regression: a peer that advertised ANY MultiProtocol
        // capability has stated its complete family set. Both sides here
        // are IPv6-only — silently adding IPv4 unicast used to leak
        // classic-NLRI UPDATEs onto the session (GoBGP hard-resets with
        // "family not available"). The session must be genuinely IPv6-only.
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv6, Safi::Unicast)]; // only IPv6 in config
        let open = OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 180,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv6,
                    safi: Safi::Unicast,
                },
                Capability::FourOctetAs { asn: 65002 },
            ],
        };
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.negotiated_families, vec![(Afi::Ipv6, Safi::Unicast)]);
    }

    #[test]
    fn explicit_mp_mismatch_with_no_common_family_is_rejected() {
        // Local is IPv4-only; the peer's explicit MP set is IPv6-only.
        // The peer REFUSED IPv4 by omitting it from its explicit set, so
        // the intersection is empty and the OPEN is rejected (Unsupported
        // Capability) — matching how compliant stacks treat a genuinely
        // family-incompatible pair. (Previously the implicit-IPv4 fallback
        // masked this and sent IPv4 the peer never negotiated.)
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast)]; // local has IPv4 MP
        let open = OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 180,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv6,
                    safi: Safi::Unicast,
                },
                Capability::FourOctetAs { asn: 65002 },
            ],
        };
        assert!(validate_open(&open, &cfg).is_err());
    }

    fn assert_unmodeled_only_mp_is_a_family_mismatch(value: [u8; 4]) {
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast)];
        let [hi, lo, reserved, safi] = value;
        let tlv = [capability_code::MULTI_PROTOCOL, 4, hi, lo, reserved, safi];
        let mut open = peer_open();
        open.capabilities = vec![Capability::decode(&mut tlv.as_slice()).unwrap()];
        let err = validate_open(&open, &cfg).expect_err("no advertised family overlaps");
        assert_eq!(err.code, NotificationCode::OpenMessage);
        assert_eq!(err.subcode, open_subcode::UNSUPPORTED_CAPABILITY);
        // The missing local capability, not the peer's unmodeled tuple.
        assert_eq!(
            &err.data[..],
            &[capability_code::MULTI_PROTOCOL, 4, 0, 1, 0, 1]
        );
    }

    #[test]
    fn rfc_rule_mp_reserved_octet_does_not_change_negotiation() {
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv6, Safi::Unicast)];
        let mut open = peer_open();
        let tlv = [1, 4, 0, 2, 127, 1];
        open.capabilities = vec![Capability::decode(&mut tlv.as_slice()).unwrap()];
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.negotiated_families, cfg.families);
    }

    #[test]
    fn unmodeled_mp_sr_policy_only_is_a_family_mismatch() {
        assert_unmodeled_only_mp_is_a_family_mismatch([0, 1, 0, 73]);
    }

    #[test]
    fn unmodeled_mp_unknown_afi_only_is_a_family_mismatch() {
        assert_unmodeled_only_mp_is_a_family_mismatch([0, 99, 0, 1]);
    }

    #[test]
    fn unmodeled_mp_alongside_ipv4_keeps_only_the_common_family() {
        let mut open = peer_open();
        let tlv = [capability_code::MULTI_PROTOCOL, 4, 0, 1, 0, 73];
        open.capabilities
            .push(Capability::decode(&mut tlv.as_slice()).unwrap());
        let negotiated = validate_open(&open, &test_config()).unwrap();
        assert_eq!(negotiated.negotiated_families, [(Afi::Ipv4, Safi::Unicast)]);
    }

    #[test]
    fn disable_ipv4_unicast_suppresses_implicit_fallback() {
        // Config: IPv6 only + flag. Peer: IPv6 MP only. Without the flag the
        // RFC 4760 §8 fallback would add IPv4 unicast (see
        // implicit_ipv4_unicast_when_neither_advertises_mp); with it the
        // session is genuinely IPv6-only.
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv6, Safi::Unicast)];
        cfg.disable_ipv4_unicast = true;
        let mut open = peer_open();
        open.capabilities = vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs { asn: 65002 },
        ];
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.negotiated_families, vec![(Afi::Ipv6, Safi::Unicast)]);
    }

    #[test]
    fn disable_ipv4_unicast_excludes_ipv4_even_when_both_advertise_it() {
        // Dual-family config + flag, peer advertises both MP families:
        // IPv4 unicast must not survive the intersection — the flag wins
        // over the configured/inherited family list.
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        cfg.disable_ipv4_unicast = true;
        let mut open = peer_open(); // already advertises IPv4 MP
        open.capabilities.push(Capability::MultiProtocol {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        });
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.negotiated_families, vec![(Afi::Ipv6, Safi::Unicast)]);
    }

    #[test]
    fn disable_ipv4_unicast_rejects_ipv4_only_peer() {
        // Peer explicitly advertises ONLY IPv4 unicast MP: the intersection
        // is empty → OPEN error / Unsupported Capability (FRR parity:
        // "Configured AFI/SAFIs do not overlap with received MP
        // capabilities").
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv6, Safi::Unicast)];
        cfg.disable_ipv4_unicast = true;
        let open = peer_open(); // advertises IPv4 unicast MP only
        let err = validate_open(&open, &cfg).unwrap_err();
        assert_eq!(err.code, NotificationCode::OpenMessage);
        assert_eq!(err.subcode, open_subcode::UNSUPPORTED_CAPABILITY);
        // RFC 5492 §5: the Data field carries the MultiProtocol
        // capabilities this speaker required and the peer did not offer.
        let mut buf = err.data.clone();
        let listed = Capability::decode(&mut buf).unwrap();
        assert_eq!(
            listed,
            Capability::MultiProtocol {
                afi: Afi::Ipv6,
                safi: Safi::Unicast
            }
        );
        assert!(buf.is_empty(), "exactly one required family expected");
    }

    #[test]
    fn disable_ipv4_unicast_rejects_peer_without_any_mp_capability() {
        // A legacy peer sending no MP capability at all is implicitly
        // IPv4-unicast-only (RFC 4760 §8); with the fallback suppressed the
        // intersection is empty → same OPEN error / Unsupported Capability.
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv6, Safi::Unicast)];
        cfg.disable_ipv4_unicast = true;
        let mut open = peer_open();
        open.capabilities = vec![Capability::FourOctetAs { asn: 65002 }];
        let err = validate_open(&open, &cfg).unwrap_err();
        assert_eq!(err.code, NotificationCode::OpenMessage);
        assert_eq!(err.subcode, open_subcode::UNSUPPORTED_CAPABILITY);
    }

    #[test]
    fn required_family_rejects_before_generic_empty_intersection() {
        // Load-bearing: removing this guard or moving it below the generic
        // empty-intersection guard changes Data from only missing IPv6 to all
        // configured families, making this exact byte assertion red.
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        cfg.required_families = vec![(Afi::Ipv6, Safi::Unicast)];
        let mut open = peer_open();
        open.capabilities = vec![Capability::MultiProtocol {
            afi: Afi::BgpLs,
            safi: Safi::BgpLs,
        }];

        let err = validate_open(&open, &cfg).unwrap_err();
        assert_eq!(err.code, NotificationCode::OpenMessage);
        assert_eq!(err.subcode, open_subcode::UNSUPPORTED_CAPABILITY);
        assert_eq!(err.data.as_ref(), &[1, 4, 0, 2, 0, 1]);
    }

    #[test]
    fn required_family_negotiation_matrix_and_missing_order() {
        // Load-bearing: removing the guard makes the v4-only case succeed;
        // rejecting every required configuration breaks the dual-stack case;
        // using local families rather than ordered missing requirements adds
        // IPv4 or reorders the final exact Data assertion.
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        cfg.required_families = vec![(Afi::Ipv6, Safi::Unicast)];
        let mut open = peer_open();
        open.capabilities = vec![Capability::MultiProtocol {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        }];
        assert_eq!(
            validate_open(&open, &cfg).unwrap_err().data.as_ref(),
            &[1, 4, 0, 2, 0, 1]
        );
        open.capabilities.push(Capability::MultiProtocol {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        });
        assert_eq!(
            validate_open(&open, &cfg).unwrap().negotiated_families,
            cfg.families
        );

        cfg.families.push((Afi::Ipv4, Safi::LabeledUnicast));
        cfg.required_families
            .push((Afi::Ipv4, Safi::LabeledUnicast));
        open.capabilities.truncate(1);
        assert_eq!(
            validate_open(&open, &cfg).unwrap_err().data.as_ref(),
            &[1, 4, 0, 2, 0, 1, 1, 4, 0, 1, 0, 4]
        );
    }

    #[test]
    fn required_ipv4_accepts_capability_less_legacy_peer() {
        // Load-bearing: comparing required families against raw MP
        // capabilities instead of the final intersection rejects this OPEN.
        let mut cfg = test_config();
        cfg.required_families = vec![(Afi::Ipv4, Safi::Unicast)];
        let mut open = peer_open();
        open.capabilities.clear();

        let negotiated = validate_open(&open, &cfg).unwrap();
        assert_eq!(negotiated.negotiated_families, cfg.required_families);
    }

    #[test]
    fn legacy_peer_with_ipv4_in_local_families_gets_implicit_ipv4() {
        // RFC 4760 §8 survives for its actual purpose: a capability-less
        // legacy peer implies IPv4 unicast — when the local family set
        // includes it.
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        let mut open = peer_open();
        open.capabilities = vec![Capability::FourOctetAs { asn: 65002 }];
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.negotiated_families, vec![(Afi::Ipv4, Safi::Unicast)]);
    }

    #[test]
    fn legacy_peer_rejected_when_local_families_exclude_ipv4() {
        // A capability-less legacy peer can only do IPv4 unicast; if the
        // local config excludes it (IPv6-only), there is no common family
        // and the OPEN is rejected — the old behavior silently negotiated
        // IPv4 against the operator's configured family set.
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv6, Safi::Unicast)];
        let mut open = peer_open();
        open.capabilities = vec![Capability::FourOctetAs { asn: 65002 }];
        assert!(validate_open(&open, &cfg).is_err());
    }

    #[test]
    fn graceful_restart_extracted_from_peer_open() {
        let mut cfg = test_config();
        cfg.graceful_restart = true;
        let mut open = peer_open();
        open.capabilities.push(Capability::GracefulRestart {
            restart_state: true,
            notification: true,
            restart_time: 120,
            families: vec![GracefulRestartFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved: true,
            }],
        });
        let neg = validate_open(&open, &cfg).unwrap();
        assert!(neg.peer_gr_capable);
        assert!(neg.peer_restart_state);
        assert!(neg.peer_notification_gr);
        assert_eq!(neg.peer_restart_time, 120);
        assert_eq!(neg.peer_gr_families.len(), 1);
        assert!(neg.peer_gr_families[0].forwarding_preserved);
    }

    /// Load-bearing RFC 4724 section 3 proof: selecting the first duplicate
    /// Graceful Restart capability instead of the last changes every asserted
    /// restart flag, timer, and family-forwarding value to the first fixture.
    #[test]
    fn duplicate_graceful_restart_capability_uses_last_instance() {
        let mut cfg = test_config();
        cfg.graceful_restart = true;
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        let first = Capability::GracefulRestart {
            restart_state: false,
            notification: false,
            restart_time: 30,
            families: vec![GracefulRestartFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved: false,
            }],
        };
        let last = Capability::GracefulRestart {
            restart_state: true,
            notification: true,
            restart_time: 240,
            families: vec![GracefulRestartFamily {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                forwarding_preserved: true,
            }],
        };
        let mut open = peer_open();
        open.capabilities.push(Capability::MultiProtocol {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        });
        open.capabilities.extend([first, last]);

        let neg = validate_open(&open, &cfg).unwrap();
        assert!(neg.peer_gr_capable);
        assert!(neg.peer_restart_state);
        assert!(neg.peer_notification_gr);
        assert_eq!(neg.peer_restart_time, 240);
        assert_eq!(
            neg.peer_gr_families,
            vec![GracefulRestartFamily {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                forwarding_preserved: true,
            }]
        );
    }

    #[test]
    fn graceful_restart_keeps_bgpls_from_peer_open() {
        // BGP-LS has a wired GR/LLGR stale lifecycle, so a negotiated
        // (BgpLs, BgpLs) family survives the GR and LLGR capability filters.
        let mut cfg = test_config();
        cfg.graceful_restart = true;
        cfg.llgr_stale_time = 3600;
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::BgpLs, Safi::BgpLs)];

        let mut open = peer_open();
        open.capabilities.push(Capability::MultiProtocol {
            afi: Afi::BgpLs,
            safi: Safi::BgpLs,
        });
        open.capabilities.push(Capability::GracefulRestart {
            restart_state: false,
            notification: true,
            restart_time: 120,
            families: vec![
                GracefulRestartFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    forwarding_preserved: true,
                },
                GracefulRestartFamily {
                    afi: Afi::BgpLs,
                    safi: Safi::BgpLs,
                    forwarding_preserved: true,
                },
            ],
        });
        open.capabilities
            .push(Capability::LongLivedGracefulRestart(vec![
                LlgrFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    forwarding_preserved: true,
                    stale_time: 3600,
                },
                LlgrFamily {
                    afi: Afi::BgpLs,
                    safi: Safi::BgpLs,
                    forwarding_preserved: true,
                    stale_time: 3600,
                },
            ]));

        let neg = validate_open(&open, &cfg).unwrap();
        assert!(neg.peer_gr_capable);
        let gr_families: Vec<(Afi, Safi)> = neg
            .peer_gr_families
            .iter()
            .map(|f| (f.afi, f.safi))
            .collect();
        assert_eq!(
            gr_families,
            vec![(Afi::Ipv4, Safi::Unicast), (Afi::BgpLs, Safi::BgpLs)]
        );
        assert!(neg.peer_llgr_capable);
        let llgr_families: Vec<(Afi, Safi)> = neg
            .peer_llgr_families
            .iter()
            .map(|f| (f.afi, f.safi))
            .collect();
        assert_eq!(
            llgr_families,
            vec![(Afi::Ipv4, Safi::Unicast), (Afi::BgpLs, Safi::BgpLs)]
        );
    }

    #[test]
    fn graceful_restart_keeps_vpn_and_rtc_from_peer_open() {
        // VPNv4/VPNv6 (SAFI 128) and RT-Constrain (SAFI 132) are in the GR
        // preservation allowlist: negotiated tuples survive the capability
        // filter, while a non-negotiated tuple (VPNv6 here) is still dropped.
        let mut cfg = test_config();
        cfg.graceful_restart = true;
        cfg.families = vec![
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv4, Safi::RtConstrain),
            (Afi::Ipv4, Safi::Unicast),
        ];

        let mut open = peer_open();
        open.capabilities.push(Capability::MultiProtocol {
            afi: Afi::Ipv4,
            safi: Safi::MplsVpn,
        });
        open.capabilities.push(Capability::MultiProtocol {
            afi: Afi::Ipv4,
            safi: Safi::RtConstrain,
        });
        open.capabilities.push(Capability::GracefulRestart {
            restart_state: false,
            notification: true,
            restart_time: 120,
            families: vec![
                GracefulRestartFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::MplsVpn,
                    forwarding_preserved: true,
                },
                GracefulRestartFamily {
                    afi: Afi::Ipv6,
                    safi: Safi::MplsVpn,
                    forwarding_preserved: true,
                },
                GracefulRestartFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::RtConstrain,
                    forwarding_preserved: true,
                },
            ],
        });

        let neg = validate_open(&open, &cfg).unwrap();
        assert!(neg.peer_gr_capable);
        let gr_families: Vec<(Afi, Safi)> = neg
            .peer_gr_families
            .iter()
            .map(|f| (f.afi, f.safi))
            .collect();
        assert_eq!(
            gr_families,
            vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv4, Safi::RtConstrain)],
            "negotiated VPN/RTC tuples must survive; non-negotiated VPNv6 must not"
        );
    }

    #[test]
    fn graceful_restart_absent_yields_defaults() {
        let cfg = test_config();
        let open = peer_open(); // no GR capability
        let neg = validate_open(&open, &cfg).unwrap();
        assert!(!neg.peer_gr_capable);
        assert!(!neg.peer_restart_state);
        assert_eq!(neg.peer_restart_time, 0);
        assert_eq!(neg.peer_gr_families.len(), 0);
    }

    fn llgr_v4(stale_time: u32) -> Capability {
        Capability::LongLivedGracefulRestart(vec![LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time,
        }])
    }

    #[test]
    fn repeated_llgr_capability_uses_last_instance() {
        // RFC 9494 names no instance; docs/reference/rfc-notes.md records ours.
        let mut cfg = test_config();
        cfg.graceful_restart = true;
        cfg.llgr_stale_time = 3600;
        let mut open = peer_open();
        open.capabilities.push(Capability::GracefulRestart {
            restart_state: false,
            notification: false,
            restart_time: 0,
            families: vec![],
        });
        open.capabilities.extend([llgr_v4(100), llgr_v4(200)]);
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.peer_llgr_families.len(), 1);
        assert_eq!(neg.peer_llgr_families[0].stale_time, 200);
    }

    #[test]
    fn llgr_only_peer_keeps_llgr_with_empty_gr_family_list() {
        // RFC 9494 §4.1: omitting every AFI/SAFI from the GR capability
        // skips the GR phase; LLGR still applies.
        let mut cfg = test_config();
        cfg.graceful_restart = true;
        cfg.llgr_stale_time = 3600;
        let mut open = peer_open();
        open.capabilities.push(Capability::GracefulRestart {
            restart_state: false,
            notification: true,
            restart_time: 0,
            families: vec![],
        });
        open.capabilities.push(llgr_v4(3600));
        let neg = validate_open(&open, &cfg).unwrap();
        assert!(!neg.peer_gr_capable, "no family is GR-retained");
        assert!(neg.peer_llgr_capable, "LLGR must survive an empty GR list");
        assert_eq!(neg.peer_llgr_families.len(), 1);
        assert!(
            neg.peer_notification_gr,
            "RFC 8538 N-bit applies to LLGR-only retention"
        );
    }

    #[test]
    fn empty_gr_list_with_zero_llst_keeps_the_tuple_but_disables_retention() {
        // FRR's default OPEN: helper-mode GR (N bit, no families) plus an
        // LLGR capability with a zero Long-Lived Stale Time. Restart Time and
        // LLST are both zero for every family, so no RFC 9494 procedure
        // applies to its routes. The exchanged N bits still require RFC 8538
        // notification handling: the helper can retain our routes.
        let mut cfg = test_config();
        cfg.graceful_restart = true;
        let mut open = peer_open();
        open.capabilities.push(Capability::GracefulRestart {
            restart_state: false,
            notification: true,
            restart_time: 120,
            families: vec![],
        });
        open.capabilities.push(llgr_v4(0));
        let neg = validate_open(&open, &cfg).unwrap();
        assert!(!neg.peer_gr_capable);
        assert!(!neg.peer_llgr_capable);
        assert_eq!(neg.peer_llgr_families.len(), 1);
        assert_eq!(neg.peer_llgr_families[0].stale_time, 0);
        assert!(neg.peer_notification_gr);
    }

    #[test]
    fn helper_only_notification_gr_requires_both_advertised_n_bits() {
        for local_gr in [false, true] {
            for remote_notification in [false, true] {
                for llgr_stale_time in [None, Some(0), Some(3600)] {
                    let mut cfg = test_config();
                    cfg.graceful_restart = local_gr;
                    cfg.llgr_stale_time = 3600;
                    let mut open = peer_open();
                    open.capabilities.push(Capability::GracefulRestart {
                        restart_state: true,
                        notification: remote_notification,
                        restart_time: 120,
                        families: vec![],
                    });
                    if let Some(stale_time) = llgr_stale_time {
                        open.capabilities.push(llgr_v4(stale_time));
                    }
                    let neg = validate_open(&open, &cfg).unwrap();
                    assert!(!neg.peer_gr_capable);
                    assert_eq!(neg.peer_llgr_capable, llgr_stale_time == Some(3600));
                    assert_eq!(neg.peer_notification_gr, local_gr && remote_notification);
                }
            }
        }
    }

    #[test]
    fn notification_gr_requires_an_emitted_local_gr_capability() {
        let mut cfg = test_config();
        cfg.graceful_restart = true;
        // This tuple can negotiate MP, but has no GR retention support and
        // therefore makes local_capabilities omit GR (and its N bit).
        cfg.families = vec![(Afi::Ipv4, Safi::Multicast)];
        assert!(
            !cfg.local_capabilities()
                .iter()
                .any(|capability| matches!(capability, Capability::GracefulRestart { .. }))
        );
        let mut open = peer_open();
        open.capabilities = vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Multicast,
            },
            Capability::GracefulRestart {
                restart_state: false,
                notification: true,
                restart_time: 120,
                families: vec![],
            },
        ];
        let neg = validate_open(&open, &cfg).unwrap();
        assert!(!neg.peer_notification_gr);
    }

    #[test]
    fn llgr_without_gr_capability_is_disregarded() {
        // RFC 9494 §4.5: LLGR received without GR MUST be ignored.
        let mut cfg = test_config();
        cfg.graceful_restart = true;
        cfg.llgr_stale_time = 3600;
        let mut open = peer_open();
        open.capabilities.push(llgr_v4(3600));
        let neg = validate_open(&open, &cfg).unwrap();
        assert!(!neg.peer_gr_capable);
        assert!(!neg.peer_llgr_capable);
        assert_eq!(neg.peer_llgr_families.len(), 0);
        assert!(!neg.peer_notification_gr);
    }

    #[test]
    fn four_byte_asn_via_capability() {
        let mut cfg = test_config();
        cfg.remote_asn = 4_200_000_001;
        let mut open = peer_open();
        open.my_as = rustbgpd_wire::constants::AS_TRANS;
        open.capabilities = vec![Capability::FourOctetAs { asn: 4_200_000_001 }];
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.peer_asn, 4_200_000_001);
        assert!(neg.four_octet_as);
    }

    #[test]
    fn extended_message_extracted_from_peer_open() {
        let cfg = test_config();
        let mut open = peer_open();
        open.capabilities.push(Capability::ExtendedMessage);
        let neg = validate_open(&open, &cfg).unwrap();
        assert!(neg.peer_extended_message);
    }

    #[test]
    fn extended_message_absent_yields_false() {
        let cfg = test_config();
        let open = peer_open(); // no ExtendedMessage capability
        let neg = validate_open(&open, &cfg).unwrap();
        assert!(!neg.peer_extended_message);
    }

    #[test]
    fn paths_limit_caps_only_matching_add_path_send_family() {
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        cfg.add_path_send = true;
        cfg.add_path_send_max = 8;
        let mut open = peer_open();
        open.capabilities.push(Capability::MultiProtocol {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        });
        open.capabilities.push(Capability::AddPath(vec![
            AddPathFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                send_receive: AddPathMode::Receive,
            },
            AddPathFamily {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                send_receive: AddPathMode::Receive,
            },
        ]));
        open.capabilities.push(Capability::PathsLimit(vec![
            rustbgpd_wire::PathsLimitFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                receive_limit: 3,
            },
            rustbgpd_wire::PathsLimitFamily {
                afi: Afi::Ipv6,
                safi: Safi::MplsVpn,
                receive_limit: 1,
            },
        ]));

        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.peer_paths_limits[&(Afi::Ipv4, Safi::Unicast)], 3);
        assert_eq!(
            neg.effective_add_path_send_limits[&(Afi::Ipv4, Safi::Unicast)],
            3
        );
        assert_eq!(
            neg.effective_add_path_send_limits[&(Afi::Ipv6, Safi::Unicast)],
            8
        );
        assert!(
            !neg.effective_add_path_send_limits
                .contains_key(&(Afi::Ipv6, Safi::MplsVpn))
        );
    }

    /// RFC 4271 §6.2: a recognized per-family capability whose value is not
    /// a whole number of tuples is OPEN Message Error / Unspecific (0), decoded
    /// from the wire. A well-sized value for unmodeled families is accepted.
    #[test]
    fn malformed_per_family_capability_length_is_open_message_error() {
        use bytes::BytesMut;
        let decoded = |code: u8, value: &'static [u8]| {
            let mut open = peer_open();
            open.capabilities.push(Capability::Unknown {
                code,
                data: Bytes::from_static(value),
            });
            let mut wire = BytesMut::new();
            open.encode(&mut wire).unwrap();
            let mut body = wire
                .freeze()
                .split_off(rustbgpd_wire::constants::HEADER_LEN);
            let body_len = body.len();
            OpenMessage::decode(&mut body, body_len).unwrap()
        };
        let cfg = test_config();
        let cases: [(u8, &'static [u8]); 16] = [
            (capability_code::ADD_PATH, &[]),
            (capability_code::ADD_PATH, &[0, 1, 1]),
            (capability_code::ADD_PATH, &[0, 1, 1, 3, 0, 2, 1]),
            (capability_code::MULTI_PROTOCOL, &[0, 1, 0]),
            (capability_code::FOUR_OCTET_AS, &[0, 0, 253]),
            (capability_code::GRACEFUL_RESTART, &[]),
            (capability_code::GRACEFUL_RESTART, &[0]),
            (capability_code::GRACEFUL_RESTART, &[0, 120, 0]),
            (
                capability_code::LONG_LIVED_GRACEFUL_RESTART,
                &[0, 1, 1, 0, 0, 0],
            ),
            (capability_code::EXTENDED_NEXT_HOP, &[0, 1, 0, 1, 0]),
            (capability_code::PATHS_LIMIT, &[0, 1, 1, 0]),
            // RFC 5291 §5: an ORF value that ends inside one block's
            // five-byte header (here a family with a count that needs
            // more ORF-Type/role pairs than the value carries).
            (
                capability_code::OUTBOUND_ROUTE_FILTERING,
                &[0, 1, 0, 1, 2, 64],
            ),
            // RFC 2918 §2 / RFC 7313 §2 / RFC 8654 §3 /
            // draft-ietf-idr-linklocal-capability-06 §2: these carry a
            // zero-length value; any bytes are malformed.
            (capability_code::ROUTE_REFRESH, &[1]),
            (capability_code::ENHANCED_ROUTE_REFRESH, &[0, 1]),
            (capability_code::EXTENDED_MESSAGE, &[0]),
            (capability_code::LINK_LOCAL_NEXT_HOP, &[77, 1, 2]),
        ];
        for (code, value) in cases {
            let err = validate_open(&decoded(code, value), &cfg).unwrap_err();
            assert_eq!(
                (err.code, err.subcode),
                (NotificationCode::OpenMessage, 0),
                "capability {code} length {}",
                value.len()
            );
        }
        // Well sized, but naming AFI 99 only: ignored, not malformed.
        // The ORF control is RFC 5291-well-formed with an unmodeled
        // family: its block decodes structurally, so the OPEN stays
        // accepted even though no ORF family negotiates.
        let ignored: [(u8, &'static [u8]); 6] = [
            (capability_code::ADD_PATH, &[0, 99, 1, 3]),
            (capability_code::MULTI_PROTOCOL, &[0, 99, 0, 1]),
            (
                capability_code::LONG_LIVED_GRACEFUL_RESTART,
                &[0, 99, 1, 0, 0, 0, 10],
            ),
            (capability_code::EXTENDED_NEXT_HOP, &[0, 99, 0, 1, 0, 2]),
            (capability_code::PATHS_LIMIT, &[0, 99, 1, 0, 5]),
            (
                capability_code::OUTBOUND_ROUTE_FILTERING,
                &[0, 0x99, 0, 1, 0],
            ),
        ];
        for (code, value) in ignored {
            assert!(
                validate_open(&decoded(code, value), &cfg).is_ok(),
                "capability {code}"
            );
        }
    }

    /// RFC 5492 §4 / RFC 7911: an Add-Path tuple for a family we do not model
    /// is ignored on its own. Decoded from the wire, the peer's IPv4-unicast
    /// Send tuple still negotiates, so the UPDATEs it then sends with path IDs
    /// decode with those path IDs rather than as prefix bytes.
    #[test]
    fn unmodeled_add_path_tuple_keeps_the_modeled_family() {
        use bytes::BytesMut;
        use rustbgpd_wire::{Ipv4NlriEntry, Ipv4Prefix, Ipv4UnicastMode, Origin, UpdateMessage};

        let mut cfg = test_config();
        cfg.add_path_receive = true;
        let mut open = peer_open();
        // IPv4 unicast Send (mode 2), then AFI 1 / SAFI 200 (unassigned) Send.
        open.capabilities.push(Capability::Unknown {
            code: capability_code::ADD_PATH,
            data: Bytes::from_static(&[0, 1, 1, 2, 0, 1, 200, 2]),
        });
        let mut wire = BytesMut::new();
        open.encode(&mut wire).unwrap();
        let mut body = wire
            .freeze()
            .split_off(rustbgpd_wire::constants::HEADER_LEN);
        let body_len = body.len();
        let decoded = OpenMessage::decode(&mut body, body_len).unwrap();
        let neg = validate_open(&decoded, &cfg).unwrap();
        let add_path_ipv4 = neg
            .add_path_families
            .get(&(Afi::Ipv4, Safi::Unicast))
            .is_some_and(|mode| matches!(mode, AddPathMode::Receive | AddPathMode::Both));
        assert!(
            add_path_ipv4,
            "IPv4 unicast Add-Path receive must negotiate"
        );

        let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
        let update = UpdateMessage::build(
            &[Ipv4NlriEntry { path_id: 7, prefix }],
            &[],
            &[
                rustbgpd_wire::PathAttribute::Origin(Origin::Igp),
                rustbgpd_wire::PathAttribute::AsPath(rustbgpd_wire::AsPath {
                    segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![65002])],
                }),
                rustbgpd_wire::PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            ],
            true,
            true,
            Ipv4UnicastMode::Body,
        );
        let parsed = update.parse(true, add_path_ipv4, &[]).unwrap();
        assert_eq!(parsed.announced, vec![Ipv4NlriEntry { path_id: 7, prefix }]);
    }

    #[test]
    fn negotiate_add_path_receive_only() {
        // We want Receive, peer wants Send → we can Receive
        let ours = vec![AddPathFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: AddPathMode::Receive,
        }];
        let peers = vec![AddPathFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: AddPathMode::Send,
        }];
        let result = negotiate_add_path(&ours, &peers);
        assert_eq!(result.len(), 1);
        assert_eq!(result[&(Afi::Ipv4, Safi::Unicast)], AddPathMode::Receive);
    }

    #[test]
    fn negotiate_add_path_send_only() {
        // We want Send, peer wants Receive → we can Send
        let ours = vec![AddPathFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: AddPathMode::Send,
        }];
        let peers = vec![AddPathFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: AddPathMode::Receive,
        }];
        let result = negotiate_add_path(&ours, &peers);
        assert_eq!(result.len(), 1);
        assert_eq!(result[&(Afi::Ipv4, Safi::Unicast)], AddPathMode::Send);
    }

    #[test]
    fn negotiate_add_path_both_directions() {
        // Both sides want Both → we can Both
        let ours = vec![AddPathFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: AddPathMode::Both,
        }];
        let peers = vec![AddPathFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: AddPathMode::Both,
        }];
        let result = negotiate_add_path(&ours, &peers);
        assert_eq!(result.len(), 1);
        assert_eq!(result[&(Afi::Ipv4, Safi::Unicast)], AddPathMode::Both);
    }

    #[test]
    fn negotiate_add_path_vpn_families_both_directions() {
        // VPNv4/VPNv6 (SAFI 128) negotiate Add-Path exactly like unicast
        // (RFC 9107 requires it between RRs for multi-cluster ORR).
        let ours = vec![
            AddPathFamily {
                afi: Afi::Ipv4,
                safi: Safi::MplsVpn,
                send_receive: AddPathMode::Both,
            },
            AddPathFamily {
                afi: Afi::Ipv6,
                safi: Safi::MplsVpn,
                send_receive: AddPathMode::Both,
            },
        ];
        let peers = ours.clone();
        let result = negotiate_add_path(&ours, &peers);
        assert_eq!(result.len(), 2);
        assert_eq!(result[&(Afi::Ipv4, Safi::MplsVpn)], AddPathMode::Both);
        assert_eq!(result[&(Afi::Ipv6, Safi::MplsVpn)], AddPathMode::Both);
    }

    #[test]
    fn negotiate_add_path_no_overlap() {
        // We want Receive, peer also wants Receive → no match
        let ours = vec![AddPathFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: AddPathMode::Receive,
        }];
        let peers = vec![AddPathFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: AddPathMode::Receive,
        }];
        let result = negotiate_add_path(&ours, &peers);
        assert!(result.is_empty());
    }

    #[test]
    fn negotiate_add_path_different_families() {
        // We want IPv4, peer wants IPv6 → no match
        let ours = vec![AddPathFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: AddPathMode::Receive,
        }];
        let peers = vec![AddPathFamily {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            send_receive: AddPathMode::Send,
        }];
        let result = negotiate_add_path(&ours, &peers);
        assert!(result.is_empty());
    }

    #[test]
    fn negotiate_add_path_partial_overlap() {
        // Multiple families, only some match
        let ours = vec![
            AddPathFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                send_receive: AddPathMode::Receive,
            },
            AddPathFamily {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                send_receive: AddPathMode::Receive,
            },
        ];
        let peers = vec![AddPathFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: AddPathMode::Send,
        }];
        let result = negotiate_add_path(&ours, &peers);
        assert_eq!(result.len(), 1);
        assert_eq!(result[&(Afi::Ipv4, Safi::Unicast)], AddPathMode::Receive);
        assert!(!result.contains_key(&(Afi::Ipv6, Safi::Unicast)));
    }

    #[test]
    fn validate_open_negotiates_add_path() {
        let mut cfg = test_config();
        cfg.add_path_receive = true;
        let mut open = peer_open();
        open.capabilities
            .push(Capability::AddPath(vec![AddPathFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                send_receive: AddPathMode::Send,
            }]));
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.add_path_families.len(), 1);
        assert_eq!(
            neg.add_path_families[&(Afi::Ipv4, Safi::Unicast)],
            AddPathMode::Receive,
        );
    }

    #[test]
    fn validate_open_add_path_empty_when_disabled() {
        let cfg = test_config(); // add_path_receive = false
        let mut open = peer_open();
        open.capabilities
            .push(Capability::AddPath(vec![AddPathFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                send_receive: AddPathMode::Both,
            }]));
        let neg = validate_open(&open, &cfg).unwrap();
        assert!(neg.add_path_families.is_empty());
    }

    use rustbgpd_wire::{OrfCapType, OrfSendReceive};

    fn orf_cap(send_receive: OrfSendReceive, orf_type: OrfType) -> Capability {
        Capability::OutboundRouteFilter(vec![OrfCapEntry {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            orf_types: vec![OrfCapType {
                orf_type,
                send_receive,
            }],
        }])
    }

    #[test]
    fn rfc_rule_orf_receive_requires_peer_send_direction() {
        let mut cfg = test_config();
        cfg.prefix_orf_receive = true;
        for (direction, receive) in [(1, false), (2, true), (3, true)] {
            let tlv = [3, 7, 0, 1, 0, 1, 1, 64, direction];
            let mut open = peer_open();
            open.capabilities
                .push(Capability::decode(&mut tlv.as_slice()).unwrap());
            let neg = validate_open(&open, &cfg).unwrap();
            assert_eq!(
                neg.negotiated_orf_recv
                    .contains(&(Afi::Ipv4, Safi::Unicast)),
                receive,
                "peer direction {direction}"
            );
        }
    }

    #[test]
    fn validate_open_negotiates_orf_receive_when_peer_sends() {
        let mut cfg = test_config();
        cfg.prefix_orf_receive = true;
        let mut open = peer_open();
        open.capabilities
            .push(orf_cap(OrfSendReceive::Send, OrfType::AddressPrefix));
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.negotiated_orf_recv, vec![(Afi::Ipv4, Safi::Unicast)]);
    }

    #[test]
    fn validate_open_no_orf_when_peer_only_receives() {
        // Intersection requires the peer to advertise Send; Receive alone fails.
        let mut cfg = test_config();
        cfg.prefix_orf_receive = true;
        let mut open = peer_open();
        open.capabilities
            .push(orf_cap(OrfSendReceive::Receive, OrfType::AddressPrefix));
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.negotiated_orf_recv.len(), 0);
    }

    #[test]
    fn validate_open_no_orf_when_local_disabled() {
        let cfg = test_config(); // prefix_orf_receive = false
        let mut open = peer_open();
        open.capabilities
            .push(orf_cap(OrfSendReceive::Both, OrfType::AddressPrefix));
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.negotiated_orf_recv.len(), 0);
    }

    #[test]
    fn validate_open_no_orf_for_legacy_type_128() {
        // rustbgpd advertises only type 64; a peer offering Send for the legacy
        // type 128 does not intersect, so ORF stays un-negotiated.
        let mut cfg = test_config();
        cfg.prefix_orf_receive = true;
        let mut open = peer_open();
        open.capabilities
            .push(orf_cap(OrfSendReceive::Send, OrfType::AddressPrefixLegacy));
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.negotiated_orf_recv.len(), 0);
    }

    #[test]
    fn validate_open_orf_receive_limited_to_negotiated_families() {
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        cfg.prefix_orf_receive = true;
        // Peer advertises MultiProtocol for ipv4/unicast only, but ORF Send
        // for both ipv4/unicast and ipv6/unicast.
        let mut open = peer_open();
        open.capabilities.push(Capability::OutboundRouteFilter(vec![
            OrfCapEntry {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                orf_types: vec![OrfCapType {
                    orf_type: OrfType::AddressPrefix,
                    send_receive: OrfSendReceive::Send,
                }],
            },
            OrfCapEntry {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                orf_types: vec![OrfCapType {
                    orf_type: OrfType::AddressPrefix,
                    send_receive: OrfSendReceive::Send,
                }],
            },
        ]));

        let neg = validate_open(&open, &cfg).unwrap();
        assert!(
            !neg.negotiated_families
                .contains(&(Afi::Ipv6, Safi::Unicast))
        );
        assert_eq!(
            neg.negotiated_orf_recv,
            vec![(Afi::Ipv4, Safi::Unicast)],
            "ORF receive must not be negotiated for a family outside the MP intersection"
        );
    }

    #[test]
    fn validate_open_merges_multiple_add_path_capabilities() {
        let mut cfg = test_config();
        cfg.add_path_receive = true;
        let mut open = peer_open();
        open.capabilities.push(Capability::AddPath(vec![]));
        open.capabilities
            .push(Capability::AddPath(vec![AddPathFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                send_receive: AddPathMode::Send,
            }]));

        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(
            neg.add_path_families.get(&(Afi::Ipv4, Safi::Unicast)),
            Some(&AddPathMode::Receive)
        );
    }

    #[test]
    fn validate_open_add_path_limited_to_negotiated_families() {
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        cfg.add_path_receive = true;
        // Peer advertises MultiProtocol for ipv4/unicast only, but Add-Path
        // for both ipv4/unicast and ipv6/unicast.
        let mut open = peer_open();
        open.capabilities.push(Capability::AddPath(vec![
            AddPathFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                send_receive: AddPathMode::Send,
            },
            AddPathFamily {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                send_receive: AddPathMode::Send,
            },
        ]));

        let neg = validate_open(&open, &cfg).unwrap();
        assert!(
            !neg.negotiated_families
                .contains(&(Afi::Ipv6, Safi::Unicast))
        );
        assert_eq!(
            neg.add_path_families.get(&(Afi::Ipv4, Safi::Unicast)),
            Some(&AddPathMode::Receive)
        );
        assert!(
            !neg.add_path_families
                .contains_key(&(Afi::Ipv6, Safi::Unicast)),
            "Add-Path must not be negotiated for a family outside the MP intersection"
        );
    }

    #[test]
    fn validate_open_extended_nexthop_limited_to_negotiated_families() {
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        // Peer advertises MultiProtocol for ipv6/unicast only, but Extended
        // Next Hop for ipv4/unicast NLRI over an ipv6 next hop.
        let mut open = peer_open();
        open.capabilities
            .retain(|c| !matches!(c, Capability::MultiProtocol { .. }));
        open.capabilities.push(Capability::MultiProtocol {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        });
        open.capabilities
            .push(Capability::ExtendedNextHop(vec![ExtendedNextHopFamily {
                nlri_afi: Afi::Ipv4,
                nlri_safi: Safi::Unicast,
                next_hop_afi: Afi::Ipv6,
            }]));

        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.negotiated_families, vec![(Afi::Ipv6, Safi::Unicast)]);
        assert!(
            !neg.extended_nexthop_families
                .contains_key(&(Afi::Ipv4, Safi::Unicast)),
            "extended next hop must not be negotiated for a family outside the MP intersection"
        );
    }

    #[test]
    fn link_local_next_hop_requires_both_speakers_and_resets_on_new_open() {
        for local in [false, true] {
            let mut cfg = test_config();
            cfg.link_local_next_hop = local;
            assert_eq!(
                cfg.local_capabilities()
                    .contains(&Capability::LinkLocalNextHop),
                local
            );
            for copies in 0..=2 {
                let mut open = peer_open();
                open.capabilities
                    .extend(std::iter::repeat_n(Capability::LinkLocalNextHop, copies));
                assert_eq!(
                    validate_open(&open, &cfg).unwrap().link_local_next_hop,
                    local && copies > 0
                );
                // Every OPEN recomputes the flag, including reconnect without it.
                assert!(
                    !validate_open(&peer_open(), &cfg)
                        .unwrap()
                        .link_local_next_hop
                );
            }
        }
    }

    #[test]
    fn validate_open_negotiates_extended_nexthop() {
        let mut cfg = test_config();
        cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        let mut open = peer_open();
        open.capabilities.push(Capability::MultiProtocol {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        });
        open.capabilities
            .push(Capability::ExtendedNextHop(vec![ExtendedNextHopFamily {
                nlri_afi: Afi::Ipv4,
                nlri_safi: Safi::Unicast,
                next_hop_afi: Afi::Ipv6,
            }]));

        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(
            neg.extended_nexthop_families
                .get(&(Afi::Ipv4, Safi::Unicast)),
            Some(&Afi::Ipv6)
        );
    }

    #[test]
    fn validate_open_vpnv4_extended_nexthop_requires_peer_tuple_and_mp_family() {
        let family = (Afi::Ipv4, Safi::MplsVpn);
        let mut cfg = test_config();
        cfg.families = vec![family, (Afi::Ipv6, Safi::Unicast)];
        for peer_mp in [false, true] {
            for peer_capability in [None, Some(Safi::Unicast), Some(Safi::MplsVpn)] {
                let mut open = peer_open();
                open.capabilities
                    .retain(|cap| !matches!(cap, Capability::MultiProtocol { .. }));
                open.capabilities.push(Capability::MultiProtocol {
                    afi: Afi::Ipv6,
                    safi: Safi::Unicast,
                });
                if peer_mp {
                    open.capabilities.push(Capability::MultiProtocol {
                        afi: family.0,
                        safi: family.1,
                    });
                }
                if let Some(safi) = peer_capability {
                    open.capabilities.push(Capability::ExtendedNextHop(vec![
                        ExtendedNextHopFamily {
                            nlri_afi: Afi::Ipv4,
                            nlri_safi: safi,
                            next_hop_afi: Afi::Ipv6,
                        },
                    ]));
                }
                let negotiated = validate_open(&open, &cfg).unwrap();
                assert_eq!(
                    negotiated.extended_nexthop_families.get(&family),
                    (peer_mp && peer_capability == Some(Safi::MplsVpn)).then_some(&Afi::Ipv6),
                    "peer MP={peer_mp}, receive capability={peer_capability:?}"
                );
                assert_eq!(negotiated.negotiated_families.contains(&family), peer_mp);
            }
        }
    }

    #[test]
    fn negotiate_extended_nexthop_requires_exact_tuple_match() {
        let ours = vec![ExtendedNextHopFamily {
            nlri_afi: Afi::Ipv4,
            nlri_safi: Safi::Unicast,
            next_hop_afi: Afi::Ipv6,
        }];
        let peers = vec![ExtendedNextHopFamily {
            nlri_afi: Afi::Ipv4,
            nlri_safi: Safi::Unicast,
            next_hop_afi: Afi::Ipv4,
        }];
        let result = negotiate_extended_nexthop(&ours, &peers);
        assert!(result.is_empty());
    }

    fn vpn_flowspec_peer_open(afi: Afi) -> OpenMessage {
        let mp = |afi, safi| Capability::MultiProtocol { afi, safi };
        let add_path = |afi, safi| AddPathFamily {
            afi,
            safi,
            send_receive: AddPathMode::Both,
        };
        OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 180,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                mp(Afi::Ipv4, Safi::Unicast),
                mp(afi, Safi::FlowSpec),
                mp(afi, Safi::FlowSpecVpn),
                Capability::AddPath(vec![
                    add_path(Afi::Ipv4, Safi::Unicast),
                    add_path(afi, Safi::FlowSpecVpn),
                ]),
                Capability::FourOctetAs { asn: 65002 },
            ],
        }
    }

    #[test]
    fn vpn_flowspec_is_advertised_and_negotiated_only_when_configured() {
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            let vpn = Capability::MultiProtocol {
                afi,
                safi: Safi::FlowSpecVpn,
            };
            let mut cfg = test_config();
            cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (afi, Safi::FlowSpec)];
            assert!(!cfg.local_capabilities().contains(&vpn));
            let neg = validate_open(&vpn_flowspec_peer_open(afi), &cfg).unwrap();
            assert_eq!(neg.negotiated_families, cfg.families);

            cfg.families.push((afi, Safi::FlowSpecVpn));
            assert!(cfg.local_capabilities().contains(&vpn));
            let neg = validate_open(&vpn_flowspec_peer_open(afi), &cfg).unwrap();
            assert_eq!(neg.negotiated_families, cfg.families);
        }
    }

    #[test]
    fn vpn_flowspec_never_advertises_or_negotiates_add_path() {
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            let mut cfg = test_config();
            cfg.families = vec![(Afi::Ipv4, Safi::Unicast), (afi, Safi::FlowSpecVpn)];
            cfg.add_path_receive = true;
            cfg.add_path_send = true;
            let advertised: Vec<_> = cfg
                .add_path_capabilities()
                .iter()
                .map(|family| (family.afi, family.safi))
                .collect();
            assert_eq!(advertised, vec![(Afi::Ipv4, Safi::Unicast)]);
            let neg = validate_open(&vpn_flowspec_peer_open(afi), &cfg).unwrap();
            assert!(neg.negotiated_families.contains(&(afi, Safi::FlowSpecVpn)));
            assert_eq!(
                neg.add_path_families.keys().copied().collect::<Vec<_>>(),
                vec![(Afi::Ipv4, Safi::Unicast)]
            );
        }
    }

    #[test]
    fn accept_minimum_nonzero_hold_time() {
        let cfg = test_config();
        let mut open = peer_open();
        open.hold_time = 3;
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.hold_time, 3);
    }

    #[test]
    fn llgr_drops_families_outside_the_negotiated_intersection() {
        let mut cfg = test_config();
        cfg.graceful_restart = true;
        cfg.llgr_stale_time = 3600;
        let mut open = peer_open();
        open.capabilities.push(Capability::GracefulRestart {
            restart_state: false,
            notification: true,
            restart_time: 0,
            families: vec![],
        });
        open.capabilities
            .push(Capability::LongLivedGracefulRestart(vec![LlgrFamily {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                forwarding_preserved: true,
                stale_time: 3600,
            }]));
        let neg = validate_open(&open, &cfg).unwrap();
        assert_eq!(neg.peer_llgr_families, Vec::new());
        assert!(!neg.peer_llgr_capable);
    }

    #[test]
    fn malformed_graceful_restart_length_eight_is_rejected() {
        use bytes::BytesMut;

        let mut open = peer_open();
        open.capabilities.push(Capability::Unknown {
            code: capability_code::GRACEFUL_RESTART,
            data: Bytes::from_static(&[0; 8]),
        });
        let mut wire = BytesMut::new();
        open.encode(&mut wire).unwrap();
        let mut body = wire
            .freeze()
            .split_off(rustbgpd_wire::constants::HEADER_LEN);
        let body_len = body.len();
        let decoded = OpenMessage::decode(&mut body, body_len).unwrap();
        assert!(matches!(
            decoded.capabilities.last(),
            Some(Capability::Unknown { code, data })
                if *code == capability_code::GRACEFUL_RESTART && data.len() == 8
        ));
        let err = validate_open(&decoded, &test_config()).unwrap_err();
        assert_eq!((err.code, err.subcode), (NotificationCode::OpenMessage, 0));
    }

    #[test]
    fn local_asn_open_and_external_rejection() {
        // OPEN carries the session's local_asn, using AS_TRANS + 4-octet cap for 4-byte ASNs.
        let cfg_4byte =
            PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1)).with_local_asn(4_200_000_100);
        assert_eq!(cfg_4byte.local_asn, 4_200_000_100);
        assert_eq!(cfg_4byte.global_asn, 65001);
        let open_from = |cfg: PeerConfig| {
            let mut s = crate::Session::new(cfg);
            let _ = s.handle_event(crate::Event::ManualStart);
            s.handle_event(crate::Event::TcpConnectionConfirmed)
                .into_iter()
                .find_map(|a| match a {
                    crate::Action::SendOpen(o) => Some(o),
                    _ => None,
                })
                .expect("expected SendOpen action")
        };
        let open_4byte = open_from(cfg_4byte);
        assert_eq!(open_4byte.my_as, rustbgpd_wire::constants::AS_TRANS);
        assert!(
            open_4byte
                .capabilities
                .contains(&Capability::FourOctetAs { asn: 4_200_000_100 })
        );

        // 2-byte local_asn under 4-byte global_asn puts the 2-byte local_asn in my_as and cap 65.
        let cfg_2byte =
            PeerConfig::new(4_200_000_001, 65002, Ipv4Addr::new(10, 0, 0, 1)).with_local_asn(65100);
        let open_2byte = open_from(cfg_2byte);
        assert_eq!(open_2byte.my_as, 65100);
        assert!(
            open_2byte
                .capabilities
                .contains(&Capability::FourOctetAs { asn: 65100 })
        );

        // remote_asn = "external" rejects both local_asn and global_asn with Bad Peer AS.
        let mut ext_cfg =
            PeerConfig::new(65001, 0, Ipv4Addr::new(10, 0, 0, 1)).with_local_asn(65100);
        ext_cfg.remote_asn_external = true;

        for forbidden_peer_as in [65100u32, 65001u32] {
            let mut open = peer_open();
            open.my_as = u16::try_from(forbidden_peer_as).unwrap();
            open.capabilities = vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                Capability::FourOctetAs {
                    asn: forbidden_peer_as,
                },
            ];
            let err = validate_open(&open, &ext_cfg).unwrap_err();
            assert_eq!(
                (err.code, err.subcode),
                (NotificationCode::OpenMessage, open_subcode::BAD_PEER_AS),
                "external peer advertising AS {forbidden_peer_as} must be refused with Bad Peer AS"
            );
        }

        // Any other external ASN succeeds.
        let mut ok_open = peer_open();
        ok_open.my_as = 65002;
        let neg = validate_open(&ok_open, &ext_cfg).unwrap();
        assert_eq!(neg.peer_asn, 65002);
    }
}
