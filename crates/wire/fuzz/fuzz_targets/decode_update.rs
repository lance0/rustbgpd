#![no_main]
use bytes::Bytes;
use libfuzzer_sys::fuzz_target;

fn validate_parsed(parsed: &rustbgpd_wire::ParsedUpdate) {
    use rustbgpd_wire::UpdateValidationOptions;
    use rustbgpd_wire::validate::{
        validate_as_path_ceiling, validate_update_attributes_with_options,
    };

    let strict = UpdateValidationOptions::default();
    let mut relaxed = UpdateValidationOptions::default();
    relaxed.allow_ipv4_link_local_mp_reach_next_hop = true;
    relaxed.link_local_next_hop = true;
    relaxed.allow_scoped_unspecified_link_local_next_hop = true;
    // (has_nlri, has_body_nlri): body NLRI, MP-only NLRI, and withdrawal-only.
    for (has_nlri, has_body_nlri) in [(true, true), (true, false), (false, false)] {
        for options in [strict, relaxed] {
            let _ = validate_update_attributes_with_options(
                &parsed.attributes,
                has_nlri,
                has_body_nlri,
                options,
            );
        }
    }
    let _ = validate_as_path_ceiling(&parsed.attributes, 0);
    let _ = validate_as_path_ceiling(&parsed.attributes, 4);
}

/// Flags, type and value of every attribute, split without the decoder.
fn raw_attributes(mut bytes: &[u8]) -> Vec<(u8, u8, &[u8])> {
    let mut attributes = Vec::new();
    while let [flags, kind, rest @ ..] = bytes {
        let (len, rest) = match rest {
            [high, low, rest @ ..] if flags & 0x10 != 0 => {
                (usize::from(u16::from_be_bytes([*high, *low])), rest)
            }
            [len, rest @ ..] if flags & 0x10 == 0 => (usize::from(*len), rest),
            _ => break,
        };
        let Some((value, rest)) = rest.split_at_checked(len) else {
            break;
        };
        attributes.push((*flags, *kind, value));
        bytes = rest;
    }
    attributes
}

/// Compare the End-of-RIB family and the MP_REACH_NLRI route test with a
/// reading of RFC 4724 section 2 and RFC 4760 section 3 on the raw bytes.
fn check_markers(update: &rustbgpd_wire::UpdateMessage, parsed: &rustbgpd_wire::ParsedUpdate) {
    use rustbgpd_wire::PathAttribute;

    // A receiver ignores an optional non-transitive attribute it does not
    // know, so such an attribute leaves a marker a marker.
    let mut raw = raw_attributes(&update.path_attributes);
    let mp_reach_count = raw.iter().filter(|(_, kind, _)| *kind == 14).count();
    // Independent raw-byte check of the first MP_REACH_NLRI: NLRI starts
    // after AFI (2), SAFI (1), next-hop length (1), next hop and reserved (1).
    let raw_encodes_nlri =
        raw.iter()
            .find(|(_, kind, _)| *kind == 14)
            .is_some_and(|(_, _, value)| {
                value
                    .get(3)
                    .is_some_and(|&next_hop_len| value.len() > 5 + usize::from(next_hop_len))
            });
    assert_eq!(
        update.mp_reach_encodes_nlri(),
        raw_encodes_nlri,
        "MP_REACH_NLRI raw NLRI presence"
    );
    raw.retain(|(flags, kind, _)| {
        flags & 0xc0 != 0x80 || parsed.attributes.iter().any(|a| a.type_code() == *kind)
    });
    let expected = match raw.as_slice() {
        _ if !update.withdrawn_routes.is_empty() || !update.nlri.is_empty() => None,
        [] if update.path_attributes.is_empty() => Some((1, 1)),
        [(_, 15, [high, low, safi])] => {
            Some((u16::from_be_bytes([*high, *low]), *safi)).filter(|family| *family != (1, 1))
        }
        _ => None,
    };
    let family = parsed.end_of_rib_family();
    assert_eq!(
        family.map(|(afi, safi)| (afi as u16, safi as u8)),
        expected,
        "End-of-RIB family"
    );

    let announced = parsed.attributes.iter().any(|attribute| match attribute {
        PathAttribute::MpReachNlri(mp) => {
            !(mp.announced.is_empty()
                && mp.flowspec_announced.is_empty()
                && mp.evpn_announced.is_empty()
                && mp.bgpls_announced.is_empty()
                && mp.vpn_announced.is_empty()
                && mp.labeled_announced.is_empty()
                && mp.rtc_announced.is_empty()
                && mp.vpn_flowspec_announced.is_empty())
        }
        _ => false,
    });
    // Duplicate MP_REACH_NLRI attributes are rejected by the revised parser
    // and validator; strict parse keeps both while the raw predicate reads
    // only the first, so the implication below does not apply to them.
    assert!(
        mp_reach_count > 1 || !announced || update.mp_reach_encodes_nlri(),
        "MP_REACH_NLRI routes without NLRI bytes"
    );
}

fuzz_target!(|data: &[u8]| {
    // The session decoder admits an UPDATE body only after framing the full
    // message under the RFC 8654 limit. Keep this body-only harness on that
    // same boundary instead of exploring bytes the daemon cannot pass here.
    if data.len()
        > usize::from(rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN)
            - rustbgpd_wire::constants::HEADER_LEN
    {
        return;
    }
    // Need at least 4 bytes for the minimal UPDATE body
    if data.len() < 4 {
        return;
    }

    let mut buf = Bytes::copy_from_slice(data);
    if let Ok(update) = rustbgpd_wire::UpdateMessage::decode(&mut buf, data.len()) {
        // Exercise both legacy and Add-Path decode branches for body NLRI and
        // MP_REACH/MP_UNREACH parsing.
        let _ = update.parse(true, false, &[]);
        let _ = update.parse(false, false, &[]);
        let _ = update.parse(true, true, &[]);
        // RFC 7606 revised decode: recoverable per-attribute error handling
        // (iBGP and eBGP disposition branches).
        let _ = update.parse_revised(true, true, false, &[]);
        let _ = update.parse_revised(true, false, false, &[]);
        let _ = update.parse_revised(false, true, true, &[]);
        let _ = update.parse_revised_observed(true, true, false, &[]);
        let _ = update.parse_revised_observed(true, false, false, &[]);
        let _ = update.parse(
            true,
            false,
            &[(rustbgpd_wire::Afi::Ipv4, rustbgpd_wire::Safi::Unicast)],
        );
        let _ = update.parse(
            true,
            false,
            &[(rustbgpd_wire::Afi::Ipv6, rustbgpd_wire::Safi::Unicast)],
        );
        // All-families Add-Path: exercises the path-ID-prefixed decode
        // branches for every MP family (VPN, labeled-unicast, BGP-LS, RTC).
        use rustbgpd_wire::{Afi, Safi};
        if let Ok(parsed) = update.parse(true, false, &[]) {
            check_markers(&update, &parsed);
            validate_parsed(&parsed);
        }
        if let Ok(revised) = update.parse_revised(true, false, false, &[]) {
            // A malformed attribute may be gone from the decoded list.
            if revised.malformed.is_empty() {
                check_markers(&update, &revised.update);
            } else {
                assert_eq!(revised.update.end_of_rib_family(), None);
            }
            validate_parsed(&revised.update);
        }
        let _ = update.parse(
            true,
            true,
            &[
                (Afi::Ipv4, Safi::Unicast),
                (Afi::Ipv6, Safi::Unicast),
                (Afi::Ipv4, Safi::MplsVpn),
                (Afi::Ipv6, Safi::MplsVpn),
                (Afi::Ipv4, Safi::LabeledUnicast),
                (Afi::Ipv6, Safi::LabeledUnicast),
                (Afi::BgpLs, Safi::BgpLs),
                (Afi::BgpLs, Safi::BgpLsVpn),
                (Afi::Ipv4, Safi::RtConstrain),
                (Afi::L2Vpn, Safi::Evpn),
                (Afi::Ipv4, Safi::FlowSpec),
                (Afi::Ipv6, Safi::FlowSpec),
            ],
        );
    }
});
