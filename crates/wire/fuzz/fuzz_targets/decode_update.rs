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
    for is_ebgp in [true, false] {
        // (has_nlri, has_body_nlri): body NLRI, MP-only NLRI, and withdrawal-only.
        for (has_nlri, has_body_nlri) in [(true, true), (true, false), (false, false)] {
            for options in [strict, relaxed] {
                let _ = validate_update_attributes_with_options(
                    &parsed.attributes,
                    has_nlri,
                    has_body_nlri,
                    is_ebgp,
                    options,
                );
            }
        }
        let _ = validate_as_path_ceiling(&parsed.attributes, 0);
        let _ = validate_as_path_ceiling(&parsed.attributes, 4);
    }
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
            validate_parsed(&parsed);
        }
        if let Ok(revised) = update.parse_revised(true, false, false, &[]) {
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
