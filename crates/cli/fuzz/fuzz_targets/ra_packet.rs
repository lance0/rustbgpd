#![no_main]
//! Fuzz the ICMPv6 Router Advertisement and Router Solicitation validator.
//!
//! The first byte selects the hop limit and source class the kernel would
//! report; the rest is the raw ICMPv6 message. Every input must produce a
//! typed result or a documented drop reason, deterministically. An accepted
//! RA or RS re-encoded with the fixed template must parse as the same
//! message.

use libfuzzer_sys::fuzz_target;
use rustbgpd::ra_fuzz::{
    SourceClass, all_drop_reasons, encode_router_advertisement, encode_router_solicitation,
    parse_packet,
};

const MAX_INPUT_BYTES: usize = 2_048;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Some((&selector, icmp)) = data.split_first() else {
        return;
    };
    let hop_limit = match selector & 0x03 {
        0 => None,
        1 => Some(255),
        2 => Some(254),
        _ => Some(255),
    };
    let source_class = match (selector >> 2) & 0x03 {
        0 => SourceClass::LinkLocal,
        1 => SourceClass::Unspecified,
        _ => SourceClass::Global,
    };

    let first = parse_packet(icmp, source_class, hop_limit);
    let second = parse_packet(icmp, source_class, hop_limit);
    assert_eq!(first, second, "RA/RS parse is not deterministic");
    if let Err(reason) = first {
        assert!(
            all_drop_reasons().contains(&reason),
            "parser returned an undocumented drop reason: {reason}"
        );
    }
    if let Ok((kind, lifetime)) = first {
        assert!(
            kind == "ra" || kind == "rs",
            "unexpected accepted kind {kind}"
        );
        if kind == "rs" {
            assert_eq!(lifetime, 0, "RS carried a router lifetime");
        }
        // The fixed template must be accepted under the conditions that make
        // it valid, and must preserve the advertised router lifetime.
        let mac = [0x02, 0, 0, 0, 0, 0x0a];
        if kind == "ra" {
            let encoded = encode_router_advertisement(lifetime, Some(mac));
            assert_eq!(
                parse_packet(&encoded, SourceClass::LinkLocal, Some(255)),
                Ok(("ra", lifetime)),
                "encoded RA did not parse with its lifetime"
            );
            let bare = encode_router_advertisement(lifetime, None);
            assert_eq!(
                parse_packet(&bare, SourceClass::LinkLocal, Some(255)),
                Ok(("ra", lifetime)),
                "encoded RA without a link-layer option did not parse"
            );
        } else {
            let encoded = encode_router_solicitation(Some(mac));
            assert_eq!(
                parse_packet(&encoded, SourceClass::LinkLocal, Some(255)),
                Ok(("rs", 0)),
                "encoded RS did not parse"
            );
            let bare = encode_router_solicitation(None);
            assert_eq!(
                parse_packet(&bare, SourceClass::Unspecified, Some(255)),
                Ok(("rs", 0)),
                "encoded RS from the unspecified source did not parse"
            );
        }
    }
});
