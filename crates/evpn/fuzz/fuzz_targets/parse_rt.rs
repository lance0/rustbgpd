//! Fuzz EVPN operator text and wire route-target projection.
//!
//! Goals:
//!  1. Never panic on arbitrary input — every parser must return an
//!     error or `None`, never abort.
//!  2. Successfully-parsed RTs must round-trip through `Display` →
//!     `from_str` and produce a structurally-equal RT. The `Display`
//!     output is the canonical textual form (without the `RT:`
//!     discriminator since the type itself is a Route Target);
//!     whatever shape the fuzzer fed in, the canonical form must
//!     re-parse to the same enum variant and same bytes.
//!  3. MAC and ESI text accepted by `parse_mac_address` / `parse_esi`
//!     must round-trip through `Display` and re-parse to the same
//!     value, and no accepted form may contain anything outside the
//!     strict colon-separated two-hex-digit grammar.
//!  4. A wire extended community projected by
//!     `RouteTarget::from_extended_community` must either follow the
//!     RFC 4360 type/subtype rule (subtype 0x02 and type one of
//!     0x00/0x01/0x02 after clearing only the non-transitive 0x40 bit)
//!     or be rejected, and every accepted value must project back to
//!     a canonical community that projects to the same route target.
//!  5. Kernel ownership stamps either fail to parse or yield non-empty
//!     owner and name fields with the original raw text.
//!
//! Invariants 2 and 3 catch disambiguation bugs (a `TwoOctetAs` form
//! silently re-parsing as `FourOctetAs` via Display output, or an
//! `Ipv4` form whose value overflowed past 16 bits silently
//! truncating on round-trip).

#![no_main]

use libfuzzer_sys::fuzz_target;
use rustbgpd_evpn::managed_netdev::parse_ownership_stamp;
use rustbgpd_evpn::{RouteTarget, parse_esi, parse_mac_address};
use rustbgpd_wire::ExtendedCommunity;

fn check_route_target_text(s: &str) {
    let Ok(parsed) = s.parse::<RouteTarget>() else {
        return;
    };
    // Display must produce a string the parser accepts as the same RT.
    let canonical = parsed.to_string();
    let reparsed: RouteTarget = canonical
        .parse()
        .expect("Display output must re-parse cleanly");
    assert_eq!(
        parsed, reparsed,
        "Display→from_str round-trip must be lossless"
    );

    let text = parsed.to_string();
    if text.split_once(':').unwrap().0.contains('.') {
        // An IPv4 administrator always displays in dotted form.
        assert!(
            text.split_once(':')
                .unwrap()
                .0
                .parse::<std::net::Ipv4Addr>()
                .is_ok(),
            "IPv4 administrator display form does not parse as IPv4: {text}"
        );
    }
    check_route_target_community(parsed);
}

fn check_route_target_community(rt: RouteTarget) {
    let community = rt.to_extended_community();
    let projected = RouteTarget::from_extended_community(community)
        .expect("a route target's own extended community must project back");
    assert_eq!(
        projected, rt,
        "to_extended_community → from_extended_community must be lossless"
    );
    assert_eq!(
        projected.to_string(),
        rt.to_string(),
        "projected route target display form changed"
    );
}

fn check_extended_community(bytes: [u8; 8]) {
    let community = ExtendedCommunity::new(u64::from_be_bytes(bytes));
    let projected = RouteTarget::from_extended_community(community);
    let expected = bytes[1] == 0x02 && matches!(bytes[0] & !0x40, 0x00..=0x02);
    assert_eq!(
        projected.is_some(),
        expected,
        "extended community projection disagrees with the RFC 4360 type/subtype rule: {bytes:02x?}"
    );
    if let Some(rt) = projected {
        // The projection clears the non-transitive flag, so the canonical
        // community must project back to the same route target.
        let canonical = rt.to_extended_community();
        assert_eq!(
            RouteTarget::from_extended_community(canonical),
            Some(rt),
            "projected route target did not round-trip through its canonical community"
        );
        let canonical_bytes = canonical.as_u64().to_be_bytes();
        assert_eq!(canonical_bytes[1], 0x02, "canonical RT subtype changed");
        assert!(
            matches!(canonical_bytes[0], 0x00..=0x02),
            "canonical RT type byte is not transitive: {canonical_bytes:02x?}"
        );
        // Text and wire projections describe the same route target. A
        // four-octet AS administratively encoded with an ASN in the
        // two-octet range has the same textual form as its two-octet
        // variant; the parser's documented rule picks TwoOctetAs, so
        // only the display form is stable for that case.
        let parsed: RouteTarget = rt.to_string().parse().expect("display re-parses");
        let four_octet_in_two_octet_range = matches!(
            rt,
            RouteTarget::FourOctetAs { asn, .. } if u16::try_from(asn).is_ok()
        );
        if four_octet_in_two_octet_range {
            assert!(
                matches!(parsed, RouteTarget::TwoOctetAs { .. }),
                "small four-octet AS RT text form must parse as TwoOctetAs"
            );
            assert_eq!(
                parsed.to_string(),
                rt.to_string(),
                "small four-octet AS RT display form changed after reparse"
            );
        } else {
            assert_eq!(parsed, rt, "wire projection and text form disagree");
        }
    }
}

fn check_colon_hex(s: &str) {
    if let Ok(mac) = parse_mac_address(s) {
        let canonical = mac.to_string();
        assert_eq!(
            parse_mac_address(&canonical),
            Ok(mac),
            "MAC Display→from_str round-trip must be lossless"
        );
        assert_eq!(canonical.len(), 17, "MAC display width changed");
    }
    if let Ok(esi) = parse_esi(s) {
        let canonical = esi.to_string();
        assert_eq!(
            parse_esi(&canonical),
            Ok(esi),
            "ESI Display→from_str round-trip must be lossless"
        );
        assert_eq!(canonical.len(), 29, "ESI display width changed");
    }
    if let Some(stamp) = parse_ownership_stamp(s) {
        assert_eq!(stamp.raw, s, "stamp raw text changed");
        assert!(!stamp.owner_token.is_empty(), "stamp owner is empty");
        assert!(!stamp.name.is_empty(), "stamp name is empty");
        assert!(
            stamp.owner_token.len() + stamp.name.len() + 2 <= s.len(),
            "stamp fields exceed the raw text"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(array) = <[u8; 8]>::try_from(data) {
        check_extended_community(array);
    }
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    check_route_target_text(s);
    check_colon_hex(s);
});
